#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>

#include <algorithm>
#include <array>
#include <chrono>
#include <concepts>
#include <exception>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pwd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <libssh/callbacks.h>
#include <libssh/libssh.h>
#include <libssh/server.h>
#include <libssh/sftp.h>

#include "CLI11.hpp"

namespace sshserve {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

// POSIX descriptors, TCP sockets and child processes

[[noreturn]] void throw_system_error(const std::string& operation, int error_number) {
    throw std::system_error(error_number, std::system_category(), operation);
}

class FileDescriptor {
public:
    explicit FileDescriptor(int descriptor = -1) noexcept : descriptor_(descriptor) {}
    ~FileDescriptor() {
        reset();
    }
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    FileDescriptor(FileDescriptor&& other) noexcept
        : descriptor_(other.release()) {}
    FileDescriptor& operator=(FileDescriptor&& other) noexcept {
        if (this != &other) {
            reset();
            descriptor_ = other.release();
        }
        return *this;
    }

    explicit operator bool() const noexcept {
        return descriptor_ >= 0;
    }

    int get() const noexcept {
        return descriptor_;
    }

    int release() noexcept {
        return std::exchange(descriptor_, -1);
    }

    void reset() noexcept {
        if (*this) {
            close(release());
        }
    }

    FileDescriptor duplicate() const {
        const int descriptor = fcntl(descriptor_, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (descriptor < 0) {
            throw_system_error("duplicate descriptor", errno);
        }
        return FileDescriptor(descriptor);
    }

private:
    int descriptor_;
};

void set_close_on_exec(const FileDescriptor& descriptor) {
    if (fcntl(descriptor.get(), F_SETFD, FD_CLOEXEC) < 0) {
        throw_system_error("set close-on-exec", errno);
    }
}

// Forwarded connections carry latency-sensitive request/response traffic, so
// disable Nagle's algorithm as OpenSSH does. Delayed segments otherwise stall
// the relay and can cut throughput on interactive protocols.
void set_no_delay(int descriptor) {
    const int enabled = 1;
    if (setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) < 0) {
        throw_system_error("disable Nagle algorithm", errno);
    }
}

using AddressList = std::unique_ptr<addrinfo, decltype(&freeaddrinfo)>;

AddressList resolve_tcp(const std::string& host, int port, int family = AF_UNSPEC) {
    addrinfo hints{};
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    addrinfo* addresses = nullptr;
    const int result = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &addresses);
    if (result == EAI_SYSTEM) {
        throw_system_error("resolve " + host, errno);
    }
    if (result != 0) {
        throw std::runtime_error("resolve " + host + ": " + gai_strerror(result));
    }
    return AddressList(addresses, freeaddrinfo);
}

void set_nonblocking(const FileDescriptor& descriptor) {
    const int flags = fcntl(descriptor.get(), F_GETFL);
    if (flags < 0 || fcntl(descriptor.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
        throw_system_error("set nonblocking I/O", errno);
    }
}

FileDescriptor listen_tcp(const std::string& host, int port, int family = AF_UNSPEC) {
    const auto addresses = resolve_tcp(host, port, family);
    int last_error = EADDRNOTAVAIL;
    for (const auto* address = addresses.get(); address != nullptr; address = address->ai_next) {
        FileDescriptor listener(socket(address->ai_family, address->ai_socktype, address->ai_protocol));
        const int reuse = 1;
        if (listener &&
            setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == 0 &&
            bind(listener.get(), address->ai_addr, address->ai_addrlen) == 0 &&
            listen(listener.get(), 100) == 0) {
            set_close_on_exec(listener);
            set_nonblocking(listener);
            return listener;
        }
        last_error = errno;
    }
    throw_system_error("listen on " + host + ":" + std::to_string(port), last_error);
}

FileDescriptor accept_tcp(const FileDescriptor& listener) {
    FileDescriptor connection(accept(listener.get(), nullptr, nullptr));
    if (!connection) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ECONNABORTED) {
            return connection;
        }
        throw_system_error("accept TCP connection", errno);
    }
    set_close_on_exec(connection);
    set_nonblocking(connection);
    set_no_delay(connection.get());
    return connection;
}

std::pair<std::string, int> socket_address(int descriptor, bool peer) {
    sockaddr_storage address{};
    auto* address_ptr = reinterpret_cast<sockaddr*>(&address);
    socklen_t length = sizeof(address);
    const auto get_address = peer ? getpeername : getsockname;
    if (get_address(descriptor, address_ptr, &length) < 0) {
        throw_system_error(peer ? "get peer address" : "get bound address", errno);
    }
    std::array<char, NI_MAXHOST> host{};
    std::array<char, NI_MAXSERV> service{};
    const int result = getnameinfo(address_ptr, length, host.data(), host.size(),
                                  service.data(), service.size(), NI_NUMERICHOST | NI_NUMERICSERV);
    if (result != 0) {
        throw std::runtime_error(std::string("format socket address: ") + gai_strerror(result));
    }
    return {host.data(), std::stoi(service.data())};
}

class TcpConnector {
public:
    explicit TcpConnector(const std::string& host, int port)
        : destination_(host + ":" + std::to_string(port)), addresses_(resolve_tcp(host, port)),
          next_address_(addresses_.get()), last_error_(EADDRNOTAVAIL), connected_(false) {
        start_next_address();
    }
    ~TcpConnector() = default;
    TcpConnector(const TcpConnector&) = delete;
    TcpConnector& operator=(const TcpConnector&) = delete;
    TcpConnector(TcpConnector&&) noexcept = default;
    TcpConnector& operator=(TcpConnector&&) noexcept = default;

    int descriptor() const {
        return socket_.get();
    }

    bool advance() {
        if (connected_) {
            return true;
        }
        pollfd pending{socket_.get(), POLLOUT, 0};
        const int ready = poll(&pending, 1, 0);
        if (ready == 0 || (ready < 0 && errno == EINTR)) {
            return false;
        }
        if (ready < 0) {
            throw_system_error("poll connection to " + destination_, errno);
        }
        socklen_t length = sizeof(last_error_);
        if (getsockopt(socket_.get(), SOL_SOCKET, SO_ERROR, &last_error_, &length) < 0) {
            throw_system_error("check connection to " + destination_, errno);
        }
        if (last_error_ == 0) {
            connected_ = true;
        } else {
            start_next_address();
        }
        return connected_;
    }

    FileDescriptor take_socket() {
        return std::move(socket_);
    }

private:
    void start_next_address() {
        socket_.reset();
        while (next_address_ != nullptr) {
            const auto* address = next_address_;
            next_address_ = address->ai_next;
            FileDescriptor candidate(socket(address->ai_family, address->ai_socktype, address->ai_protocol));
            if (!candidate) {
                last_error_ = errno;
                continue;
            }
            set_close_on_exec(candidate);
            set_nonblocking(candidate);
            set_no_delay(candidate.get());
            const int result = connect(candidate.get(), address->ai_addr, address->ai_addrlen);
            if (result == 0 || errno == EINPROGRESS || errno == EINTR) {
                socket_ = std::move(candidate);
                connected_ = result == 0;
                return;
            }
            last_error_ = errno;
        }
        throw_system_error("connect to " + destination_, last_error_);
    }

    std::string destination_;
    AddressList addresses_;
    const addrinfo* next_address_;
    FileDescriptor socket_;
    int last_error_;
    bool connected_;
};

class ChildProcess {
public:
    explicit ChildProcess(pid_t pid = -1) noexcept : pid_(pid) {}
    ~ChildProcess() {
        terminate();
    }
    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;
    ChildProcess(ChildProcess&& other) noexcept : pid_(std::exchange(other.pid_, -1)) {}
    ChildProcess& operator=(ChildProcess&& other) noexcept {
        if (this != &other) {
            terminate();
            pid_ = std::exchange(other.pid_, -1);
        }
        return *this;
    }

    std::optional<int> poll_status() {
        if (pid_ <= 0) {
            throw std::logic_error("poll an inactive child process");
        }
        int status = 0;
        const pid_t result = waitpid(pid_, &status, WNOHANG);
        if (result == 0 || (result < 0 && errno == EINTR)) {
            return std::nullopt;
        }
        if (result < 0) {
            throw_system_error("wait for child " + std::to_string(pid_), errno);
        }
        pid_ = -1;
        if (WIFEXITED(status)) {
            return WEXITSTATUS(status);
        }
        return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
    }

    void signal_group(int signal_number) const {
        if (pid_ <= 0) {
            throw std::logic_error("signal an inactive child process");
        }
        if (kill(-pid_, signal_number) == 0) {
            return;
        }
        if (errno != ESRCH || (kill(pid_, signal_number) < 0 && errno != ESRCH)) {
            throw_system_error("signal child " + std::to_string(pid_), errno);
        }
    }

private:
    void terminate() noexcept {
        if (pid_ > 0) {
            // The direct signal also covers a child that has yet to call setsid().
            kill(pid_, SIGKILL);
            kill(-pid_, SIGKILL);
            int status = 0;
            while (waitpid(pid_, &status, 0) < 0 && errno == EINTR) {
            }
        }
    }

    pid_t pid_;
};

class ProcessStreams {
public:
    explicit ProcessStreams() = default;
    ~ProcessStreams() = default;
    ProcessStreams(const ProcessStreams&) = delete;
    ProcessStreams& operator=(const ProcessStreams&) = delete;
    ProcessStreams(ProcessStreams&&) noexcept = default;
    ProcessStreams& operator=(ProcessStreams&&) noexcept = default;

    FileDescriptor input;
    FileDescriptor output;
    FileDescriptor error;
    ChildProcess child;
};

void resize_terminal(int descriptor, const winsize& size) {
    if (ioctl(descriptor, TIOCSWINSZ, &size) < 0) {
        throw_system_error("resize PTY", errno);
    }
}

std::pair<FileDescriptor, FileDescriptor> make_pipe() {
    std::array<int, 2> descriptors{};
    if (pipe(descriptors.data()) < 0) {
        throw_system_error("create pipe", errno);
    }
    std::pair<FileDescriptor, FileDescriptor> ends{FileDescriptor(descriptors[0]),
                                                  FileDescriptor(descriptors[1])};
    set_close_on_exec(ends.first);
    set_close_on_exec(ends.second);
    return ends;
}

std::pair<FileDescriptor, FileDescriptor> make_terminal(const winsize& size) {
    FileDescriptor master(posix_openpt(O_RDWR | O_NOCTTY));
    if (!master || grantpt(master.get()) < 0 || unlockpt(master.get()) < 0) {
        throw_system_error("open PTY master", errno);
    }
    set_close_on_exec(master);
    const char* slave_name = ptsname(master.get());
    if (slave_name == nullptr) {
        throw_system_error("get PTY slave name", errno);
    }
    FileDescriptor slave(open(slave_name, O_RDWR | O_NOCTTY | O_CLOEXEC));
    if (!slave) {
        throw_system_error("open PTY slave", errno);
    }
    resize_terminal(slave.get(), size);
    return {std::move(master), std::move(slave)};
}

[[noreturn]] void child_failure(const std::string_view& operation) {
    const int error_number = errno;
    // The connection worker is single-threaded, including when it forks a command.
    dprintf(STDERR_FILENO, "sshserve: %.*s: %s\n", static_cast<int>(operation.size()),
            operation.data(), std::system_category().message(error_number).c_str());
    _exit(126);
}

ProcessStreams launch_process(std::vector<std::string>&& arguments,
                              const winsize* terminal_size, const char* terminal_type) {
    ProcessStreams streams;
    FileDescriptor child_input;
    FileDescriptor child_output;
    FileDescriptor child_error;
    if (terminal_size != nullptr) {
        auto [master, slave] = make_terminal(*terminal_size);
        streams.input = master.duplicate();
        streams.output = std::move(master);
        child_input = std::move(slave);
    } else {
        auto [stdin_read, stdin_write] = make_pipe();
        auto [stdout_read, stdout_write] = make_pipe();
        auto [stderr_read, stderr_write] = make_pipe();
        streams.input = std::move(stdin_write);
        streams.output = std::move(stdout_read);
        streams.error = std::move(stderr_read);
        child_input = std::move(stdin_read);
        child_output = std::move(stdout_write);
        child_error = std::move(stderr_write);
        set_nonblocking(streams.error);
    }
    set_nonblocking(streams.input);
    set_nonblocking(streams.output);

    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (auto& argument : arguments) {
        argv.push_back(argument.data());
    }
    argv.push_back(nullptr);

    const pid_t pid = fork();
    if (pid < 0) {
        throw_system_error("fork command", errno);
    }
    if (pid == 0) {
        const bool terminal = terminal_size != nullptr;
        const int output = terminal ? child_input.get() : child_output.get();
        const int error = terminal ? child_input.get() : child_error.get();
        if (dup2(error, STDERR_FILENO) < 0 || dup2(output, STDOUT_FILENO) < 0 ||
            dup2(child_input.get(), STDIN_FILENO) < 0) {
            child_failure("redirect standard streams");
        }
        struct sigaction action{};
        action.sa_handler = SIG_DFL;
        sigemptyset(&action.sa_mask);
        for (const int signal_number : {SIGINT, SIGTERM, SIGPIPE}) {
            if (sigaction(signal_number, &action, nullptr) < 0) {
                child_failure("reset signal handler");
            }
        }
        if (setsid() < 0) {
            child_failure("create command session");
        }
        if (terminal && ioctl(STDIN_FILENO, TIOCSCTTY, 0) < 0) {
            child_failure("set controlling terminal");
        }
        if (terminal && setenv("TERM", terminal_type, 1) < 0) {
            child_failure("set TERM");
        }
        execvp(argv.front(), argv.data());
        child_failure(arguments.front());
    }
    streams.child = ChildProcess(pid);
    return streams;
}

// Server-wide request slots

class RequestLimiter {
public:
    class Slot {
    public:
        ~Slot() {
            if (limiter_ != nullptr) {
                limiter_->release(index_);
            }
        }
        Slot(const Slot&) = delete;
        Slot& operator=(const Slot&) = delete;
        Slot(Slot&& other) noexcept : limiter_(std::exchange(other.limiter_, nullptr)), index_(other.index_) {}
        Slot& operator=(Slot&&) = delete;

    private:
        friend class RequestLimiter;

        explicit Slot(RequestLimiter* limiter, off_t index) noexcept : limiter_(limiter), index_(index) {}

        RequestLimiter* limiter_;
        off_t index_;
    };

    explicit RequestLimiter(off_t limit)
        : limit_(limit), locks_(limit > 0 ? make_lock_file() : FileDescriptor{}) {}
    ~RequestLimiter() = default;
    RequestLimiter(const RequestLimiter&) = delete;
    RequestLimiter& operator=(const RequestLimiter&) = delete;
    RequestLimiter(RequestLimiter&&) = delete;
    RequestLimiter& operator=(RequestLimiter&&) = delete;

    std::optional<Slot> try_acquire() {
        if (limit_ == 0) {
            return Slot(nullptr, 0);
        }

        // One POSIX record lock per slot. Locks belong to each worker process and
        // the kernel releases them even if that worker exits without running destructors.
        for (off_t index = 0; index < limit_; ++index) {
            const auto [entry, inserted] = held_.insert(index);
            if (!inserted) {
                continue;
            }
            if (set_lock(index, F_WRLCK) == 0) {
                return Slot(this, index);
            }
            const int error = errno;
            held_.erase(entry);
            if (error != EACCES && error != EAGAIN) {
                throw_system_error("acquire request slot", error);
            }
        }
        return std::nullopt;
    }

private:
    static FileDescriptor make_lock_file() {
        auto path = (std::filesystem::temp_directory_path() / "sshserve-XXXXXX").string();
        FileDescriptor file(mkstemp(path.data()));
        if (!file) {
            throw_system_error("create request lock file", errno);
        }
        if (unlink(path.c_str()) < 0) {
            throw_system_error("unlink request lock file", errno);
        }
        set_close_on_exec(file);
        return file;
    }

    int set_lock(off_t index, short type) const {
        struct flock lock{};
        lock.l_type = type;
        lock.l_whence = SEEK_SET;
        lock.l_start = index;
        lock.l_len = 1;
        int result;
        do {
            result = fcntl(locks_.get(), F_SETLK, &lock);
        } while (result < 0 && errno == EINTR);
        return result;
    }

    void release(off_t index) noexcept {
        if (set_lock(index, F_UNLCK) < 0) {
            std::cerr << "[client] could not release request slot (errno " << errno << ")\n";
            return;
        }
        held_.erase(index);
    }

    const off_t limit_;
    FileDescriptor locks_;
    std::set<off_t> held_;
};

struct ChannelProgress {
    bool progressed;
    bool finished;
};

// SFTP version 3

namespace sftp {

constexpr std::uint32_t max_packet_size = 1024 * 1024;
constexpr std::uint32_t max_data_size = max_packet_size - 64;
constexpr std::uint32_t attribute_flags = SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_UIDGID |
    SSH_FILEXFER_ATTR_PERMISSIONS | SSH_FILEXFER_ATTR_ACMODTIME;

class PacketReader {
public:
    explicit PacketReader(const std::span<const char>& data) : data_(data) {}

    std::uint8_t byte() {
        return static_cast<std::uint8_t>(take(1).front());
    }

    template<std::unsigned_integral Number>
    Number number() {
        Number value = 0;
        for (const unsigned char byte : take(sizeof(value))) {
            value = static_cast<Number>((value << 8) | byte);
        }
        return value;
    }

    std::span<const char> bytes() {
        return take(number<std::uint32_t>());
    }

    std::string_view text() {
        const auto value = bytes();
        return {value.data(), value.size()};
    }

    std::string path() {
        const auto value = text();
        if (value.find('\0') != std::string_view::npos) {
            throw std::invalid_argument("NUL in SFTP path");
        }
        return std::string(value);
    }

    std::uint64_t handle() {
        PacketReader value(bytes());
        const auto id = value.number<std::uint64_t>();
        value.require_end();
        return id;
    }

    void require_end() const {
        if (!data_.empty()) {
            throw std::invalid_argument("unexpected SFTP packet data");
        }
    }

private:
    std::span<const char> take(std::size_t size) {
        if (data_.size() < size) {
            throw std::invalid_argument("truncated SFTP packet");
        }
        const auto value = data_.first(size);
        data_ = data_.subspan(size);
        return value;
    }

    std::span<const char> data_;
};

class PacketWriter {
public:
    explicit PacketWriter(std::uint8_t type, std::uint32_t id_or_version) {
        data_.reserve(64);
        data_.resize(5);
        data_[4] = static_cast<char>(type);
        number(id_or_version);
    }
    ~PacketWriter() = default;
    PacketWriter(const PacketWriter&) = delete;
    PacketWriter& operator=(const PacketWriter&) = delete;
    PacketWriter(PacketWriter&&) noexcept = default;
    PacketWriter& operator=(PacketWriter&&) noexcept = default;

    template<std::unsigned_integral Number>
    void number(Number value) {
        for (const auto index : std::views::iota(std::size_t{0}, sizeof(value)) | std::views::reverse) {
            data_.push_back(static_cast<char>((value >> (index * 8)) & 0xff));
        }
    }

    void bytes(const std::span<const char>& value) {
        number(static_cast<std::uint32_t>(value.size()));
        data_.insert(data_.end(), value.begin(), value.end());
    }

    void text(const std::string_view& value) {
        bytes({value.data(), value.size()});
    }

    std::vector<char> finish() && {
        const auto size = static_cast<std::uint32_t>(data_.size() - 4);
        auto header = data_.begin();
        for (const auto shift : {24, 16, 8, 0}) {
            *header++ = static_cast<char>((size >> shift) & 0xff);
        }
        return std::move(data_);
    }

private:
    std::vector<char> data_;
};

struct Attributes {
    std::uint32_t flags;
    std::uint64_t size;
    std::uint32_t uid;
    std::uint32_t gid;
    std::uint32_t permissions;
    std::uint32_t access_time;
    std::uint32_t modification_time;
};

Attributes read_attributes(PacketReader& reader) {
    Attributes attr{};
    attr.flags = reader.number<std::uint32_t>();
    if (attr.flags & ~(attribute_flags | SSH_FILEXFER_ATTR_EXTENDED)) {
        throw std::invalid_argument("unknown SFTP attribute flags");
    }
    if (attr.flags & SSH_FILEXFER_ATTR_SIZE) {
        attr.size = reader.number<std::uint64_t>();
    }
    if (attr.flags & SSH_FILEXFER_ATTR_UIDGID) {
        attr.uid = reader.number<std::uint32_t>();
        attr.gid = reader.number<std::uint32_t>();
    }
    if (attr.flags & SSH_FILEXFER_ATTR_PERMISSIONS) {
        attr.permissions = reader.number<std::uint32_t>();
    }
    if (attr.flags & SSH_FILEXFER_ATTR_ACMODTIME) {
        attr.access_time = reader.number<std::uint32_t>();
        attr.modification_time = reader.number<std::uint32_t>();
    }
    if (attr.flags & SSH_FILEXFER_ATTR_EXTENDED) {
        const auto count = reader.number<std::uint32_t>();
        for (const auto index : std::views::iota(std::uint32_t{0}, count)) {
            (void)index;
            reader.bytes();
            reader.bytes();
        }
    }
    return attr;
}

std::uint32_t file_time(time_t value) {
    return std::in_range<std::uint32_t>(value) ? static_cast<std::uint32_t>(value)
           : value < 0 ? 0 : std::numeric_limits<std::uint32_t>::max();
}

void write_attributes(PacketWriter& reply, const struct stat& info) {
    reply.number(attribute_flags);
    reply.number(static_cast<std::uint64_t>(info.st_size));
    reply.number(static_cast<std::uint32_t>(info.st_uid));
    reply.number(static_cast<std::uint32_t>(info.st_gid));
    reply.number(static_cast<std::uint32_t>(info.st_mode));
    reply.number(file_time(info.st_atime));
    reply.number(file_time(info.st_mtime));
}

off_t file_offset(std::uint64_t offset) {
    if (!std::in_range<off_t>(offset)) {
        throw_system_error("SFTP file offset", EOVERFLOW);
    }
    return static_cast<off_t>(offset);
}

void check_system(int result, const char* operation) {
    if (result < 0) {
        throw_system_error(operation, errno);
    }
}

void apply_attributes(const Attributes& attr, const char* path, int descriptor) {
    const bool by_path = path != nullptr;
    if (attr.flags & SSH_FILEXFER_ATTR_SIZE) {
        const off_t size = file_offset(attr.size);
        check_system(by_path ? truncate(path, size) : ftruncate(descriptor, size), "set file size");
    }
    if (attr.flags & SSH_FILEXFER_ATTR_UIDGID) {
        const auto uid = static_cast<uid_t>(attr.uid);
        const auto gid = static_cast<gid_t>(attr.gid);
        check_system(by_path ? chown(path, uid, gid) : fchown(descriptor, uid, gid), "set file owner");
    }
    if (attr.flags & SSH_FILEXFER_ATTR_PERMISSIONS) {
        const auto mode = static_cast<mode_t>(attr.permissions & 07777u);
        check_system(by_path ? chmod(path, mode) : fchmod(descriptor, mode), "set file permissions");
    }
    if (attr.flags & SSH_FILEXFER_ATTR_ACMODTIME) {
        const timespec times[] = {{static_cast<time_t>(attr.access_time), 0},
                                  {static_cast<time_t>(attr.modification_time), 0}};
        check_system(by_path ? utimensat(AT_FDCWD, path, times, 0) : futimens(descriptor, times),
                     "set file times");
    }
}

struct CloseDirectory {
    void operator()(DIR* directory) const noexcept {
        closedir(directory);
    }
};

using Directory = std::unique_ptr<DIR, CloseDirectory>;

class OpenFile {
public:
    explicit OpenFile(FileDescriptor&& descriptor, bool append)
        : descriptor(std::move(descriptor)), append(append) {}
    ~OpenFile() = default;
    OpenFile(const OpenFile&) = delete;
    OpenFile& operator=(const OpenFile&) = delete;
    OpenFile(OpenFile&&) noexcept = default;
    OpenFile& operator=(OpenFile&&) noexcept = default;

    FileDescriptor descriptor;
    bool append;
};

using Handle = std::variant<OpenFile, Directory>;

PacketWriter status(std::uint32_t id, std::uint32_t code = SSH_FX_OK, const std::string_view& message = {}) {
    PacketWriter reply(SSH_FXP_STATUS, id);
    reply.number(code);
    reply.text(message);
    reply.text("");
    return reply;
}

PacketWriter name_reply(std::uint32_t id, const std::string_view& name) {
    PacketWriter reply(SSH_FXP_NAME, id);
    reply.number(std::uint32_t{1});
    reply.text(name);
    reply.text(name);
    reply.number(std::uint32_t{0});
    return reply;
}

std::string long_name(const std::string_view& name, const struct stat& info) {
    std::string mode = "----------";
    if (S_ISDIR(info.st_mode)) {
        mode.front() = 'd';
    } else if (S_ISLNK(info.st_mode)) {
        mode.front() = 'l';
    }
    constexpr std::string_view permissions = "rwxrwxrwx";
    for (const auto index : std::views::iota(std::size_t{0}, permissions.size())) {
        if (info.st_mode & (0400u >> index)) {
            mode[index + 1] = permissions[index];
        }
    }
    if (info.st_mode & S_ISUID) {
        mode[3] = mode[3] == 'x' ? 's' : 'S';
    }
    if (info.st_mode & S_ISGID) {
        mode[6] = mode[6] == 'x' ? 's' : 'S';
    }
    if (info.st_mode & S_ISVTX) {
        mode[9] = mode[9] == 'x' ? 't' : 'T';
    }
    const auto modified = info.st_mtime;
    std::tm local_time{};
    std::array<char, 32> date{};
    if (localtime_r(&modified, &local_time) != nullptr) {
        std::strftime(date.data(), date.size(), "%b %e %H:%M", &local_time);
    }
    return mode + ' ' + std::to_string(info.st_nlink) + ' ' + std::to_string(info.st_uid) + ' ' +
           std::to_string(info.st_gid) + ' ' + std::to_string(info.st_size) + ' ' + date.data() +
           ' ' + std::string(name);
}

struct AwaitingInit {};

class Requests {
public:
    explicit Requests() : next_handle_(1) {}
    ~Requests() = default;
    Requests(const Requests&) = delete;
    Requests& operator=(const Requests&) = delete;
    Requests(Requests&&) = delete;
    Requests& operator=(Requests&&) = delete;

    PacketWriter reply(std::uint8_t type, std::uint32_t id, PacketReader& request) {
        try {
            return dispatch(type, id, request);
        } catch (const std::invalid_argument& error) {
            return status(id, SSH_FX_BAD_MESSAGE, error.what());
        } catch (const std::system_error& error) {
            const auto value = error.code().value();
            if (value == ENOENT || value == ENOTDIR) {
                return status(id, SSH_FX_NO_SUCH_FILE, error.what());
            }
            if (value == EACCES || value == EPERM) {
                return status(id, SSH_FX_PERMISSION_DENIED, error.what());
            }
            return status(id, SSH_FX_FAILURE, error.what());
        }
    }

private:
    template<typename Value>
    PacketWriter add_handle(std::uint32_t id, Value&& value) {
        const auto key = next_handle_++;
        handles_.emplace(key, std::forward<Value>(value));
        PacketWriter reply(SSH_FXP_HANDLE, id);
        reply.number(std::uint32_t{sizeof(key)});
        reply.number(key);
        return reply;
    }

    auto find_handle(std::uint64_t key) {
        const auto position = handles_.find(key);
        if (position == handles_.end()) {
            throw_system_error("unknown SFTP handle", EBADF);
        }
        return position;
    }

    template<typename Value>
    Value& get_handle(std::uint64_t key) {
        auto* handle = std::get_if<Value>(&find_handle(key)->second);
        if (handle == nullptr) {
            throw_system_error("wrong type of SFTP handle", EBADF);
        }
        return *handle;
    }

    int descriptor(std::uint64_t key) {
        auto& handle = find_handle(key)->second;
        if (const auto* file = std::get_if<OpenFile>(&handle)) {
            return file->descriptor.get();
        }
        const int fd = dirfd(std::get<Directory>(handle).get());
        check_system(fd, "get directory descriptor");
        return fd;
    }

    PacketWriter open_file(std::uint32_t id, PacketReader& request) {
        const auto path = request.path();
        const auto flags = request.number<std::uint32_t>();
        const auto attr = read_attributes(request);
        request.require_end();
        int options = O_CLOEXEC | O_NONBLOCK;
        if (flags & SSH_FXF_WRITE) {
            options |= (flags & SSH_FXF_READ) ? O_RDWR : O_WRONLY;
        } else {
            options |= O_RDONLY;
        }
        if (flags & SSH_FXF_APPEND) {
            options |= O_APPEND;
        }
        if (flags & SSH_FXF_CREAT) {
            options |= O_CREAT;
        }
        if (flags & SSH_FXF_TRUNC) {
            options |= O_TRUNC;
        }
        if (flags & SSH_FXF_EXCL) {
            options |= O_EXCL;
        }
        const mode_t mode = attr.flags & SSH_FILEXFER_ATTR_PERMISSIONS ? attr.permissions & 07777u : 0666u;
        FileDescriptor fd(open(path.c_str(), options, mode));
        check_system(fd.get(), "open file");
        return add_handle(id, OpenFile(std::move(fd), flags & SSH_FXF_APPEND));
    }

    PacketWriter read_file(std::uint32_t id, PacketReader& request) {
        const int fd = get_handle<OpenFile>(request.handle()).descriptor.get();
        const off_t offset = file_offset(request.number<std::uint64_t>());
        const auto length = std::min(request.number<std::uint32_t>(), max_data_size);
        request.require_end();
        std::vector<char> data(length);
        if (!data.empty()) {
            ssize_t count;
            do {
                count = pread(fd, data.data(), data.size(), offset);
            } while (count < 0 && errno == EINTR);
            if (count < 0) {
                throw_system_error("read file", errno);
            }
            if (count == 0) {
                return status(id, SSH_FX_EOF, "End of file");
            }
            data.resize(static_cast<std::size_t>(count));
        }
        PacketWriter reply(SSH_FXP_DATA, id);
        reply.bytes(data);
        return reply;
    }

    PacketWriter write_file(std::uint32_t id, PacketReader& request) {
        const auto& file = get_handle<OpenFile>(request.handle());
        const auto offset = request.number<std::uint64_t>();
        auto data = request.bytes();
        request.require_end();
        off_t position = file.append ? 0 : file_offset(offset);
        if (!file.append && data.size() > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max() - position)) {
            throw_system_error("write file offset", EOVERFLOW);
        }
        while (!data.empty()) {
            const auto size = file.append ? write(file.descriptor.get(), data.data(), data.size())
                              : pwrite(file.descriptor.get(), data.data(), data.size(), position);
            if (size < 0 && errno == EINTR) {
                continue;
            }
            if (size <= 0) {
                throw_system_error("write file", size == 0 ? EIO : errno);
            }
            if (!file.append) {
                position += size;
            }
            data = data.subspan(static_cast<std::size_t>(size));
        }
        return status(id);
    }

    PacketWriter read_directory(std::uint32_t id, DIR* directory) {
        std::vector<std::pair<std::string, struct stat>> entries;
        while (entries.size() < 64) {
            errno = 0;
            const auto* entry = readdir(directory);
            if (entry == nullptr) {
                if (errno != 0) {
                    throw_system_error("read directory", errno);
                }
                break;
            }
            const std::string_view name(entry->d_name);
            if (name == "." || name == "..") {
                continue;
            }
            struct stat info{};
            if (fstatat(dirfd(directory), entry->d_name, &info, AT_SYMLINK_NOFOLLOW) < 0) {
                if (errno == ENOENT) {
                    continue; // Entry disappeared after readdir.
                }
                throw_system_error("stat directory entry", errno);
            }
            entries.emplace_back(name, info);
        }
        if (entries.empty()) {
            return status(id, SSH_FX_EOF, "End of directory");
        }
        PacketWriter reply(SSH_FXP_NAME, id);
        reply.number(static_cast<std::uint32_t>(entries.size()));
        for (const auto& [name, info] : entries) {
            reply.text(name);
            reply.text(long_name(name, info));
            write_attributes(reply, info);
        }
        return reply;
    }

    PacketWriter read_link(std::uint32_t id, const std::string& path) {
        std::vector<char> target(256);
        while (target.size() <= max_data_size) {
            const auto length = readlink(path.c_str(), target.data(), target.size());
            if (length < 0) {
                throw_system_error("read symbolic link", errno);
            }
            if (static_cast<std::size_t>(length) < target.size()) {
                return name_reply(id, {target.data(), static_cast<std::size_t>(length)});
            }
            target.resize(target.size() * 2);
        }
        throw_system_error("read symbolic link", ENAMETOOLONG);
    }

    PacketWriter extended(std::uint32_t id, PacketReader& request) {
        const auto extension = request.text();
        if (extension == "posix-rename@openssh.com" || extension == "hardlink@openssh.com") {
            const auto source = request.path();
            const auto destination = request.path();
            request.require_end();
            if (extension == "posix-rename@openssh.com") {
                check_system(rename(source.c_str(), destination.c_str()), "rename file");
            } else {
                check_system(link(source.c_str(), destination.c_str()), "create hard link");
            }
            return status(id);
        }
        if (extension == "fsync@openssh.com") {
            const int fd = get_handle<OpenFile>(request.handle()).descriptor.get();
            request.require_end();
            check_system(fsync(fd), "sync file");
            return status(id);
        }
        if (extension == "statvfs@openssh.com" || extension == "fstatvfs@openssh.com") {
            struct statvfs info{};
            if (extension == "statvfs@openssh.com") {
                const auto path = request.path();
                request.require_end();
                check_system(statvfs(path.c_str(), &info), "stat filesystem");
            } else {
                const int fd = descriptor(request.handle());
                request.require_end();
                check_system(fstatvfs(fd, &info), "stat filesystem");
            }
            PacketWriter reply(SSH_FXP_EXTENDED_REPLY, id);
            const std::uint64_t flags = ((info.f_flag & ST_RDONLY) ? 1u : 0u) |
                                        ((info.f_flag & ST_NOSUID) ? 2u : 0u);
            const std::uint64_t fields[] = {info.f_bsize, info.f_frsize, info.f_blocks, info.f_bfree,
                                           info.f_bavail, info.f_files, info.f_ffree, info.f_favail,
                                           info.f_fsid, flags, info.f_namemax};
            for (const auto value : fields) {
                reply.number(value);
            }
            return reply;
        }
        return status(id, SSH_FX_OP_UNSUPPORTED, "Unsupported SFTP extension");
    }

    PacketWriter dispatch(std::uint8_t type, std::uint32_t id, PacketReader& request) {
        switch (type) {
        case SSH_FXP_OPEN:
            return open_file(id, request);
        case SSH_FXP_READ:
            return read_file(id, request);
        case SSH_FXP_WRITE:
            return write_file(id, request);
        case SSH_FXP_CLOSE: {
            const auto handle = find_handle(request.handle());
            request.require_end();
            Handle value = std::move(handle->second);
            handles_.erase(handle);
            if (auto* file = std::get_if<OpenFile>(&value)) {
                check_system(close(file->descriptor.release()), "close file");
            } else {
                check_system(closedir(std::get<Directory>(value).release()), "close directory");
            }
            return status(id);
        }
        case SSH_FXP_STAT:
        case SSH_FXP_LSTAT:
        case SSH_FXP_FSTAT: {
            struct stat info{};
            if (type == SSH_FXP_FSTAT) {
                const int fd = descriptor(request.handle());
                request.require_end();
                check_system(fstat(fd, &info), "stat handle");
            } else {
                const auto path = request.path();
                request.require_end();
                check_system(type == SSH_FXP_STAT ? stat(path.c_str(), &info) : lstat(path.c_str(), &info),
                             "stat path");
            }
            PacketWriter reply(SSH_FXP_ATTRS, id);
            write_attributes(reply, info);
            return reply;
        }
        case SSH_FXP_SETSTAT:
        case SSH_FXP_FSETSTAT: {
            const auto path = type == SSH_FXP_SETSTAT ? std::optional(request.path()) : std::nullopt;
            const int fd = path ? -1 : descriptor(request.handle());
            const auto attr = read_attributes(request);
            request.require_end();
            apply_attributes(attr, path ? path->c_str() : nullptr, fd);
            return status(id);
        }
        case SSH_FXP_OPENDIR: {
            const auto path = request.path();
            request.require_end();
            Directory directory(opendir(path.c_str()));
            if (!directory) {
                throw_system_error("open directory", errno);
            }
            return add_handle(id, std::move(directory));
        }
        case SSH_FXP_READDIR: {
            auto& directory = get_handle<Directory>(request.handle());
            request.require_end();
            return read_directory(id, directory.get());
        }
        case SSH_FXP_MKDIR: {
            const auto path = request.path();
            const auto attr = read_attributes(request);
            request.require_end();
            const mode_t mode = attr.flags & SSH_FILEXFER_ATTR_PERMISSIONS ? attr.permissions & 07777u : 0777u;
            check_system(mkdir(path.c_str(), mode), "make directory");
            apply_attributes(attr, path.c_str(), -1);
            return status(id);
        }
        case SSH_FXP_REMOVE:
        case SSH_FXP_RMDIR: {
            const auto path = request.path();
            request.require_end();
            check_system(type == SSH_FXP_REMOVE ? unlink(path.c_str()) : rmdir(path.c_str()), "remove path");
            return status(id);
        }
        case SSH_FXP_RENAME:
        case SSH_FXP_SYMLINK: {
            // SFTP v3 clients use the OpenSSH order for SYMLINK, with the target first.
            const auto source = request.path();
            const auto destination = request.path();
            request.require_end();
            check_system(type == SSH_FXP_RENAME ? rename(source.c_str(), destination.c_str())
                                                : symlink(source.c_str(), destination.c_str()),
                         type == SSH_FXP_RENAME ? "rename path" : "create symbolic link");
            return status(id);
        }
        case SSH_FXP_READLINK: {
            const auto path = request.path();
            request.require_end();
            return read_link(id, path);
        }
        case SSH_FXP_REALPATH: {
            const auto path = request.path();
            request.require_end();
            const std::unique_ptr<char, decltype(&std::free)> resolved(
                realpath(path.empty() ? "." : path.c_str(), nullptr), std::free);
            if (!resolved) {
                throw_system_error("resolve path", errno);
            }
            return name_reply(id, resolved.get());
        }
        case SSH_FXP_EXTENDED:
            return extended(id, request);
        default:
            return status(id, SSH_FX_OP_UNSUPPORTED, "Unsupported SFTP request");
        }
    }

    std::map<std::uint64_t, Handle> handles_;
    std::uint64_t next_handle_;
};

class Session {
public:
    explicit Session() : header_{}, received_(0), sent_(0), closing_(false) {}
    ~Session() = default;
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&) = delete;
    Session& operator=(Session&&) = delete;

    ChannelProgress step(ssh_session session, ssh_channel channel) {
        if (!reply_.empty()) {
            if ((ssh_get_poll_flags(session) & SSH_WRITE_PENDING) || ssh_channel_window_size(channel) == 0) {
                return {};
            }
            const int count = ssh_channel_write(channel, reply_.data() + sent_, reply_.size() - sent_);
            check_transport(count, session);
            if (count > 0) {
                sent_ += static_cast<std::size_t>(count);
                if (sent_ == reply_.size()) {
                    reply_.clear();
                    sent_ = 0;
                }
                return {true, false};
            }
            return {};
        }
        if (closing_) {
            const int result = ssh_channel_close(channel);
            check_transport(result, session);
            return result == SSH_OK ? ChannelProgress{true, true} : ChannelProgress{};
        }

        auto target = request_.empty() ? std::span<char>(header_) : std::span<char>(request_);
        const int count = ssh_channel_read_nonblocking(channel, target.data() + received_,
                                                       target.size() - received_, 0);
        if (count == SSH_EOF || (count == 0 && ssh_channel_is_eof(channel))) {
            if (!request_.empty() || received_ != 0) {
                throw std::runtime_error("SFTP channel closed during a packet");
            }
            check_transport(ssh_channel_request_send_exit_status(channel, 0), session);
            closing_ = true;
            return {true, false};
        }
        check_transport(count, session);
        if (count <= 0) {
            return {};
        }
        received_ += static_cast<std::size_t>(count);
        if (received_ == target.size()) {
            received_ = 0;
            if (request_.empty()) {
                const auto size = PacketReader(header_).number<std::uint32_t>();
                if (size == 0 || size > max_packet_size) {
                    throw std::runtime_error("invalid SFTP packet size");
                }
                request_.resize(size);
            } else {
                reply_ = make_reply(request_).finish();
                request_.clear();
            }
        }
        return {true, false};
    }

private:
    static void check_transport(int result, ssh_session session) {
        if (result < 0 && result != SSH_AGAIN) {
            throw std::runtime_error(std::string("SFTP transport: ") + ssh_get_error(session));
        }
    }

    PacketWriter make_reply(const std::span<const char>& data) {
        PacketReader request(data);
        const auto type = request.byte();
        if (auto* requests = std::get_if<Requests>(&state_)) {
            const auto id = request.number<std::uint32_t>();
            return requests->reply(type, id, request);
        }
        if (type != SSH_FXP_INIT || request.number<std::uint32_t>() < 3) {
            throw std::runtime_error("SFTP client must support protocol version 3");
        }

        PacketWriter version(SSH_FXP_VERSION, 3);
        version.text("posix-rename@openssh.com");
        version.text("1");
        version.text("hardlink@openssh.com");
        version.text("1");
        version.text("fsync@openssh.com");
        version.text("1");
        for (const auto extension : {"statvfs@openssh.com", "fstatvfs@openssh.com"}) {
            version.text(extension);
            version.text("2");
        }
        state_.emplace<Requests>();
        return version;
    }

    std::variant<AwaitingInit, Requests> state_;
    std::array<char, 4> header_;
    std::vector<char> request_;
    std::vector<char> reply_;
    std::size_t received_;
    std::size_t sent_;
    bool closing_;
};

} // namespace sftp

// SSH server and outbound tunnel

class SessionSettings {
public:
    explicit SessionSettings() = default;
    ~SessionSettings() = default;
    SessionSettings(const SessionSettings&) = default;
    SessionSettings& operator=(const SessionSettings&) = default;
    SessionSettings(SessionSettings&&) noexcept = default;
    SessionSettings& operator=(SessionSettings&&) noexcept = default;

    bool requires_password() const {
        return username.has_value() && password.has_value();
    }

    std::optional<std::string> username;
    std::optional<std::string> password;
    std::string shell;
    std::filesystem::path authorized_keys_path;
};

// Canonical base64 encoding of a public key's wire format, matching the form
// stored in an OpenSSH authorized_keys file.
std::string export_public_key_base64(const ssh_key key) {
    char* encoded = nullptr;
    if (ssh_pki_export_pubkey_base64(key, &encoded) != SSH_OK || encoded == nullptr) {
        return {};
    }
    std::string result(encoded);
    ssh_string_free_char(encoded);
    return result;
}

// Parse OpenSSH authorized_keys entries, keeping the base64 public-key blob of
// each line. Blank lines, comments, and the optional leading options field are
// ignored.
std::vector<std::string> read_authorized_keys(const std::filesystem::path& path) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("could not read authorized keys " + path.string());
    }
    std::vector<std::string> keys;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (const auto comment = line.find('#'); comment != std::string::npos) {
            line.erase(comment);
        }
        std::istringstream fields(line);
        std::string field;
        while (fields >> field) {
            if (ssh_key_type_from_name(field.c_str()) == SSH_KEYTYPE_UNKNOWN) {
                continue;
            }
            std::string encoded;
            if (fields >> encoded) {
                keys.push_back(std::move(encoded));
            }
            break;
        }
    }
    return keys;
}

bool key_is_authorized(const std::vector<std::string>& authorized_keys, const ssh_key key) {
    if (key == nullptr) {
        return false;
    }
    const std::string encoded = export_public_key_base64(key);
    return !encoded.empty() && std::ranges::find(authorized_keys, encoded) != authorized_keys.end();
}

class RemoteSettings {
public:
    explicit RemoteSettings() : port(22), ciphers() {}
    ~RemoteSettings() = default;
    RemoteSettings(const RemoteSettings&) = delete;
    RemoteSettings& operator=(const RemoteSettings&) = delete;
    RemoteSettings(RemoteSettings&&) noexcept = default;
    RemoteSettings& operator=(RemoteSettings&&) noexcept = default;

    std::optional<std::string> host;
    int port;
    std::optional<int> listening_port;
    std::optional<std::string> username;
    std::optional<std::string> password;
    std::optional<std::string> ed25519_key;
    std::optional<std::string> rsa_key;
    std::string ciphers;
};

using SessionHandle = std::unique_ptr<ssh_session_struct, decltype(&ssh_free)>;
using ChannelHandle = std::unique_ptr<ssh_channel_struct, decltype(&ssh_channel_free)>;
using EventHandle = std::unique_ptr<ssh_event_struct, decltype(&ssh_event_free)>;
using BindHandle = std::unique_ptr<ssh_bind_struct, decltype(&ssh_bind_free)>;
using KeyHandle = std::unique_ptr<ssh_key_struct, decltype(&ssh_key_free)>;
using ForwardAddress = std::pair<std::string, int>;

void check_ssh(int result, ssh_session session, const std::string& operation) {
    if (result != SSH_OK) {
        throw std::runtime_error(operation + ": " + ssh_get_error(session));
    }
}

pollfd transport_poll(ssh_session session) {
    const int flags = ssh_get_poll_flags(session);
    const auto events = static_cast<short>(POLLIN | ((flags & SSH_WRITE_PENDING) ? POLLOUT : 0));
    return {ssh_get_fd(session), events, 0};
}

void wait_for_io(pollfd* descriptors, nfds_t count, int timeout) {
    if (poll(descriptors, count, timeout) < 0 && errno != EINTR) {
        throw_system_error("poll connection", errno);
    }
}

void add_poll(std::vector<pollfd>& descriptors, const FileDescriptor& descriptor, short events) {
    if (descriptor) {
        descriptors.push_back({descriptor.get(), events, 0});
    }
}

bool valid_port(int port) {
    return std::in_range<std::uint16_t>(port);
}

class Buffer {
public:
    explicit Buffer() : data_{}, offset_(0), length_(0) {}
    ~Buffer() = default;
    Buffer(const Buffer&) = delete;
    Buffer& operator=(const Buffer&) = delete;
    Buffer(Buffer&&) noexcept = default;
    Buffer& operator=(Buffer&&) noexcept = default;

    bool empty() const {
        return offset_ == length_;
    }

    template<typename Reader>
    int fill(const Reader& reader) {
        const int result = reader(data_.data(), data_.size());
        if (result > 0) {
            offset_ = 0;
            length_ = result;
        }
        return result;
    }

    template<typename Writer>
    int drain(const Writer& writer) {
        const int result = writer(data_.data() + offset_, length_ - offset_);
        if (result > 0) {
            offset_ += result;
        }
        return result;
    }

private:
    std::array<char, 32768> data_;
    int offset_;
    int length_;
};

enum class StreamType { pipes, terminal, socket };

class Relay {
public:
    explicit Relay(ProcessStreams&& streams, StreamType type)
        : input_(std::move(streams.input)), output_(std::move(streams.output)),
          error_(std::move(streams.error)), child_(std::move(streams.child)), type_(type),
          output_deadline_(Clock::time_point::max()), exit_sent_(false), eof_sent_(false) {}

    explicit Relay(FileDescriptor&& socket)
        : input_(socket.duplicate()), output_(std::move(socket)), type_(StreamType::socket),
          output_deadline_(Clock::time_point::max()), exit_sent_(false), eof_sent_(false) {}

    ~Relay() = default;
    Relay(const Relay&) = delete;
    Relay& operator=(const Relay&) = delete;
    Relay(Relay&&) = delete;
    Relay& operator=(Relay&&) = delete;

    int terminal() const {
        return type_ == StreamType::terminal ? output_.get() : -1;
    }

    std::optional<ProcessStreams> release_process() {
        if (!child_ || exit_status_) {
            return std::nullopt;
        }
        ProcessStreams process;
        process.child = std::move(*child_);
        process.output = std::move(output_);
        process.error = std::move(error_);
        child_.reset();
        return process;
    }

    ChannelProgress step(ssh_session session, ssh_channel channel) {
        bool progress = pump_input(session, channel);
        progress |= pump_output(session, channel, output_, outgoing_, false);
        progress |= pump_output(session, channel, error_, outgoing_error_, true);
        if (child_ && !exit_status_) {
            exit_status_ = child_->poll_status();
            if (exit_status_) {
                output_deadline_ = Clock::now() + 1s;
            }
        }

        if (output_ || error_ || !outgoing_.empty() || !outgoing_error_.empty()) {
            return {progress, false};
        }
        if (child_ && !exit_status_) {
            return {progress, false};
        }
        if (exit_status_ && !exit_sent_) {
            check_ssh(ssh_channel_request_send_exit_status(channel, *exit_status_), session,
                      "send exit status");
            exit_sent_ = true;
        }
        if (!eof_sent_) {
            const int result = ssh_channel_send_eof(channel);
            if (result != SSH_AGAIN) {
                check_ssh(result, session, "send channel EOF");
            }
            eof_sent_ = true;
        }
        if (child_ || !input_) {
            const int result = ssh_channel_close(channel);
            if (result == SSH_AGAIN) {
                return {progress, false};
            }
            check_ssh(result, session, "close channel");
            return {true, true};
        }
        return {progress, false};
    }

    void poll_descriptors(std::vector<pollfd>& descriptors) const {
        if (!incoming_.empty()) {
            add_poll(descriptors, input_, POLLOUT);
        }
        if (outgoing_.empty()) {
            add_poll(descriptors, output_, POLLIN);
        }
        if (outgoing_error_.empty()) {
            add_poll(descriptors, error_, POLLIN);
        }
    }

private:
    bool pump_input(ssh_session session, ssh_channel channel) {
        if (!input_) {
            return false;
        }

        bool progress = false;
        if (incoming_.empty()) {
            const int result = incoming_.fill([channel](char* data, std::uint32_t length) {
                return ssh_channel_read_nonblocking(channel, data, length, 0);
            });
            if (result == SSH_ERROR) {
                throw std::runtime_error(std::string("read SSH channel: ") + ssh_get_error(session));
            }
            if (result == SSH_EOF || (result == 0 && ssh_channel_is_eof(channel))) {
                if (type_ == StreamType::socket) {
                    // Keep relaying the reply after the client has half-closed its write side.
                    if (shutdown(input_.get(), SHUT_WR) < 0 && errno != ENOTCONN) {
                        throw_system_error("shut down TCP write side", errno);
                    }
                }
                input_.reset();
                return true;
            }
            progress = result > 0;
        }
        if (incoming_.empty()) {
            return progress;
        }

        const int written = incoming_.drain([this](const char* data, int length) {
            return write(input_.get(), data, length);
        });
        if (written < 0) {
            if (errno == EPIPE || (type_ == StreamType::terminal && errno == EIO)) {
                input_.reset();
                return true;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                throw_system_error("write relayed input", errno);
            }
        }
        return progress || written > 0;
    }

    bool pump_output(ssh_session session, ssh_channel channel, FileDescriptor& source,
                     Buffer& buffer, bool extended) {
        bool progress = false;
        if (source && buffer.empty()) {
            const int count = buffer.fill([&source](char* data, std::size_t capacity) {
                return read(source.get(), data, capacity);
            });
            if (count > 0) {
                progress = true;
            } else if (count == 0 || (type_ == StreamType::terminal && errno == EIO) ||
                       ((errno == EAGAIN || errno == EWOULDBLOCK) && Clock::now() >= output_deadline_)) {
                // A background descendant can keep the command's stream open after it exits.
                source.reset();
                progress = true;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                throw_system_error("read relayed output", errno);
            }
        }
        if (buffer.empty() || (ssh_get_poll_flags(session) & SSH_WRITE_PENDING) ||
            ssh_channel_window_size(channel) == 0) {
            return progress;
        }
        const int written = buffer.drain([channel, extended](const char* data, int length) {
            return extended ? ssh_channel_write_stderr(channel, data, length)
                            : ssh_channel_write(channel, data, length);
        });
        if (written < 0 && written != SSH_AGAIN) {
            throw std::runtime_error(std::string("write SSH channel: ") + ssh_get_error(session));
        }
        return progress || written > 0;
    }

    FileDescriptor input_;
    FileDescriptor output_;
    FileDescriptor error_;
    std::optional<ChildProcess> child_;
    StreamType type_;
    Buffer incoming_;
    Buffer outgoing_;
    Buffer outgoing_error_;
    std::optional<int> exit_status_;
    Clock::time_point output_deadline_;
    bool exit_sent_;
    bool eof_sent_;
};

class AwaitingRequest {
public:
    explicit AwaitingRequest() : size{24, 80, 0, 0} {}
    ~AwaitingRequest() = default;
    AwaitingRequest(const AwaitingRequest&) = delete;
    AwaitingRequest& operator=(const AwaitingRequest&) = delete;
    AwaitingRequest(AwaitingRequest&&) noexcept = default;
    AwaitingRequest& operator=(AwaitingRequest&&) noexcept = default;

    winsize size;
    std::optional<std::string> terminal_type;
};

class ReverseOpening {
public:
    explicit ReverseOpening(FileDescriptor&& socket, const ForwardAddress& destination)
        : socket(std::move(socket)), destination(destination), source(socket_address(this->socket.get(), true)) {}
    ~ReverseOpening() = default;
    ReverseOpening(const ReverseOpening&) = delete;
    ReverseOpening& operator=(const ReverseOpening&) = delete;
    ReverseOpening(ReverseOpening&&) noexcept = default;
    ReverseOpening& operator=(ReverseOpening&&) noexcept = default;

    FileDescriptor socket;
    ForwardAddress destination;
    ForwardAddress source;
};

class Channel {
public:
    explicit Channel(ssh_session session, std::optional<RequestLimiter::Slot>&& slot)
        : slot_(std::move(slot)), callbacks_{}, channel_(allocate(session)),
          state_(std::in_place_type<AwaitingRequest>), deadline_(Clock::now() + 30s),
          forward_id_(0), cancelled_(false) {
        callbacks_.userdata = this;
        callbacks_.channel_pty_request_function =
            [](ssh_session, ssh_channel, const char* term, int width, int height,
               int pixels_wide, int pixels_high, void* data) {
                return static_cast<Channel*>(data)->request_terminal(term, width, height, pixels_wide, pixels_high);
            };
        callbacks_.channel_pty_window_change_function =
            [](ssh_session, ssh_channel, int width, int height, int pixels_wide, int pixels_high, void* data) {
                return static_cast<Channel*>(data)->request_terminal(nullptr, width, height, pixels_wide, pixels_high);
            };
        ssh_callbacks_init(&callbacks_);
        check_ssh(ssh_set_channel_callbacks(channel_.get(), &callbacks_), session, "set channel callbacks");
    }

    explicit Channel(ssh_session session, const std::string& host, int port,
                     std::optional<RequestLimiter::Slot>&& slot = std::nullopt)
        : slot_(std::move(slot)), callbacks_{}, channel_(allocate(session)),
          state_(std::in_place_type<TcpConnector>, host, port), deadline_(Clock::now() + 15s),
          forward_id_(0), cancelled_(false) {}

    explicit Channel(ssh_session session, FileDescriptor&& socket, const ForwardAddress& destination,
                     unsigned long forward_id, std::optional<RequestLimiter::Slot>&& slot)
        : slot_(std::move(slot)), callbacks_{}, channel_(allocate(session)),
          state_(std::in_place_type<ReverseOpening>, std::move(socket), destination),
          deadline_(Clock::now() + 30s), forward_id_(forward_id), cancelled_(false) {}

    ~Channel() {
        // libssh may dispatch callbacks while it sends a channel-close packet.
        if (callbacks_.size != 0) {
            ssh_remove_channel_callbacks(channel_.get(), &callbacks_);
        }
    }
    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;
    Channel(Channel&&) = delete;
    Channel& operator=(Channel&&) = delete;

    ssh_channel get() const {
        return channel_.get();
    }

    bool start(const SessionSettings& settings, ssh_message message) {
        const auto* awaiting = std::get_if<AwaitingRequest>(&state_);
        if (awaiting == nullptr) {
            return false;
        }
        const auto subtype = ssh_message_subtype(message);
        if (subtype == SSH_CHANNEL_REQUEST_SUBSYSTEM) {
            const char* name = ssh_message_channel_request_subsystem(message);
            if (name == nullptr || std::string_view(name) != "sftp") {
                return false;
            }
            state_.emplace<sftp::Session>();
            return true;
        }
        std::vector<std::string> arguments{settings.shell};
        if (subtype == SSH_CHANNEL_REQUEST_SHELL) {
            arguments.emplace_back("-i");
        } else if (subtype == SSH_CHANNEL_REQUEST_EXEC) {
            const char* command = ssh_message_channel_request_command(message);
            if (command == nullptr) {
                return false;
            }
            arguments.emplace_back("-lc");
            arguments.emplace_back(command);
        } else {
            return false;
        }
        if (awaiting->terminal_type) {
            auto process = launch_process(std::move(arguments), &awaiting->size, awaiting->terminal_type->c_str());
            state_.emplace<Relay>(std::move(process),
                                  StreamType::terminal);
        } else {
            state_.emplace<Relay>(launch_process(std::move(arguments), nullptr, nullptr), StreamType::pipes);
        }
        return true;
    }

    std::optional<ProcessStreams> release_process() {
        if (auto* relay = std::get_if<Relay>(&state_)) {
            return relay->release_process();
        }
        return std::nullopt;
    }

    std::optional<RequestLimiter::Slot> release_slot() {
        auto slot = std::move(slot_);
        slot_.reset();
        return slot;
    }

    ChannelProgress step(ssh_session session) {
        if (cancelled_) {
            return {true, true};
        }
        if (auto* opening = std::get_if<ReverseOpening>(&state_)) {
            if (Clock::now() >= deadline_) {
                return {true, true};
            }
            const int result = ssh_channel_open_reverse_forward(get(), opening->destination.first.c_str(),
                                                                opening->destination.second,
                                                                opening->source.first.c_str(),
                                                                opening->source.second);
            if (result == SSH_AGAIN) {
                return {};
            }
            check_ssh(result, session, "open forwarded channel");
            // A cancel request can arrive while libssh polls for the open reply.
            if (cancelled_) {
                return {true, true};
            }
            auto socket = std::move(opening->socket);
            state_.emplace<Relay>(std::move(socket));
            return {true, false};
        }

        if (ssh_channel_is_closed(get())) {
            return {true, true};
        }
        if (auto* relay = std::get_if<Relay>(&state_)) {
            return relay->step(session, get());
        }
        if (auto* sftp_session = std::get_if<sftp::Session>(&state_)) {
            return sftp_session->step(session, get());
        }
        if (Clock::now() >= deadline_) {
            return {true, true};
        }
        if (auto* connecting = std::get_if<TcpConnector>(&state_); connecting && connecting->advance()) {
            state_.emplace<Relay>(connecting->take_socket());
            return {true, false};
        }
        return {};
    }

    void poll_descriptors(std::vector<pollfd>& descriptors) const {
        if (const auto* relay = std::get_if<Relay>(&state_)) {
            relay->poll_descriptors(descriptors);
        } else if (const auto* connecting = std::get_if<TcpConnector>(&state_)) {
            descriptors.push_back({connecting->descriptor(), POLLOUT, 0});
        }
    }

    void cancel_forward(unsigned long forward_id) {
        if (forward_id == forward_id_) {
            cancelled_ = true;
        }
    }

private:
    static ChannelHandle allocate(ssh_session session) {
        ChannelHandle channel(ssh_channel_new(session), ssh_channel_free);
        if (!channel) {
            throw std::runtime_error("allocate SSH channel");
        }
        return channel;
    }

    int request_terminal(const char* term, int width, int height, int pixels_wide, int pixels_high) noexcept {
        if (!std::in_range<unsigned short>(width) || !std::in_range<unsigned short>(height) ||
            !std::in_range<unsigned short>(pixels_wide) || !std::in_range<unsigned short>(pixels_high)) {
            return -1;
        }
        const winsize size{static_cast<unsigned short>(height), static_cast<unsigned short>(width),
                           static_cast<unsigned short>(pixels_wide), static_cast<unsigned short>(pixels_high)};
        try {
            if (auto* awaiting = std::get_if<AwaitingRequest>(&state_)) {
                awaiting->size = size;
                if (term != nullptr) {
                    awaiting->terminal_type.emplace(term);
                }
                return 0;
            }
            if (auto* relay = std::get_if<Relay>(&state_); term == nullptr && relay && relay->terminal() >= 0) {
                resize_terminal(relay->terminal(), size);
                return 0;
            }
        } catch (const std::exception& error) {
            std::cerr << "[session] " << error.what() << '\n';
        }
        return -1;
    }

    std::optional<RequestLimiter::Slot> slot_;
    ssh_channel_callbacks_struct callbacks_;
    ChannelHandle channel_;
    std::variant<AwaitingRequest, TcpConnector, ReverseOpening, Relay, sftp::Session> state_;
    Clock::time_point deadline_;
    unsigned long forward_id_;
    bool cancelled_;
};

class ReverseListener {
public:
    explicit ReverseListener(FileDescriptor&& listener, unsigned long id)
        : socket(std::move(listener)), id(id) {}
    ~ReverseListener() = default;
    ReverseListener(const ReverseListener&) = delete;
    ReverseListener& operator=(const ReverseListener&) = delete;
    ReverseListener(ReverseListener&&) = delete;
    ReverseListener& operator=(ReverseListener&&) = delete;

    FileDescriptor socket;
    unsigned long id;
};

class StoppingProcess {
public:
    explicit StoppingProcess(ProcessStreams&& process, std::optional<RequestLimiter::Slot>&& slot)
        : slot_(std::move(slot)), process_(std::move(process)),
          next_signal_time_(Clock::now() + 2s), next_signal_(0) {
        process_.child.signal_group(SIGHUP);
    }
    ~StoppingProcess() = default;
    StoppingProcess(const StoppingProcess&) = delete;
    StoppingProcess& operator=(const StoppingProcess&) = delete;
    StoppingProcess(StoppingProcess&&) = delete;
    StoppingProcess& operator=(StoppingProcess&&) = delete;

    bool exited() {
        // Keep the output pipes and PTY open so signal handlers can finish writing.
        discard_output(process_.output);
        discard_output(process_.error);
        if (process_.child.poll_status()) {
            return true;
        }
        constexpr std::array signals{SIGTERM, SIGKILL};
        if (next_signal_ < signals.size() && Clock::now() >= next_signal_time_) {
            process_.child.signal_group(signals[next_signal_++]);
            next_signal_time_ = Clock::now() + 2s;
        }
        return false;
    }

private:
    static void discard_output(FileDescriptor& descriptor) {
        if (!descriptor) {
            return;
        }
        std::array<char, 32768> discarded;
        const auto count = read(descriptor.get(), discarded.data(), discarded.size());
        if (count > 0 || (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) {
            return;
        }
        // A PTY master can report EIO after its slave closes.
        if (count < 0 && errno != EIO) {
            std::cerr << "[session] drain closing stream: " << std::system_category().message(errno) << '\n';
        }
        descriptor.reset();
    }

    std::optional<RequestLimiter::Slot> slot_;
    ProcessStreams process_;
    Clock::time_point next_signal_time_;
    std::size_t next_signal_;
};

class Connection {
public:
    explicit Connection(const SessionSettings& settings, RequestLimiter& limiter)
        : settings_(settings), limiter_(limiter), auth_{}, session_(ssh_new(), ssh_free),
          event_(ssh_event_new(), ssh_event_free), next_forward_id_(1), authenticated_(false) {
        if (!session_ || !event_) {
            throw std::runtime_error("allocate SSH connection");
        }
        auth_.userdata = this;
        auth_.auth_none_function = [](ssh_session, const char*, void* data) {
            auto& self = *static_cast<Connection*>(data);
            return self.authenticate(!self.settings_.requires_password());
        };
        auth_.auth_password_function = [](ssh_session, const char* user, const char* password, void* data) {
            auto& self = *static_cast<Connection*>(data);
            const auto& settings = self.settings_;
            return self.authenticate(!settings.requires_password() ||
                                     (user != nullptr && password != nullptr &&
                                      *settings.username == user && *settings.password == password));
        };
        auth_.auth_pubkey_function = [](ssh_session, const char* user, ssh_key pubkey, char signature, void* data) {
            auto& self = *static_cast<Connection*>(data);
            const auto& settings = self.settings_;
            if (pubkey == nullptr ||
                (settings.requires_password() && (user == nullptr || *settings.username != user))) {
                return static_cast<int>(SSH_AUTH_DENIED);
            }
            const bool open_server = !settings.requires_password();
            const bool allowed = open_server || key_is_authorized(self.authorized_keys(), pubkey);
            if (signature == SSH_PUBLICKEY_STATE_NONE) {
                // Unsigned probe: tell the client whether to bother signing.
                return allowed ? static_cast<int>(SSH_AUTH_SUCCESS)
                               : static_cast<int>(SSH_AUTH_DENIED);
            }
            if (signature == SSH_PUBLICKEY_STATE_VALID) {
                return self.authenticate(allowed);
            }
            return static_cast<int>(SSH_AUTH_DENIED);
        };
        ssh_callbacks_init(&auth_);
        check_ssh(ssh_set_server_callbacks(session_.get(), &auth_), session_.get(), "set server callbacks");
        ssh_set_auth_methods(session_.get(),
                              settings.requires_password()
                                  ? SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY
                                  : SSH_AUTH_METHOD_NONE | SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY);
        ssh_set_message_callback(session_.get(), [](ssh_session, ssh_message message, void* data) {
            return static_cast<Connection*>(data)->handle_message(message);
        }, this);
    }

    ~Connection() {
        close_transport();
    }
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&&) = delete;
    Connection& operator=(Connection&&) = delete;

    void serve(ssh_bind host_keys, FileDescriptor&& socket, const volatile std::sig_atomic_t& stopping) {
        const auto login_deadline = accept_transport(host_keys, socket, stopping);
        serve_channels(login_deadline, stopping);
        stop_processes();
    }

private:
    Clock::time_point accept_transport(ssh_bind host_keys, FileDescriptor& socket,
                                       const volatile std::sig_atomic_t& stopping) {
        auto* session = session_.get();
        const int accepted = ssh_bind_accept_fd(host_keys, session, socket.get());
        if (ssh_get_fd(session) == socket.get()) {
            socket.release();
        }
        if (accepted != SSH_OK) {
            throw std::runtime_error(std::string("initialize SSH connection: ") + ssh_get_error(host_keys));
        }
        ssh_set_blocking(session, 0);

        const auto login_deadline = Clock::now() + 30s;
        while (!stopping) {
            const int result = ssh_handle_key_exchange(session);
            if (result != SSH_AGAIN) {
                check_ssh(result, session, "exchange SSH keys");
                break;
            }
            if (Clock::now() >= login_deadline) {
                throw std::runtime_error("SSH key exchange timed out");
            }
            auto descriptor = transport_poll(session);
            wait_for_io(&descriptor, 1, 100);
        }
        check_ssh(ssh_event_add_session(event_.get(), session), session, "register SSH transport");
        return login_deadline;
    }

    void serve_channels(Clock::time_point login_deadline, const volatile std::sig_atomic_t& stopping) {
        auto* session = session_.get();
        std::vector<pollfd> descriptors;
        while (!stopping && ssh_is_connected(session)) {
            if (ssh_event_dopoll(event_.get(), 0) == SSH_ERROR) {
                if (!ssh_is_connected(session)) {
                    break;
                }
                throw std::runtime_error(std::string("poll SSH transport: ") + ssh_get_error(session));
            }
            if (!authenticated_ && Clock::now() >= login_deadline) {
                throw std::runtime_error("SSH authentication timed out");
            }
            bool progress = accept_reverse_connections();
            reap_stopped_processes();
            for (auto channel = channels_.begin(); channel != channels_.end();) {
                ChannelProgress step{};
                try {
                    step = channel->step(session);
                } catch (const std::exception& error) {
                    std::cerr << "[channel] " << error.what() << '\n';
                    step = {true, true};
                }
                progress |= step.progressed;
                if (step.finished) {
                    stop_process(*channel);
                    channel = channels_.erase(channel);
                } else {
                    ++channel;
                }
            }
            if (progress) {
                continue;
            }

            descriptors.clear();
            descriptors.push_back(transport_poll(session));
            for (const auto& [address, listener] : reverse_listeners_) {
                add_poll(descriptors, listener.socket, POLLIN);
            }
            for (const auto& channel : channels_) {
                channel.poll_descriptors(descriptors);
            }
            wait_for_io(descriptors.data(), descriptors.size(), 100);
        }
    }

    void stop_processes() {
        for (auto& channel : channels_) {
            stop_process(channel);
        }
        close_transport();
        while (!stopping_processes_.empty()) {
            reap_stopped_processes();
            if (!stopping_processes_.empty()) {
                wait_for_io(nullptr, 0, 50);
            }
        }
    }

    void close_transport() noexcept {
        // Releasing an SSH channel can poll the transport for more requests.
        ssh_set_message_callback(session_.get(), nullptr, nullptr);
        reverse_listeners_.clear();
        channels_.clear();
        if (ssh_is_connected(session_.get())) {
            ssh_disconnect(session_.get());
        }
    }

    void stop_process(Channel& channel) {
        if (auto process = channel.release_process()) {
            stopping_processes_.emplace_back(std::move(*process), channel.release_slot());
        }
    }

    void reap_stopped_processes() {
        stopping_processes_.remove_if([](StoppingProcess& process) { return process.exited(); });
    }

    // Reload the authorized keys once per connection so keys installed while the
    // server is running (for example by ssh-copy-id) take effect immediately.
    const std::vector<std::string>& authorized_keys() {
        if (!authorized_keys_) {
            std::vector<std::string> keys;
            const auto& path = settings_.authorized_keys_path;
            if (!path.empty() && std::filesystem::exists(path)) {
                try {
                    keys = read_authorized_keys(path);
                } catch (const std::exception& error) {
                    std::cerr << "[auth] " << error.what() << '\n';
                }
            }
            authorized_keys_ = std::move(keys);
        }
        return *authorized_keys_;
    }

    int authenticate(bool accepted) {
        if (accepted) {
            authenticated_ = true;
            return SSH_AUTH_SUCCESS;
        }
        return SSH_AUTH_DENIED;
    }

    int handle_message(ssh_message message) noexcept {
        try {
            const int type = ssh_message_type(message);
            if (type == SSH_REQUEST_SERVICE) {
                const char* service = ssh_message_service_service(message);
                return (service != nullptr && std::string_view(service) == "ssh-userauth" &&
                        ssh_message_service_reply_success(message) == SSH_OK) ? 0 : 1;
            }
            if (!authenticated_) {
                return 1;
            }
            if (type == SSH_REQUEST_CHANNEL_OPEN) {
                return open_channel(message);
            }
            if (type == SSH_REQUEST_CHANNEL) {
                const auto handle = ssh_message_channel_request_channel(message);
                for (auto& channel : channels_) {
                    if (channel.get() == handle && channel.start(settings_, message)) {
                        return ssh_message_channel_request_reply_success(message) == SSH_OK ? 0 : 1;
                    }
                }
            }
            if (type == SSH_REQUEST_GLOBAL) {
                return handle_forward(message);
            }
        } catch (const std::exception& error) {
            std::cerr << "[client] " << error.what() << '\n';
        }
        return 1;
    }

    int open_channel(ssh_message message) {
        const int subtype = ssh_message_subtype(message);
        auto slot = limiter_.try_acquire();
        if (!slot) {
            return 1;
        }
        if (subtype == SSH_CHANNEL_SESSION) {
            channels_.emplace_back(session_.get(), std::move(slot));
        } else if (subtype == SSH_CHANNEL_DIRECT_TCPIP) {
            const char* host = ssh_message_channel_request_open_destination(message);
            const int port = ssh_message_channel_request_open_destination_port(message);
            if (host == nullptr || !valid_port(port) || port == 0) {
                return 1;
            }
            channels_.emplace_back(session_.get(), host, port, std::move(slot));
        } else {
            return 1;
        }
        if (ssh_message_channel_request_open_reply_accept_channel(message, channels_.back().get()) != SSH_OK) {
            channels_.pop_back();
            return 1;
        }
        return 0;
    }

    int handle_forward(ssh_message message) {
        const int subtype = ssh_message_subtype(message);
        if (subtype != SSH_GLOBAL_REQUEST_TCPIP_FORWARD && subtype != SSH_GLOBAL_REQUEST_CANCEL_TCPIP_FORWARD) {
            return 1;
        }
        const char* requested_host = ssh_message_global_request_address(message);
        const int requested_port = ssh_message_global_request_port(message);
        if (requested_host == nullptr || !valid_port(requested_port)) {
            return 1;
        }
        const std::string host(requested_host);
        if (subtype == SSH_GLOBAL_REQUEST_CANCEL_TCPIP_FORWARD) {
            const auto listener = reverse_listeners_.find({host, requested_port});
            if (listener != reverse_listeners_.end()) {
                for (auto& channel : channels_) {
                    channel.cancel_forward(listener->second.id);
                }
                reverse_listeners_.erase(listener);
            }
            return ssh_message_global_request_reply_success(message, 0) == SSH_OK ? 0 : 1;
        }

        const int family = host.find(':') == std::string::npos ? AF_INET : AF_INET6;
        auto socket = listen_tcp(host.empty() ? "0.0.0.0" : host, requested_port, family);
        const int port = socket_address(socket.get(), false).second;
        const auto [listener, inserted] = reverse_listeners_.try_emplace({host, port}, std::move(socket),
                                                                       next_forward_id_++);
        if (!inserted) {
            return 1;
        }
        if (ssh_message_global_request_reply_success(message, static_cast<std::uint16_t>(port)) != SSH_OK) {
            reverse_listeners_.erase(listener);
            return 1;
        }
        std::cerr << "[reverse] listening on " << (host.empty() ? "0.0.0.0" : host) << ':' << port << '\n';
        return 0;
    }

    bool accept_reverse_connections() {
        bool progress = false;
        for (const auto& [address, listener] : reverse_listeners_) {
            try {
                if (auto socket = accept_tcp(listener.socket)) {
                    if (auto slot = limiter_.try_acquire()) {
                        channels_.emplace_back(session_.get(), std::move(socket), address, listener.id, std::move(slot));
                    }
                    progress = true;
                }
            } catch (const std::exception& error) {
                std::cerr << "[reverse] " << error.what() << '\n';
            }
        }
        return progress;
    }

    const SessionSettings& settings_;
    RequestLimiter& limiter_;
    ssh_server_callbacks_struct auth_;
    SessionHandle session_;
    EventHandle event_;
    std::list<Channel> channels_;
    std::list<StoppingProcess> stopping_processes_;
    std::map<ForwardAddress, ReverseListener> reverse_listeners_;
    unsigned long next_forward_id_;
    bool authenticated_;
    std::optional<std::vector<std::string>> authorized_keys_;
};

// Outbound forwarding

void authenticate_remote(ssh_session session, const RemoteSettings& settings) {
    int status = SSH_AUTH_DENIED;
    if (settings.ed25519_key || settings.rsa_key) {
        const auto& path = settings.ed25519_key ? *settings.ed25519_key : *settings.rsa_key;
        const auto type = settings.ed25519_key ? SSH_KEYTYPE_ED25519 : SSH_KEYTYPE_RSA;
        ssh_key raw_key = nullptr;
        const int result = ssh_pki_import_privkey_file(path.c_str(), nullptr, nullptr, nullptr, &raw_key);
        const KeyHandle key(raw_key, ssh_key_free);
        if (result != SSH_OK || ssh_key_type(key.get()) != type) {
            throw std::runtime_error("could not load remote login key of the requested type from " + path);
        }
        status = ssh_userauth_publickey(session, nullptr, key.get());
    }
    if ((status == SSH_AUTH_DENIED || status == SSH_AUTH_PARTIAL) && settings.password) {
        status = ssh_userauth_password(session, nullptr, settings.password->c_str());
    }
    if (status != SSH_AUTH_SUCCESS) {
        throw std::runtime_error(std::string("remote authentication failed: ") + ssh_get_error(session));
    }
}

void configure_tunnel_transport(int descriptor) {
    const int enabled = 1;
    if (setsockopt(descriptor, SOL_SOCKET, SO_KEEPALIVE, &enabled, sizeof(enabled)) < 0) {
        throw_system_error("enable TCP keepalive", errno);
    }
    set_no_delay(descriptor);
}

class OutboundTunnel {
public:
    explicit OutboundTunnel(const std::pair<std::string, int>& local)
        : local_(local), session_(ssh_new(), ssh_free), event_(ssh_event_new(), ssh_event_free), bound_port_(0) {
        if (!session_ || !event_) {
            throw std::runtime_error("allocate remote SSH connection");
        }
    }

    ~OutboundTunnel() {
        ssh_set_message_callback(session_.get(), nullptr, nullptr);
        channels_.clear();
        if (ssh_is_connected(session_.get())) {
            ssh_disconnect(session_.get());
        }
    }
    OutboundTunnel(const OutboundTunnel&) = delete;
    OutboundTunnel& operator=(const OutboundTunnel&) = delete;
    OutboundTunnel(OutboundTunnel&&) = delete;
    OutboundTunnel& operator=(OutboundTunnel&&) = delete;

    void forward(const RemoteSettings& settings, const volatile std::sig_atomic_t& stopping) {
        establish_forward(settings);

        auto* session = session_.get();
        std::vector<pollfd> descriptors;
        auto next_keepalive = Clock::now() + 30s;
        while (!stopping && ssh_is_connected(session)) {
            if (ssh_event_dopoll(event_.get(), 0) == SSH_ERROR) {
                if (!ssh_is_connected(session)) {
                    break;
                }
                throw std::runtime_error(std::string("poll remote SSH transport: ") + ssh_get_error(session));
            }
            if (Clock::now() >= next_keepalive) {
                ssh_send_keepalive(session);
                next_keepalive = Clock::now() + 30s;
            }
            bool progressed = false;
            for (auto channel = channels_.begin(); channel != channels_.end();) {
                ChannelProgress result{};
                try {
                    result = channel->step(session);
                } catch (const std::exception& error) {
                    std::cerr << "[remote] " << error.what() << '\n';
                    result = {true, true};
                }
                progressed |= result.progressed;
                channel = result.finished ? channels_.erase(channel) : std::next(channel);
            }
            if (progressed) {
                continue;
            }
            descriptors.clear();
            descriptors.push_back(transport_poll(session));
            for (const auto& channel : channels_) {
                channel.poll_descriptors(descriptors);
            }
            wait_for_io(descriptors.data(), descriptors.size(), 100);
        }
    }

private:
    void establish_forward(const RemoteSettings& settings) {
        auto* session = session_.get();
        const auto requested_port = settings.listening_port.value_or(local_.second);
        const long timeout = 10;
        const bool read_config = false;
        check_ssh(ssh_options_set(session, SSH_OPTIONS_PROCESS_CONFIG, &read_config), session,
                  "configure remote SSH session");
        check_ssh(ssh_options_set(session, SSH_OPTIONS_HOST, settings.host->c_str()), session, "set remote hostname");
        check_ssh(ssh_options_set(session, SSH_OPTIONS_PORT, &settings.port), session, "set remote SSH port");
        check_ssh(ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout), session, "set remote SSH timeout");
        if (settings.username) {
            check_ssh(ssh_options_set(session, SSH_OPTIONS_USER, settings.username->c_str()), session,
                      "set remote username");
        }
        check_ssh(ssh_options_set(session, SSH_OPTIONS_KNOWNHOSTS, "/dev/null"), session,
                  "disable user known-hosts lookup");
        check_ssh(ssh_options_set(session, SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "/dev/null"), session,
                  "disable system known-hosts lookup");
        if (!settings.ciphers.empty()) {
            check_ssh(ssh_options_set(session, SSH_OPTIONS_CIPHERS_C_S, settings.ciphers.c_str()), session,
                      "set remote cipher list");
            check_ssh(ssh_options_set(session, SSH_OPTIONS_CIPHERS_S_C, settings.ciphers.c_str()), session,
                      "set remote cipher list");
        }
        check_ssh(ssh_connect(session), session, "connect to remote SSH server");
        authenticate_remote(session, settings);
        configure_tunnel_transport(ssh_get_fd(session));
        int assigned_port = 0;
        check_ssh(ssh_channel_listen_forward(session, "", requested_port, &assigned_port), session,
                  "request remote forwarding");
        bound_port_ = requested_port == 0 ? assigned_port : requested_port;
        if (!valid_port(bound_port_) || bound_port_ == 0) {
            throw std::runtime_error("remote server did not report a valid listening port");
        }

        std::cerr << "[remote] forwarding " << *settings.host << ':' << bound_port_ << " to "
                  << local_.first << ':' << local_.second << '\n';
        ssh_set_blocking(session, 0);
        ssh_set_message_callback(session, [](ssh_session, ssh_message message, void* data) {
            return static_cast<OutboundTunnel*>(data)->handle_message(message);
        }, this);
        check_ssh(ssh_execute_message_callbacks(session), session, "process queued remote forwarding requests");
        check_ssh(ssh_event_add_session(event_.get(), session), session, "register remote SSH transport");
    }

    int handle_message(ssh_message message) noexcept {
        if (ssh_message_type(message) != SSH_REQUEST_CHANNEL_OPEN ||
            ssh_message_subtype(message) != SSH_CHANNEL_FORWARDED_TCPIP ||
            ssh_message_channel_request_open_destination_port(message) != bound_port_) {
            return 1;
        }
        try {
            channels_.emplace_back(session_.get(), local_.first, local_.second);
            if (ssh_message_channel_request_open_reply_accept_channel(message, channels_.back().get()) == SSH_OK) {
                return 0;
            }
            channels_.pop_back();
        } catch (const std::exception& error) {
            std::cerr << "[remote] " << error.what() << '\n';
        }
        return 1;
    }

    const std::pair<std::string, int>& local_;
    SessionHandle session_;
    EventHandle event_;
    std::list<Channel> channels_;
    int bound_port_;
};

void forward_to_remote(const RemoteSettings& settings, const std::pair<std::string, int>& local,
                       const volatile std::sig_atomic_t& stopping) {
    while (!stopping) {
        try {
            OutboundTunnel(local).forward(settings, stopping);
            if (!stopping) {
                std::cerr << "[remote] SSH connection closed\n";
            }
        } catch (const std::exception& error) {
            std::cerr << "[remote] " << error.what() << '\n';
        }
        if (stopping) {
            return;
        }
        std::cerr << "[remote] retrying in 10 seconds\n";
        const auto retry_at = Clock::now() + 10s;
        while (!stopping && Clock::now() < retry_at) {
            wait_for_io(nullptr, 0, 100);
        }
    }
}

// Command line and process supervision

volatile std::sig_atomic_t stopping = 0;

void stop_server(int) {
    stopping = 1;
}

class SshLibrary {
public:
    explicit SshLibrary() {
        if (ssh_init() != SSH_OK) {
            throw std::runtime_error("initialize libssh");
        }
    }
    ~SshLibrary() { ssh_finalize(); }
    SshLibrary(const SshLibrary&) = delete;
    SshLibrary& operator=(const SshLibrary&) = delete;
    SshLibrary(SshLibrary&&) = delete;
    SshLibrary& operator=(SshLibrary&&) = delete;
};

class Workers {
public:
    explicit Workers() = default;
    ~Workers() {
        for (const pid_t pid : pids_) {
            kill(pid, SIGTERM);
        }
        const auto deadline = Clock::now() + 5s;
        while (!pids_.empty() && Clock::now() < deadline) {
            reap();
            if (!pids_.empty()) {
                poll(nullptr, 0, 20);
            }
        }
        for (const pid_t pid : pids_) {
            kill(pid, SIGKILL);
            while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {
            }
        }
    }
    Workers(const Workers&) = delete;
    Workers& operator=(const Workers&) = delete;
    Workers(Workers&&) = delete;
    Workers& operator=(Workers&&) = delete;

    template<typename Work>
    void start(FileDescriptor& listener, const std::string_view& kind, const Work& work) {
        const pid_t worker = fork();
        if (worker < 0) {
            const int error_number = errno;
            throw_system_error("fork " + std::string(kind) + " worker", error_number);
        }
        if (worker > 0) {
            pids_.insert(worker);
            return;
        }

        listener.reset();
        try {
            work();
        } catch (const std::exception& error) {
            std::cerr << '[' << kind << "] " << error.what() << '\n';
        }
        _exit(0);
    }

    void reap() noexcept {
        while (!pids_.empty()) {
            const pid_t pid = waitpid(-1, nullptr, WNOHANG);
            if (pid > 0) {
                pids_.erase(pid);
            } else if (pid == 0 || errno != EINTR) {
                break;
            }
        }
    }

private:
    std::set<pid_t> pids_;
};

// AES-GCM is substantially faster than libssh's ChaCha20-Poly1305 on CPUs with
// AES instructions, and it is the cipher OpenSSH falls back to when ChaCha20 is
// not offered. Omitting ChaCha20 here is what actually selects AES-GCM, because
// the SSH client's preference order decides the negotiated cipher.
constexpr const char* default_ciphers =
    "aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr";

class Options {
public:
    explicit Options() : concurrency(0), host("0.0.0.0"), port(2222), ciphers(default_ciphers) {}
    ~Options() = default;
    Options(const Options&) = delete;
    Options& operator=(const Options&) = delete;
    Options(Options&&) noexcept = default;
    Options& operator=(Options&&) noexcept = default;

    SessionSettings settings;
    RemoteSettings remote;
    off_t concurrency;
    std::string host;
    int port;
    std::string ciphers;
    std::optional<std::string> ed25519_key;
    std::optional<std::string> rsa_key;
    std::optional<std::string> passphrase;
    std::optional<std::string> authorized_keys;
};

void configure_options(CLI::App& app, Options& options) {
    app.add_option("--username", options.settings.username, "Login username when authentication is enabled");
    app.add_option("--password", options.settings.password, "Login password when paired with --username");
    app.add_option("--authorized-keys", options.authorized_keys,
                   "Authorized keys file for public-key logins (default ~/.ssh/authorized_keys)");
    app.add_option("--host", options.host, "Local address to listen on")->capture_default_str();
    app.add_option("--port", options.port, "Local TCP port to listen on (0 allocates a port)")
        ->check(CLI::Range(0, 65535))->capture_default_str();
    app.add_option("--ciphers", options.ciphers, "SSH cipher list for forwarding (order defines client preference)")
        ->capture_default_str();
    app.add_option("--concurrency", options.concurrency, "Maximum active channels across clients (0 is unlimited)")
        ->check(CLI::NonNegativeNumber)->capture_default_str();
    app.add_option("--host-ed25519-key", options.ed25519_key, "Ed25519 private host key");
    app.add_option("--host-rsa-key", options.rsa_key, "RSA private host key");
    app.add_option("--host-key-passphrase", options.passphrase, "Passphrase for an encrypted host key");

    const CLI::Validator host_only([](std::string& host) -> std::string {
        in6_addr ipv6{};
        if (host.empty() || host.find_first_of("@[]") != std::string::npos ||
            (host.find(':') != std::string::npos && inet_pton(AF_INET6, host.c_str(), &ipv6) != 1)) {
            return "provide a hostname or IP address without a username or port";
        }
        return {};
    }, "HOST");
    auto* remote_host = app.add_option("--remote-host", options.remote.host, "SSH host for the outbound tunnel")
        ->check(host_only);
    app.add_option("--remote-port", options.remote.port, "SSH port on the remote host")
        ->check(CLI::Range(1, 65535))->capture_default_str()->needs(remote_host);
    app.add_option("--remote-listening-port", options.remote.listening_port,
                   "Forwarded listener port on the remote host (defaults to the local port, 0 allocates a port)")
        ->check(CLI::Range(0, 65535))->needs(remote_host);
    app.add_option("--remote-username", options.remote.username, "Login username on the remote host")
        ->needs(remote_host);
    app.add_option("--remote-password", options.remote.password, "Login password on the remote host")
        ->needs(remote_host);
    app.add_option("--remote-ed25519-key", options.remote.ed25519_key, "Ed25519 private key for the remote login")
        ->needs(remote_host);
    app.add_option("--remote-rsa-key", options.remote.rsa_key, "RSA private key for the remote login")
        ->needs(remote_host);

    app.callback([&remote = options.remote] {
        if (remote.host && !remote.password && !remote.ed25519_key && !remote.rsa_key) {
            throw CLI::ValidationError("--remote-host", "requires --remote-password, --remote-ed25519-key, or --remote-rsa-key");
        }
    });
    app.footer("Supply both --username and --password to require authentication; logins then accept either that "
               "password or a public key listed in --authorized-keys (default ~/.ssh/authorized_keys). Host key "
               "discovery checks ~/.ssh/id_ed25519 and ~/.ssh/id_rsa in that order. For --remote-host, supply at "
               "least one of --remote-password, --remote-ed25519-key, or --remote-rsa-key.");
}

std::filesystem::path home_directory() {
    if (const char* home = std::getenv("HOME")) {
        return home;
    }
    if (const auto* user = getpwuid(getuid())) {
        return user->pw_dir;
    }
    throw std::runtime_error("determine the home directory for SSH host key discovery");
}

std::pair<std::string, ssh_keytypes_e> select_host_key(const Options& options) {
    if (options.ed25519_key) {
        return {*options.ed25519_key, SSH_KEYTYPE_ED25519};
    }
    if (options.rsa_key) {
        return {*options.rsa_key, SSH_KEYTYPE_RSA};
    }
    const auto ssh_directory = home_directory() / ".ssh";
    const auto ed25519 = ssh_directory / "id_ed25519";
    const auto rsa = ssh_directory / "id_rsa";
    if (std::filesystem::exists(ed25519)) {
        return {ed25519.string(), SSH_KEYTYPE_ED25519};
    }
    if (std::filesystem::exists(rsa)) {
        return {rsa.string(), SSH_KEYTYPE_RSA};
    }
    throw std::runtime_error("no host key found; provide --host-ed25519-key or --host-rsa-key");
}

BindHandle configure_host_key(const std::string& key_path, ssh_keytypes_e key_type,
                              const std::optional<std::string>& passphrase, const std::string& ciphers) {
    BindHandle bind(ssh_bind_new(), ssh_bind_free);
    if (!bind) {
        throw std::runtime_error("allocate SSH host configuration");
    }
    ssh_key raw_key = nullptr;
    const char* passphrase_text = passphrase ? passphrase->c_str() : nullptr;
    const int loaded = ssh_pki_import_privkey_file(key_path.c_str(), passphrase_text, nullptr, nullptr, &raw_key);
    KeyHandle key(raw_key, ssh_key_free);
    if (loaded != SSH_OK) {
        throw std::runtime_error("could not load private host key " + key_path + " (check file and passphrase)");
    }
    if (ssh_key_type(key.get()) != key_type) {
        throw std::runtime_error("unexpected key type in " + key_path);
    }
    if (ssh_bind_options_set(bind.get(), SSH_BIND_OPTIONS_IMPORT_KEY, key.get()) != SSH_OK) {
        throw std::runtime_error("configure host key " + key_path + ": " + ssh_get_error(bind.get()));
    }
    key.release(); // libssh takes ownership when the option succeeds.
    if (!ciphers.empty() &&
        (ssh_bind_options_set(bind.get(), SSH_BIND_OPTIONS_CIPHERS_C_S, ciphers.c_str()) != SSH_OK ||
         ssh_bind_options_set(bind.get(), SSH_BIND_OPTIONS_CIPHERS_S_C, ciphers.c_str()) != SSH_OK)) {
        throw std::runtime_error("configure SSH ciphers: " + std::string(ssh_get_error(bind.get())));
    }
    return bind;
}

void setup_signals() {
    struct sigaction action{};
    action.sa_handler = stop_server;
    sigemptyset(&action.sa_mask);
    for (const int signal_number : {SIGINT, SIGTERM}) {
        if (sigaction(signal_number, &action, nullptr) < 0) {
            throw_system_error("set shutdown handler", errno);
        }
    }
    action.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &action, nullptr) < 0) {
        throw_system_error("ignore SIGPIPE", errno);
    }
    action.sa_handler = SIG_DFL;
    if (sigaction(SIGCHLD, &action, nullptr) < 0) {
        throw_system_error("enable child process collection", errno);
    }
}

void initialize_standard_descriptors() {
    for (const int descriptor : {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO}) {
        if (fcntl(descriptor, F_GETFD) >= 0) {
            continue;
        }
        if (errno != EBADF) {
            throw_system_error("check standard descriptor", errno);
        }
        const int replacement = open("/dev/null", O_RDWR);
        if (replacement < 0) {
            throw_system_error("open /dev/null", errno);
        }
        if (replacement != descriptor) {
            const FileDescriptor temporary(replacement);
            if (dup2(temporary.get(), descriptor) < 0) {
                throw_system_error("restore standard descriptor", errno);
            }
        }
    }
}

void accept_clients(FileDescriptor& listener, const std::pair<std::string, int>& bound_address,
                    ssh_bind host_keys, const Options& options) {
    RequestLimiter limiter(options.concurrency);
    Workers workers;
    if (options.remote.host) {
        workers.start(listener, "remote", [&options, &bound_address] {
            auto destination = bound_address;
            if (destination.first == "0.0.0.0") {
                destination.first = "127.0.0.1";
            } else if (destination.first == "::") {
                destination.first = "::1";
            }
            forward_to_remote(options.remote, destination, stopping);
        });
    }
    while (!stopping) {
        workers.reap();
        pollfd descriptor{listener.get(), POLLIN, 0};
        const int ready = poll(&descriptor, 1, 100);
        if (ready < 0 && errno != EINTR) {
            throw_system_error("poll SSH listener", errno);
        }
        if (ready <= 0 || stopping) {
            continue;
        }
        if (auto socket = accept_tcp(listener)) {
            workers.start(listener, "client", [&options, &limiter, &socket, host_keys] {
                Connection(options.settings, limiter).serve(host_keys, std::move(socket), stopping);
            });
        }
    }
}

} // namespace sshserve

int main(int argc, char** argv) try {
    using namespace sshserve;

    initialize_standard_descriptors();
    Options options;
    CLI::App app("Foreground SSH server with shell, exec, SFTP, and TCP forwarding.");
    configure_options(app, options);
    try {
        app.parse(argc, argv);
    } catch (const CLI::ParseError& error) {
        return app.exit(error) == 0 ? 0 : 2;
    }

    const SshLibrary library;
    const auto [key_path, key_type] = select_host_key(options);
    const auto host_keys = configure_host_key(key_path, key_type, options.passphrase, options.ciphers);
    const char* shell = std::getenv("SHELL");
    options.settings.shell = shell != nullptr ? shell : "/bin/sh";
    options.remote.ciphers = options.ciphers;

    const auto authorized_keys_path = options.authorized_keys
        ? std::filesystem::path(*options.authorized_keys)
        : home_directory() / ".ssh" / "authorized_keys";
    if (options.authorized_keys && !std::filesystem::exists(authorized_keys_path)) {
        throw std::runtime_error("authorized keys file not found: " + authorized_keys_path.string());
    }
    options.settings.authorized_keys_path = authorized_keys_path;
    const std::size_t authorized_key_count =
        std::filesystem::exists(authorized_keys_path) ? read_authorized_keys(authorized_keys_path).size() : 0;

    setup_signals();
    auto listener = listen_tcp(options.host, options.port);
    const auto bound_address = socket_address(listener.get(), false);
    std::cerr << "Listening on " << options.host << ':' << bound_address.second << '\n';
    if (options.settings.requires_password()) {
        std::cerr << "Login username: " << *options.settings.username
                  << " (password or authorized key required)\n"
                  << "Authorized keys: " << authorized_keys_path.string() << " ("
                  << authorized_key_count << " key" << (authorized_key_count == 1 ? "" : "s") << ")\n";
    } else {
        std::cerr << "Authentication: any credentials accepted\n";
    }
    std::cerr << "SFTP root: /\n"
              << "Process working directory: " << std::filesystem::current_path().string() << '\n'
              << "Features: shell, exec, PTY, SFTP, direct TCP forwarding, reverse TCP forwarding\n"
              << "Host key: " << key_path << " (" << ssh_key_type_to_char(key_type) << ")\n";

    accept_clients(listener, bound_address, host_keys.get(), options);
    std::cerr << "Shutting down\n";
    return 0;
} catch (const std::invalid_argument& error) {
    std::cerr << "sshserve: " << error.what() << "\nTry sshserve --help.\n";
    return 2;
} catch (const std::exception& error) {
    std::cerr << "sshserve: " << error.what() << '\n';
    return 1;
}
