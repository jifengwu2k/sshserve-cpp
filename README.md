# `sshserve`

A foreground SSH server for temporary sharing from your own POSIX account.
It provides interactive shells, remote commands, SFTP, and local and remote TCP
forwarding. Shells and commands inherit the server's environment, working directory,
and user privileges. SFTP can access any path the same user has permission to access.

`./build.sh` compiles one C++20 translation unit. The server uses libssh for the
SSH transport and implements SFTP version 3 in-process.

## Build

```bash
./build.sh              # optimised build -> ./sshserve
./build.sh --install    # build, then install to $PREFIX/bin or ~/.local/bin
./build.sh --debug      # -O0 -g with ASan/UBSan
./build.sh --clean      # remove the binary
```

### Dependencies

- A **C++20** compiler and **pkg-config**. Set `CXX` to override the default `c++`.
- **libssh** with server support and development headers.
- **CLI11** is vendored under `vendor/` for argument parsing.

The usage examples use an SSH client and key generator.

```bash
# Debian / Ubuntu
sudo apt install g++ pkg-config libssh-dev
# macOS
brew install pkgconf libssh
# Fedora / RHEL
sudo dnf install gcc-c++ pkgconf-pkg-config libssh-devel
# Arch
sudo pacman -S gcc pkgconf libssh
# FreeBSD
sudo pkg install pkgconf libssh
# Termux
pkg install clang pkg-config libssh
```

`./build.sh` uses POSIX `sh` and the same compiler flags across platforms.
It compiles `main.cpp` with `-std=c++20 -Wall -Wextra -Ivendor`, with `-O2 -DNDEBUG` for release or
`-O0 -g -fsanitize=address,undefined` for debug, and gets libssh's flags from
`pkg-config`. Set `PKG_CONFIG_PATH` if libssh was installed in a custom prefix.

## Usage

Generate an Ed25519 host key and start a password-protected server on loopback.

```bash
ssh-keygen -t ed25519 -f host_ed25519
./sshserve --host 127.0.0.1 --username alice --password secret --host-ed25519-key host_ed25519
```

From another terminal, log in with `secret`.

```bash
ssh -p 2222 alice@127.0.0.1
ssh -p 2222 alice@127.0.0.1 'pwd && ls'
sftp -P 2222 alice@127.0.0.1
ssh -N -L 8080:127.0.0.1:80 -p 2222 alice@127.0.0.1
ssh -N -R 9090:127.0.0.1:90 -p 2222 alice@127.0.0.1
```

| Option | Meaning |
|---|---|
| `--host HOST` | Address to bind (default `0.0.0.0`). |
| `--port PORT` | TCP port (default `2222`). Use `0` to allocate a port and print it. |
| `--concurrency N` | Maximum active channels across all SSH clients (default `0`, unlimited). |
| `--ciphers LIST` | SSH ciphers offered for clients and used on the outbound tunnel. Order sets the client-side preference. |
| `--username USER` | SSH login name when authentication is enabled. |
| `--password PASSWORD` | SSH password. Set both `--username` and `--password` to require authentication. |
| `--authorized-keys PATH` | Public keys accepted for passwordless login (default `~/.ssh/authorized_keys`). |
| `--host-ed25519-key PATH` | Ed25519 private host key. Takes precedence over the RSA option. |
| `--host-rsa-key PATH` | RSA private host key. |
| `--host-key-passphrase TEXT` | Passphrase for an encrypted host key. |
| `-h`, `--help` | Show usage. |

If neither host key option is supplied, `sshserve` looks for `~/.ssh/id_ed25519`
and then `~/.ssh/id_rsa`. If either credential option is omitted, any client
that can reach the listener gets the running user's shell, files, and TCP
forwarding. Bind to `127.0.0.1` for local-only access.

When `--username` and `--password` are both set, a client may authenticate with
either that password or a public key listed in `~/.ssh/authorized_keys`
(override with `--authorized-keys`). The file is reread for each new
connection, so keys installed by `ssh-copy-id` enable passwordless logins
immediately, without restarting the server:

```bash
ssh-copy-id -i ~/.ssh/id_ed25519.pub -p 2222 alice@127.0.0.1
ssh -p 2222 alice@127.0.0.1   # no password prompt
```

Shells use `$SHELL` or `/bin/sh`. An exec request runs the shell with `-lc`.
Interactive clients can request a PTY and resize it. SFTP starts in the server's
working directory and exposes the filesystem beginning at `/`. It supports
file and directory operations, permissions and timestamps, links, POSIX
rename, file sync, and filesystem statistics.

The concurrency limit counts each open SSH session channel from the channel-open
request through shell, exec, or SFTP completion. Each forwarded TCP connection
also uses a slot for its lifetime. When all slots are occupied, new channel
requests are refused and new reverse TCP connections are closed. An outbound
tunnel carries SSH traffic to the local server, where its channels count toward
the same limit.

Forwarding performance depends heavily on the negotiated cipher. `sshserve`
defaults to AES-GCM/AES-CTR (`--ciphers`) and disables Nagle's algorithm on
forwarded sockets, following OpenSSH. This is typically around twice as fast as
libssh's ChaCha20-Poly1305 on CPUs with AES instructions; add
`chacha20-poly1305@openssh.com` to `--ciphers` to allow it again.

### Publish the local server through a remote SSH host

```bash
./sshserve --host 127.0.0.1 --port 2222 --username alice --password secret \
  --remote-host relay.example.com --remote-port 22 --remote-listening-port 32022 \
  --remote-username relay --remote-password relay-secret
```

| Option | Meaning |
|---|---|
| `--remote-host HOST` | Hostname or IP address of the SSH server providing the tunnel. |
| `--remote-port PORT` | SSH connection port on that host (default `22`). |
| `--remote-listening-port PORT` | Port to expose on that host (default is the local listening port). Use `0` to allocate a port and log it. |
| `--remote-username USER` | Remote SSH login name (defaults to the current OS username). |
| `--remote-password PASSWORD` | Remote SSH login password. |
| `--remote-ed25519-key PATH` | Ed25519 private key for the remote login. Takes precedence over the RSA option. |
| `--remote-rsa-key PATH` | RSA private key for the remote login. |

The outbound tunnel accepts the host key presented by the remote server, logs
in with the remote login options, and requests the remote listener.
With `--remote-host`, supply at least one of `--remote-password`,
`--remote-ed25519-key`, or `--remote-rsa-key`. Private key files must be usable
without a passphrase prompt. The tunnel requests a listener on all remote
interfaces, subject to the remote server's forwarding policy. The tunnel
retries after 10 seconds if its connection drops or setup fails.

## Third-party packages

Vendored header-only C++ with its licence in `vendor/licenses/`.

| Package | Version | Licence | Used for |
|---|---|---|---|
| [CLI11](https://github.com/CLIUtils/CLI11) | 2.7.2 | BSD-3-Clause | Command-line parsing and help |

System package

| Package | Licence | Used for | `apt` | `brew` |
|---|---|---|---|---|
| [libssh](https://www.libssh.org/) | LGPL-2.1-or-later | SSH transport, host keys, authentication and channels | `libssh-dev` | `libssh` |

## Layout

```
main.cpp    command line, SSH and SFTP server, and outbound tunnel
build.sh    POSIX sh build script
vendor/     CLI11 and its licence
```

## Licence

MIT, see [LICENSE](LICENSE).
