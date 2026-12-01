#!/bin/sh
set -eu

cd "$(dirname "$0")"

if [ "$#" -gt 1 ]; then
    echo "usage: $0 [--install|--debug|--release|--clean]" >&2
    exit 2
fi

install_binary=false
sanitizers=
case "${1:-}" in
    ""|--release)
        optimization="-O2 -DNDEBUG"
        ;;
    --install)
        optimization="-O2 -DNDEBUG"
        install_binary=true
        ;;
    --debug)
        optimization="-O0 -g"
        sanitizers="-fsanitize=address,undefined"
        ;;
    --clean)
        rm -f sshserve
        exit 0
        ;;
    -h|--help)
        echo "usage: $0 [--install|--debug|--release|--clean]"
        exit 0
        ;;
    *)
        echo "unknown option: $1" >&2
        echo "usage: $0 [--install|--debug|--release|--clean]" >&2
        exit 2
        ;;
esac

ssh_cflags=$(pkg-config --cflags libssh)
ssh_libs=$(pkg-config --libs libssh)

set -x
"${CXX:-c++}" -std=c++20 -Wall -Wextra -Ivendor $optimization $sanitizers $ssh_cflags \
    main.cpp -o sshserve $ssh_libs
{ set +x; } 2>/dev/null

if "$install_binary"; then
    bin_dir="${PREFIX:-$HOME/.local}/bin"
    mkdir -p "$bin_dir"
    install -m 755 sshserve "$bin_dir/sshserve"
    echo "installed $bin_dir/sshserve"
fi
