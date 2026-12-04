#!/bin/bash
set -euo pipefail

[[ $# == 1 ]] || { printf 'usage: build-tls-peer.sh OUTPUT\n' >&2; exit 2; }
project=$(cd "$(dirname "$0")/.." && pwd)
llvm=${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}
openssl=${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}
openssl_root=${OPENSSL_ROOT:-$(dirname "$(dirname "$openssl")")}
mkdir -p "$(dirname "$1")"
"$llvm/clang" -std=c11 -O2 -Wall -Wextra -Werror -Wconversion -ffreestanding -fno-builtin \
    -I"$project/src/shared" -I"$project/src/server" -I"$openssl_root/include" \
    "$project/tests/tls-peer.c" "$project"/src/server/tls*.c "$project"/src/shared/crypto/*.c \
    "$project/src/shared/arch/portable/crypto.c" \
    -L"$openssl_root/lib" "-Wl,-rpath,$openssl_root/lib" -lssl -lcrypto -o "$1"
