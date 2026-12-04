#!/bin/bash
set -euo pipefail

[[ $# == 1 ]] || { printf 'usage: build-quic-peer.sh OUTPUT\n' >&2; exit 2; }
project=$(cd "$(dirname "$0")/.." && pwd)
llvm=${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}
openssl=${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}
openssl_root=${OPENSSL_ROOT:-$(dirname "$(dirname "$openssl")")}
"$llvm/clang" -std=c11 -O2 -Wall -Wextra -Wconversion -Werror -I"$openssl_root/include" \
    "$project/tests/quic-peer.c" -L"$openssl_root/lib" "-Wl,-rpath,$openssl_root/lib" -lssl -lcrypto -o "$1"
