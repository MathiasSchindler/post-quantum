#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
backend=${1:-macos-arm64}
case $backend in
    portable) extra=();;
    macos-arm64) extra=(-march=armv8-a+crypto);;
    *) printf 'usage: aes-gcm-bench.sh [portable|macos-arm64]\n' >&2; exit 2;;
esac
llvm=${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}
mkdir -p .build/bench
"$llvm/clang" -std=c11 -O2 -Wall -Wextra -Wconversion -Werror -ffreestanding -fno-builtin \
    "${extra[@]}" -Isrc/shared tests/aes-gcm-bench.c src/shared/crypto/aes256_gcm.c \
    "src/shared/arch/$backend/crypto.c" -o ".build/bench/aes-gcm-$backend"
timeout -k 2 120 ".build/bench/aes-gcm-$backend" "${2:-cached}"
