#!/bin/bash
set -euo pipefail

die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

cd "$(dirname "$0")/.."
arch=src/shared/arch/macos-arm64
asan=false
case ${1:-smoke} in
    smoke) name=smoke; units=("$arch/clock.c" tests/macos-smoke.c);;
    stack) name=stack; units=(tests/macos-stack.c);;
    runtime|runtime-asan) name=$1; units=("$arch/clock.c" "$arch/platform.c"
        src/shared/arena.c src/shared/io.c src/shared/runtime.c tests/macos-runtime.c);;
    crypto) name=crypto; units=(src/shared/crypto/*.c tests/macos-crypto.c);;
    tls) name=tls; units=("$arch/clock.c" "$arch/platform.c"
        src/shared/arena.c src/shared/io.c src/shared/runtime.c src/shared/crypto/*.c
        src/server/tls*.c tests/tls-endpoint.c);;
    https|https-asan) name=$1; units=("$arch/clock.c" "$arch/platform.c"
        src/shared/arena.c src/shared/io.c src/shared/runtime.c src/shared/crypto/*.c
        src/server/tls*.c src/server/quic*.c src/server/http.c src/server/h3.c src/server/https.c);;
    https-errors) name=https-errors; units=("$arch/clock.c" "$arch/platform.c"
        src/shared/arena.c src/shared/io.c src/shared/runtime.c src/shared/crypto/*.c
        src/server/tls*.c src/server/quic*.c src/server/http.c src/server/h3.c tests/https-errors.c);;
    fuzz|fuzz-asan) name=$1; units=("$arch/clock.c" "$arch/platform.c" src/shared/crypto/*.c
        src/server/tls*.c src/server/quic*.c src/server/http.c src/server/h3.c tests/fuzz/engine.c tests/fuzz/targets.c);;
    sanitizer) name=sanitizer; units=(tests/macos-sanitizer.c);;
    *) die 'usage: macos-smoke.sh [smoke|stack|runtime|runtime-asan|crypto|tls|https|https-asan|https-errors|fuzz|fuzz-asan|sanitizer]';;
esac
units+=("$arch/stack.c")
case $name in
    crypto|tls|https|https-asan|https-errors|fuzz|fuzz-asan) units+=("$arch/crypto.c");;
esac
case $name in
    *-asan|sanitizer) asan=true;;
esac
[[ $(uname -s):$(uname -m) == Darwin:arm64 ]] || die 'native macOS arm64 is required'
[[ $(sw_vers -buildVersion) == 26B131 ]] || die 'unverified Darwin build; expected 26B131'

llvm=${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}
clang=$llvm/clang
for tool in clang llvm-link opt llvm-nm; do
    [[ -x $llvm/$tool ]] || die "missing $llvm/$tool (set LLVM_BIN to LLVM 23.1.6)"
done
version=$("$clang" --version)
[[ ${version%%$'\n'*} =~ clang\ version\ 23\.1\.6([[:space:]]|$) ]] ||
    die 'expected LLVM clang 23.1.6'

build=$PWD/.build/macos-arm64
mkdir -p "$build"
greenfield_rev=e548848b6106c45a24fc2f78499490ba98dac31f
newos_rev=710b48414a0a31c305060284ab720cd362eca30f
greenfield=$build/greenfield-$greenfield_rev
newos=$build/newos-$newos_rev

fetch_source() {
    local name=$1 revision=$2 dir=$3
    [[ ! -f $dir/.source-ready ]] || return 0
    mkdir -p "$dir"
    timeout 90 gh api "repos/MathiasSchindler/$name/tarball/$revision" > "$dir/source.tar.gz"
    tar -xzf "$dir/source.tar.gz" --strip-components=1 -C "$dir"
    rm -f "$dir/source.tar.gz"
    touch "$dir/.source-ready"
}

fetch_source greenfield "$greenfield_rev" "$greenfield"
fetch_source newos "$newos_rev" "$newos"
seed=$newos/build/host-macos-aarch64/linker
timeout 180 make -C "$newos" CC="$clang" build/host-macos-aarch64/linker
linker=$greenfield/build/macos/aarch64/linker/linker
timeout 120 make -C "$greenfield" CC="$clang" BOOTSTRAP_LINKER="$seed" bootstrap-linker

flags=(--target=arm64-apple-macos14 -march=armv8-a+crypto -std=c11 -O2 -ffreestanding -fno-builtin -fPIE
       -fvisibility=hidden -fstack-protector-strong -fno-unwind-tables
       -fno-asynchronous-unwind-tables -Wall -Wextra -Wconversion -Werror)

objects=$build/$name-objects
mkdir -p "$objects"
startup=()
if $asan; then
    startup=(-DPQ_ASAN)
    units+=(src/sanitizer/asan.c)
fi
"$clang" --target=arm64-apple-macos14 "${startup[@]}" -c "$arch/start.S" -o "$objects/start.o"
native=("$objects/start.o")
bitcode=()
asan_native=("$objects/start.o")
registrars=()
asan_pass=(-asan-globals-live-support=0 -asan-destructor-kind=none -asan-use-after-return=never)
asan_flags=(-fsanitize=address -fsanitize-address-use-after-scope)
for option in "${asan_pass[@]}"; do asan_flags+=(-mllvm "$option"); done

asan_object() {
    local stem=$1 registrar=$2
    awk -v alias="$registrar" -f scripts/sanitizer-ctors.awk "$stem.s" > "$stem.init.s"
    "$clang" --target=arm64-apple-macos14 -c "$stem.init.s" -o "$stem.o"
}

asan_image() {
    local stem=$1
    shift
    {
        printf '.text\n.globl _pq_asan_register_image\n.p2align 2\n_pq_asan_register_image:\n'
        printf '    stp x29, x30, [sp, #-16]!\n    mov x29, sp\n'
        printf '    bl %s\n' "$@"
        printf '    ldp x29, x30, [sp], #16\n    ret\n'
    } > "$stem.s"
    "$clang" --target=arm64-apple-macos14 -c "$stem.s" -o "$stem.o"
}

ubsan=(-fsanitize=undefined,local-bounds,implicit-conversion -fsanitize-trap=all)
coverage_flags() {
    case $1 in
        src/server/*) extra=(-fsanitize-coverage=trace-pc,trace-cmp "${ubsan[@]}");;
        src/shared/crypto/*|"$arch/crypto.c") extra=(-fsanitize-coverage=trace-pc "${ubsan[@]}");;
        tests/*) extra=("${ubsan[@]}");;
        *) extra=();;
    esac
}
for unit in "${units[@]}"; do
    unit_name=${unit##*/}
    stem=$objects/${unit_name%.c}
    extra=()
    if $asan; then
        if [[ $name == fuzz-asan ]]; then coverage_flags "$unit"; fi
        case $unit in
            "$arch/clock.c"|"$arch/platform.c"|"$arch/stack.c"|src/sanitizer/*)
                if [[ $name != fuzz-asan ]]; then extra=(-DPQ_ASAN); fi
                "$clang" "${flags[@]}" "${extra[@]}" -I"$arch" -Isrc/shared -Isrc/server -c "$unit" -o "$stem.o"
                asan_native+=("$stem.o");;
            *)
                registrar=_pq_asan_ctor_${unit_name//[.-]/_}
                "$clang" "${flags[@]}" "${extra[@]}" -DPQ_ASAN "${asan_flags[@]}" \
                    -I"$arch" -Isrc/shared -Isrc/server -S "$unit" -o "$stem.s"
                asan_object "$stem" "$registrar"
                registrars+=("$registrar")
                if [[ $name != fuzz-asan ]]; then
                    "$clang" "${flags[@]}" -DPQ_ASAN -fsanitize=address -fsanitize-address-use-after-scope \
                        -I"$arch" -Isrc/shared -Isrc/server -flto=full -Xclang -disable-llvm-passes \
                        -c "$unit" -o "$stem.bc"
                    bitcode+=("$stem.bc")
                fi;;
        esac
    else
        "$clang" "${flags[@]}" -I"$arch" -Isrc/shared -Isrc/server -c "$unit" -o "$stem.o"
        "$clang" "${flags[@]}" -I"$arch" -Isrc/shared -Isrc/server -flto=full -c "$unit" -o "$stem.bc"
        bitcode+=("$stem.bc")
    fi
    native+=("$stem.o")
done

if $asan; then
    asan_image "$objects/registrars" "${registrars[@]}"
    native+=("$objects/registrars.o")
fi
timeout 15 "$linker" -o "$build/$name" "${native[@]}"
binaries=("$build/$name")
if [[ $name == fuzz ]]; then
    # Coverage-guided variant: SanitizerCoverage callbacks are provided by tests/fuzz/engine.c,
    # and UBSan checks trap in place, so the binary still needs no runtime library.
    # Crypto gets edge coverage only: its constants would flood the comparison dictionary.
    # unsigned-integer-overflow stays off because the crypto code wraps intentionally.
    covered=("$objects/start.o")
    for unit in "${units[@]}"; do
        stem=$objects/${unit##*/}
        stem=${stem%.c}-cov
        coverage_flags "$unit"
        "$clang" "${flags[@]}" "${extra[@]}" -I"$arch" -Isrc/shared -Isrc/server -c "$unit" -o "$stem.o"
        covered+=("$stem.o")
    done
    timeout 15 "$linker" -o "$build/$name-cov" "${covered[@]}"
    binaries+=("$build/$name-cov")
fi
if ! $asan; then
    CC="$clang" LLVM_LINK="$llvm/llvm-link" LLVM_OPT="$llvm/opt" LLVM_NM="$llvm/llvm-nm" \
        LTO_NATIVE_OBJECTS="$objects/start.o" LTO_CFLAGS="${flags[*]}" PGO=off \
        timeout 30 sh "$greenfield/src/linker/lto.sh" "$objects/program.lto.o" O2 "${bitcode[@]}"
    timeout 15 "$linker" -o "$build/$name-lto" "$objects/start.o" "$objects/program.lto.o"
    binaries+=("$build/$name-lto")
elif [[ $name != fuzz-asan ]]; then
    timeout 30 "$llvm/llvm-link" "${bitcode[@]}" -o "$objects/linked.bc"
    timeout 30 "$llvm/opt" '-passes=internalize,lto<O2>' -internalize-public-api-list=runtime_entry \
        "$objects/linked.bc" -o "$objects/optimized.bc"
    timeout 30 "$llvm/opt" '-passes=asan<use-after-scope>' -asan-instrumentation-with-call-threshold=0 \
        "${asan_pass[@]}" "$objects/optimized.bc" -o "$objects/instrumented.bc"
    "$clang" "${flags[@]}" -x ir -Xclang -disable-llvm-passes \
        -S "$objects/instrumented.bc" -o "$objects/program.lto.s"
    asan_object "$objects/program.lto" _pq_asan_ctor_lto
    asan_image "$objects/registrars.lto" _pq_asan_ctor_lto
    timeout 15 "$linker" -o "$build/$name-lto" "${asan_native[@]}" \
        "$objects/program.lto.o" "$objects/registrars.lto.o"
    binaries+=("$build/$name-lto")
fi

asan_fault() {
    local probe=$1 direction=$2 status=0
    timeout 10 "$binary" "$probe" > "$objects/failure.log" 2>&1 || status=$?
    if [[ $status != 72 ]] ||
       ! grep -Eq "^asan: $direction address=0x[[:xdigit:]]{16} size=0x[[:xdigit:]]{16} pc=0x[[:xdigit:]]{16}$" "$objects/failure.log"; then
        cat "$objects/failure.log" >&2
        die "sanitizer probe $probe did not report the expected access (exit $status)"
    fi
}

for binary in "${binaries[@]}"; do
    sh "$greenfield/src/tools/audit_macos.sh" "$binary"
    libraries=$(otool -L "$binary")
    [[ $libraries == "$binary:" ]] || die "explicit dynamic dependencies: $libraries"
    undefined=$(nm -u "$binary")
    [[ -z $undefined ]] || die "undefined symbols: $undefined"
    if [[ $name != tls && $name != https && $name != https-asan && $name != fuzz && $name != fuzz-asan ]]; then
        timeout 10 "$binary"
    fi
    if [[ $name == stack ]]; then
        status=0
        timeout 10 "$binary" corrupt > "$objects/failure.log" 2>&1 || status=$?
        [[ $status == 70 ]] || die "stack canary failure did not exit 70: $status"
        grep -qx 'fatal: stack corruption detected' "$objects/failure.log" ||
            die 'missing stack corruption diagnostic'
        printf 'PASS: compiler-inserted stack canary detects corruption: %s\n' "${binary##*/}"
    fi
    if [[ $name == sanitizer ]]; then
        for probe in s u d l g c; do asan_fault "$probe" 'READ '; done
        for probe in r m p; do asan_fault "$probe" WRITE; done
        printf 'PASS: static/dynamic stack bounds and scope, globals, redzones, bulk operation and poisoned reuse probes\n'
    fi
    if [[ $name == runtime-asan ]]; then
        for probe in adjacent wiped tail freed map-tail unmapped; do asan_fault "$probe" 'READ '; done
        printf 'PASS: arena adjacency, rewind, trailing redzone, connection release and mapping probes\n'
    fi
done
