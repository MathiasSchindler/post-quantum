#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.."
llvm=${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}
openssl=${OPENSSL_ROOT:-/opt/homebrew/opt/openssl@3}
revision=c719d09ba78c58c8a2083f0967c23fafb2e088bc
cache=.build/acvp/$revision
mkdir -p "$cache"

fetch() {
    local family=$1 out=$cache/$1.json
    [[ -s $out ]] && return
    curl -fsSL --max-time 60 \
        "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$revision/gen-val/json-files/$family/internalProjection.json" \
        -o "$out.partial"
    mv -f "$out.partial" "$out"
}

for family in ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 ML-DSA-keyGen-FIPS204 \
              ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204; do
    fetch "$family"
done

emit_vectors() {
    jq -er '.testGroups[] | select(.parameterSet=="ML-KEM-1024") | .tests[] |
        ["kem-keygen",.tcId,(.d+.z),.ek,.dk] | @tsv' "$cache/ML-KEM-keyGen-FIPS203.json"
    jq -er 'def verdict: if .testPassed then "01" else "00" end;
        .testGroups[] | select(.parameterSet=="ML-KEM-1024") | .function as $f | .tests[] |
        if $f=="encapsulation" then ["kem-encaps",.tcId,.m,.ek,.c,.k]
        elif $f=="decapsulation" then ["kem-decaps",.tcId,.dk,.c,.k]
        elif $f=="encapsulationKeyCheck" then ["kem-ek-check",.tcId,.ek,verdict]
        elif $f=="decapsulationKeyCheck" then ["kem-dk-check",.tcId,.dk,verdict]
        else error("unexpected ML-KEM vector group") end | @tsv' "$cache/ML-KEM-encapDecap-FIPS203.json"
    jq -er '.testGroups[] | select(.parameterSet=="ML-KEM-768" and .function=="encapsulation") | .tests[] |
        ["kem-encaps-768",.tcId,.m,.ek,.c,.k] | @tsv' "$cache/ML-KEM-encapDecap-FIPS203.json"
    jq -er '.testGroups[] | select(.parameterSet=="ML-DSA-87") | .tests[] |
        ["dsa-keygen",.tcId,.seed,.pk,.sk] | @tsv' "$cache/ML-DSA-keyGen-FIPS204.json"
    jq -er 'def span: if .=="" then "-" else . end;
        .testGroups[] | select(.parameterSet=="ML-DSA-87" and .signatureInterface=="external" and .preHash=="pure") |
        .tests[] | ["dsa-sign",.tcId,(.rnd // ("00"*32)),.sk,(.message|span),(.context|span),.signature] |
        @tsv' "$cache/ML-DSA-sigGen-FIPS204.json"
    jq -er 'def span: if .=="" then "-" else . end;
        .testGroups[] | select(.parameterSet=="ML-DSA-87" and .signatureInterface=="external" and .preHash=="pure") |
        .tests[] | ["dsa-verify",.tcId,.pk,(.message|span),(.context|span),.signature,
        (if .testPassed then "01" else "00" end)] | @tsv' "$cache/ML-DSA-sigVer-FIPS204.json"
}

flags=(-std=c11 -O2 -Wall -Wextra -Werror -Wconversion -Isrc/shared)
emit_vectors > "$cache/cases.tsv"
for backend in portable macos-arm64; do
    extra=()
    [[ $backend != macos-arm64 ]] || extra=(-march=armv8-a+crypto)
    "$llvm/clang" "${flags[@]}" "${extra[@]}" -ffreestanding -fno-builtin -I"$openssl/include" \
        tests/crypto-vectors.c src/shared/crypto/*.c "src/shared/arch/$backend/crypto.c" \
        -L"$openssl/lib" "-Wl,-rpath,$openssl/lib" -lcrypto -o "$cache/crypto-vectors-$backend"
    printf 'Checking crypto backend: %s\n' "$backend"
    timeout -k 2 90 "$cache/crypto-vectors-$backend" < "$cache/cases.tsv"
done
