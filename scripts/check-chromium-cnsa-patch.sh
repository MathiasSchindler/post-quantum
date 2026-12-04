#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.."
project=$PWD
revision=5ff9b21a37fbc784561076fb23670ae4694bb605
mkdir -p .build
snapshot=$(mktemp -d .build/chromium-patch.XXXXXXXX)
sources=(net/quic/quic_session_pool.cc net/socket/ssl_client_socket_impl.cc
         net/ssl/ssl_config_service.h services/network/ssl_config_type_converter.cc)
cleanup() {
    local file
    cd "$project"
    for file in "${sources[@]}"; do rm -f -- "$snapshot/$file"; done
    for file in net/quic net/socket net/ssl net services/network services; do
        if [[ -d $snapshot/$file ]]; then rmdir "$snapshot/$file"; fi
    done
    rmdir "$snapshot"
}
trap cleanup EXIT

for file in "${sources[@]}"; do
    mkdir -p "$snapshot/$(dirname "$file")"
    curl -fsSL --max-time 20 \
        "https://raw.githubusercontent.com/chromium/chromium/$revision/$file" -o "$snapshot/$file"
done
cd "$snapshot"
git apply --check "$project/tests/chromium-cnsa-lab.patch"
printf 'PASS: lab client patch applies to Chromium %s (source-context check only)\n' "$revision"
