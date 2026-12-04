# Invoked by reference-tls.sh with a private temporary directory and lab PKI.
project=$(cd "$script_dir/.." && pwd)
llvm=${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}
bash "$script_dir/build-quic-peer.sh" quic-peer
timeout -k 2 15 ./quic-peer server > quic.log 2>&1 &
tls_pid=$!
port=$(wait_for_port "$tls_pid" quic.log 's/^PORT ([0-9]+)$/\1/p')
if ! timeout -k 2 10 ./quic-peer client "$port" || ! wait "$tls_pid"; then
    cat quic.log >&2
    die 'independent QUIC HTTP/3 reference failed'
fi
tls_pid=

if (($#)); then
    "$llvm/clang" -std=c11 -O2 -Wall -Wextra -Wconversion -Werror \
        -I"$project/src/shared" -I"$project/src/server" "$project/tests/quic-vectors.c" \
        "$project"/src/server/tls.c "$project"/src/server/quic_wire.c "$project"/src/server/quic_recovery.c \
        "$project"/src/server/h3.c "$project"/src/server/http.c "$project"/src/shared/crypto/*.c \
        "$project/src/shared/arch/portable/crypto.c" -o quic-vectors
    timeout 10 ./quic-vectors
    bash "$script_dir/build-tls-peer.sh" tls-peer
    timeout 10 ./tls-peer export > credentials.bin

    stop_server() {
        kill "$tls_pid"
        local status=0
        wait "$tls_pid" || status=$?
        tls_pid=
        [[ $status == 143 ]] || { cat https.log >&2; die "unexpected native server exit: $status"; }
    }

    start_relay() {
        : > relay.log
        ./quic-peer "$@" > relay.log 2>&1 &
        relay_pid=$!
        relay_port=$(wait_for_port "$relay_pid" relay.log 's/^PORT ([0-9]+)$/\1/p')
    }

    stop_relay() {
        kill "$relay_pid"
        local status=0
        wait "$relay_pid" || status=$?
        relay_pid=
        [[ $status == 143 ]] || { cat relay.log >&2; die "unexpected UDP relay exit: $status"; }
    }

    for binary do
        printf 'Checking %s\n' "${binary##*/}"
        : > https.log
        "$binary" 0 < credentials.bin > https.log 2>&1 &
        tls_pid=$!
        port=$(wait_for_port "$tls_pid" https.log 's/^PORT ([0-9]+)$/\1/p')
        if ! timeout -k 2 12 ./quic-peer discover "$port"; then
            cat https.log >&2
            die "native HTTP/3 failed: ${binary##*/}"
        fi
        timeout -k 2 6 ./quic-peer fallback "$port"
        timeout -k 2 6 ./quic-peer bad-alpn "$port"
        start_relay relay "$port"
        if ! timeout -k 2 12 ./quic-peer client "$relay_port"; then
            cat relay.log https.log >&2
            die 'HTTP/3 failed across the impaired local UDP path'
        fi
        for marker in RETRY_BUDGET DROPPED_HANDSHAKE REORDERED_HANDSHAKE PQ_FLIGHT_OVER_INITIAL_BUDGET; do
            grep -q "^$marker" relay.log || { cat relay.log >&2; die "missing UDP relay evidence: $marker"; }
        done
        grep -v '^PORT ' relay.log
        stop_relay
        stop_server

        start_relay blackhole
        if timeout 4 "$binary" "$relay_port" < credentials.bin > native.log 2>&1 ||
           ! grep -Fq 'could not bind UDP loopback listener' native.log; then
            cat native.log >&2
            die 'default mode must reject an occupied UDP port'
        fi
        : > https.log
        "$binary" --tcp-only "$relay_port" < credentials.bin > https.log 2>&1 &
        tls_pid=$!
        port=$(wait_for_port "$tls_pid" https.log 's/^PORT ([0-9]+)$/\1/p')
        [[ $port == "$relay_port" ]] || die 'TCP-only and blocked UDP test origins differ'
        timeout -k 2 6 ./quic-peer tcp-only "$port"
        stop_server
        stop_relay
    done
    "$openssl" ca -config ca.cnf -revoke leaf.pem
    publish_crl
    : > https.log
    "$1" 0 < credentials.bin > https.log 2>&1 &
    tls_pid=$!
    port=$(wait_for_port "$tls_pid" https.log 's/^PORT ([0-9]+)$/\1/p')
    timeout -k 2 8 ./quic-peer revoked "$port"
    stop_server
fi
