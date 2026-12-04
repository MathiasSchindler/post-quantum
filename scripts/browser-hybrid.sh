# Invoked by reference-tls.sh with a P-384 lab CA and leaf.
mode=$1
shift
bash "$script_dir/build-tls-peer.sh" tls-peer
bash "$script_dir/build-quic-peer.sh" quic-peer
timeout 10 ./tls-peer export-browser leaf.der leaf.key > credentials.bin

for binary do
    printf 'Checking %s browser-hybrid profile\n' "${binary##*/}"
    : > https.log
    "$binary" --browser-hybrid --tcp-only 0 < credentials.bin > https.log 2>&1 &
    tls_pid=$!
    port=$(wait_for_port "$tls_pid" https.log 's/^PORT ([0-9]+)$/\1/p')
    timeout -k 2 8 ./tls-peer https-browser "$port" http
    timeout -k 2 8 ./tls-peer https-browser "$port" loopback-ip
    timeout -k 2 8 ./tls-peer https-browser "$port" localhost
    timeout -k 2 8 ./tls-peer https-browser "$port" classical
    timeout -k 2 8 ./tls-peer https-browser "$port" wrong-browser-signature
    timeout -k 2 8 ./tls-peer https-browser "$port" hostname
    timeout -k 2 8 ./tls-peer https "$port" sig
    kill "$tls_pid"
    wait "$tls_pid" || [[ $? == 143 ]]
    tls_pid=

    : > https.log
    "$binary" --browser-hybrid 0 < credentials.bin > https.log 2>&1 &
    tls_pid=$!
    port=$(wait_for_port "$tls_pid" https.log 's/^PORT ([0-9]+)$/\1/p')
    timeout -k 2 8 ./quic-peer browser "$port"
    if [[ $mode == --browser-hybrid-lab ]]; then
        "$openssl" x509 -in root.pem -noout -fingerprint -sha384
        printf 'Browser-hybrid lab (Ctrl-C to stop): https://127.0.0.1:%s/\n' "$port"
        printf 'Also supported: https://localhost:%s/\n' "$port"
        printf 'Public lab root: %s/root.der\n' "$work"
        printf 'Use an isolated test system for any explicit trust changes.\n'
        while kill -0 "$tls_pid" >/dev/null 2>&1; do
            if ! kill -0 "$http_pid" 2>/dev/null; then
                printf 'The browser-hybrid lab has reached its time limit.\n'
                return 0
            fi
            sleep 1
        done
        die 'browser-hybrid listener stopped unexpectedly'
    fi
    kill "$tls_pid"
    wait "$tls_pid" || [[ $? == 143 ]]
    tls_pid=
done
