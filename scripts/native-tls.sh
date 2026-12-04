# Invoked by reference-tls.sh after creating the temporary lab PKI.
bash "$script_dir/build-tls-peer.sh" tls-peer
timeout 10 ./tls-peer export > credentials.bin
timeout 10 ./tls-peer core-tests < credentials.bin

run_peer() {
    local binary=$1 mode=$2 port
    : > native.log
    timeout -k 2 12 "$binary" < credentials.bin > native.log 2>&1 &
    tls_pid=$!
    port=$(wait_for_port "$tls_pid" native.log 's/^PORT ([0-9]+)$/\1/p')
    if ! timeout -k 2 8 ./tls-peer "$port" "$mode" || ! wait "$tls_pid"; then
        cat native.log >&2
        die "native interop failed: ${binary##*/}, $mode"
    fi
    tls_pid=
    if [[ $mode == good ]]; then
        grep -qx ESTABLISHED native.log && grep -qx APPLICATION native.log && grep -qx CLOSED native.log ||
            { cat native.log >&2; die 'missing authentication, app data, or clean shutdown'; }
    elif grep -Eq '^(ESTABLISHED|APPLICATION)$' native.log; then
        cat native.log >&2
        die 'a rejected connection reached the application'
    fi
}

for binary do
    printf 'Checking %s\n' "${binary##*/}"
    for mode in good tls12 hybrid browser-offer no-share sig suite hostname; do run_peer "$binary" "$mode"; done
done
"$openssl" ca -config ca.cnf -revoke leaf.pem
publish_crl
for binary do run_peer "$binary" revoked; done
