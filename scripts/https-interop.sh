# Invoked by reference-tls.sh with a private temporary directory and lab PKI.
bash "$script_dir/build-tls-peer.sh" tls-peer
timeout 10 ./tls-peer export > credentials.bin
"$openssl" req -new -key leaf.key -config ca.cnf -subj '/CN=Expired lab leaf' -out expired.csr
"$openssl" ca -config ca.cnf -batch -notext -startdate 20200101000000Z -enddate 20210101000000Z \
    -in expired.csr -out expired.pem
"$openssl" x509 -in expired.pem -outform DER -out expired.der
timeout 10 ./tls-peer export expired.der leaf.key > expired.bin

start_https() {
    local binary=$1 credentials=$2
    : > https.log
    "$binary" --tcp-only 0 < "$credentials" > https.log 2>&1 &
    tls_pid=$!
    https_port=$(wait_for_port "$tls_pid" https.log 's/^PORT ([0-9]+)$/\1/p')
}

stop_https() {
    kill "$tls_pid"
    local status=0
    wait "$tls_pid" || status=$?
    tls_pid=
    [[ $status == 143 ]] || { cat https.log >&2; die "unexpected HTTPS server exit: $status"; }
}

run_https() {
    local mode
    for mode; do
        if ! timeout -k 2 8 ./tls-peer https "$https_port" "$mode"; then
            cat https.log >&2
            die "HTTPS interop failed: $mode"
        fi
    done
}

for binary do
    printf 'Checking %s\n' "${binary##*/}"
    start_https "$binary" credentials.bin
    if timeout 4 "$binary" invalid < credentials.bin > native.log 2>&1 ||
       ! grep -Fq 'port must be a number' native.log; then
        cat native.log >&2
        die 'expected explicit invalid-port failure'
    fi
    if timeout 4 "$binary" 0 < /dev/null > native.log 2>&1 ||
       ! grep -Fq 'invalid credential bundle' native.log; then
        cat native.log >&2
        die 'expected explicit missing-credentials failure'
    fi
    run_https http no-alpn boundary oversize host strict-ip-host duplicate body chunked route slow-header \
        tls12 hybrid no-share sig suite alpn hostname untrusted malformed-share bad-tag bad-finished \
        isolation capacity http
    grep -qx 'PEAK_ACTIVE 8' https.log || die 'did not observe the configured admission cap'
    grep -Eq '^FIRST_HANDSHAKE_US [1-9][0-9]*$' https.log || die 'missing handshake timing'
    grep -qx 'RUNTIME_BYTES 1114112' https.log || die 'runtime mapping differs from the intended cap'
    grep -E '^(RUNTIME_BYTES|FIRST_HANDSHAKE_US|PEAK_ACTIVE 8)' https.log
    timeout 4 ./tls-peer peak-memory "$tls_pid"
    stop_https
    start_https "$binary" expired.bin
    run_https expired
    stop_https
done

"$openssl" ca -config ca.cnf -revoke leaf.pem
publish_crl
for binary do
    start_https "$binary" credentials.bin
    run_https revoked
    stop_https
done
