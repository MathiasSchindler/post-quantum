# Invoked by reference-tls.sh after creating the temporary lab PKI.
mode=$1
binary=$2

bash "$script_dir/build-tls-peer.sh" tls-peer
bash "$script_dir/build-quic-peer.sh" quic-peer
timeout 10 ./tls-peer export > credentials.bin

# Give the rejected leaf its own key and serial. Publish both cases before any
# client fetch, so CRL caches cannot confuse the valid and revoked tests.
"$openssl" genpkey -algorithm ML-DSA-87 -out browser-revoked.key
"$openssl" req -new -key browser-revoked.key -config ca.cnf \
    -subj '/CN=PQC revoked browser leaf' -out browser-revoked.csr
revoked_ski=$(key_identifier browser-revoked.key)
[[ ${#revoked_ski} == 143 && $revoked_ski != "$leaf_ski" ]] || die 'unexpected revoked leaf key identifier'
printf '\n[leaf]\nsubjectKeyIdentifier = %s\n' "$revoked_ski" >> ca.cnf
"$openssl" ca -config ca.cnf -batch -notext -in browser-revoked.csr -out browser-revoked.pem
"$openssl" x509 -in browser-revoked.pem -outform DER -out browser-revoked.der
check_der browser-revoked.der 3
"$openssl" ca -config ca.cnf -revoke browser-revoked.pem
publish_crl
timeout 10 ./tls-peer export browser-revoked.der browser-revoked.key > browser-revoked.bin

: > browser-tcp.log
"$binary" --tcp-only 0 < credentials.bin > browser-tcp.log 2>&1 &
tls_pid=$!
tcp_port=$(wait_for_port "$tls_pid" browser-tcp.log 's/^PORT ([0-9]+)$/\1/p')

: > browser-dual.log
"$binary" 0 < credentials.bin > browser-dual.log 2>&1 &
browser_dual_pid=$!
dual_port=$(wait_for_port "$browser_dual_pid" browser-dual.log 's/^PORT ([0-9]+)$/\1/p')

: > browser-revoked.log
"$binary" 0 < browser-revoked.bin > browser-revoked.log 2>&1 &
browser_revoked_pid=$!
revoked_port=$(wait_for_port "$browser_revoked_pid" browser-revoked.log 's/^PORT ([0-9]+)$/\1/p')

timeout -k 2 8 ./tls-peer https "$tcp_port" http
timeout -k 2 8 ./tls-peer https "$tcp_port" hostname
timeout -k 2 8 ./tls-peer https "$tcp_port" untrusted
timeout -k 2 8 ./tls-peer https "$revoked_port" revoked
timeout -k 2 8 ./quic-peer discover "$dual_port"
timeout -k 2 8 ./quic-peer revoked "$revoked_port"

live_crl_client() {
    local port=$1
    printf 'GET / HTTP/1.1\r\nHost: pqc.test\r\nConnection: close\r\n\r\n' |
        timeout -k 2 8 "$openssl" s_client -connect "127.0.0.1:$port" -servername pqc.test \
            -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups MLKEM1024 -sigalgs mldsa87 \
            -verify_return_error -verify_hostname pqc.test -verifyCAfile root.pem \
            -no-CAfile -no-CApath -no-CAstore -x509_strict -crl_check -crl_download \
            -brief -ign_eof -nocommands
}
if ! live_crl_client "$tcp_port" > good.log 2>&1 || ! grep -Fxq 'Post-quantum HTTPS' good.log; then
    cat good.log http.log >&2
    die 'valid leaf failed live CRL verification or did not return the expected body'
fi
if live_crl_client "$revoked_port" > revoked.log 2>&1 ||
   ! grep -Fiq 'certificate revoked' revoked.log || grep -q '^HTTP/' revoked.log; then
    cat revoked.log http.log >&2
    die 'revoked leaf was not rejected by live CRL verification'
fi
[[ $(grep -c '"GET /lab.crl HTTP/1\.[01]" 200' http.log) -ge 2 ]] || die 'missing successful live CRL fetches'
printf 'PASS: strict browser lab fixtures (OpenSSL controls only, not a browser result)\n'

if [[ $mode == --browser-lab-check ]]; then return 0; fi

"$openssl" x509 -in root.pem -noout -fingerprint -sha384
printf '\nBrowser lab ready (loopback only; Ctrl-C to stop and remove the fixtures).\n'
printf '  Root to trust on an isolated test system: %s/root.der\n' "$work"
printf '  Signed CRL: http://127.0.0.1:%s/lab.crl\n' "$crl_port"
printf '  Valid TCP only: https://pqc.test:%s/\n' "$tcp_port"
printf '  Wrong name:     https://wrong.pqc.test:%s/\n' "$tcp_port"
printf '  Valid TCP+QUIC: https://pqc.test:%s/\n' "$dual_port"
printf '  Revoked leaf:   https://pqc.test:%s/\n' "$revoked_port"
printf 'Use only a controlled browser that passes the strict ClientHello preflight.\n'

while kill -0 "$tls_pid" "$browser_dual_pid" "$browser_revoked_pid" 2>/dev/null; do
    if ! kill -0 "$http_pid" 2>/dev/null; then
        printf 'The browser lab has reached its time limit.\n'
        return 0
    fi
    sleep 1
done
die 'a strict browser lab listener stopped unexpectedly'
