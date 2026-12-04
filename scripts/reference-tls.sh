#!/bin/bash
set -euo pipefail

die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

script_dir=$(cd "$(dirname "$0")" && pwd)
usage() { die 'usage: reference-tls.sh [--quic-reference | --native|--https|--quic|--browser-hybrid ABS_BINARY ABS_LTO_BINARY | --browser-lab|--browser-lab-check|--browser-hybrid-lab ABS_BINARY]'; }
case ${1:-} in
    '') [[ $# == 0 ]] || usage;;
    --quic-reference) [[ $# == 1 ]] || usage;;
    --native|--https|--quic|--browser-hybrid) [[ $# == 3 && -x $2 && -x $3 ]] || usage;;
    --browser-lab|--browser-lab-check|--browser-hybrid-lab) [[ $# == 2 && $2 == /* && -x $2 ]] || usage;;
    *) usage;;
esac

openssl=${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}
[[ -x $openssl ]] || die 'set OPENSSL to the OpenSSL 3.5.9 executable'
version=$("$openssl" version)
[[ $version == 'OpenSSL 3.5.9 '* && $version == *'(Library: OpenSSL 3.5.9 '* ]] ||
    die "expected OpenSSL 3.5.9, got $version"

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/pqc-reference.XXXXXXXX")
cd "$work"
work=$PWD
http_pid=
tls_pid=
relay_pid=
browser_dual_pid=
browser_revoked_pid=
cleanup() {
    local pid
    for pid in "$browser_dual_pid" "$browser_revoked_pid"; do
        if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    done
    if [[ -n $http_pid ]]; then kill "$http_pid" 2>/dev/null || true; wait "$http_pid" 2>/dev/null || true; fi
    if [[ -n $tls_pid ]]; then kill "$tls_pid" 2>/dev/null || true; wait "$tls_pid" 2>/dev/null || true; fi
    if [[ -n $relay_pid ]]; then kill "$relay_pid" 2>/dev/null || true; wait "$relay_pid" 2>/dev/null || true; fi
    rm -f -- "$work"/{root.key,root.pem,root.der,leaf.key,leaf.csr,leaf.pem,leaf.der,1000.pem,ca.cnf,index.txt,index.txt.attr,index.txt.old,index.txt.attr.old,serial,serial.old,crlnumber,crlnumber.old,http.log,server.log,good.log,bad-name.log,revoked.log,handshake.trace,public/lab.crl,lab.crl.next,tls-peer,credentials.bin,native.log,https.log,expired.csr,expired.pem,expired.der,expired.bin,1001.pem,quic-peer,quic.log,quic-vectors,relay.log}
    rm -f -- "$work"/{browser-revoked.key,browser-revoked.csr,browser-revoked.pem,browser-revoked.der,browser-revoked.bin,browser-tcp.log,browser-dual.log,browser-revoked.log}
    rmdir "$work/public" "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir public

wait_for_port() {
    local pid=$1 log=$2 pattern=$3 port attempt
    for ((attempt=0; attempt<100; attempt++)); do
        port=$(sed -nE "$pattern" "$log")
        if [[ $port =~ ^[1-9][0-9]*$ ]]; then printf '%s\n' "$port"; return; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    cat "$log" >&2
    die "fixture did not publish its loopback port: $log"
}

# Disable proxies and serve only the public CRL, never the CA directory.
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
crl_lifetime=90
if [[ ${1:-} == --browser-lab || ${1:-} == --browser-hybrid-lab ]]; then crl_lifetime=900; fi
timeout -k 2 "$crl_lifetime" python3 -u -m http.server 0 --bind 127.0.0.1 --directory public >http.log 2>&1 &
http_pid=$!
crl_port=$(wait_for_port "$http_pid" http.log 's/^Serving HTTP on 127\.0\.0\.1 port ([0-9]+) .*/\1/p')

key_identifier() {
    "$openssl" pkey -in "$1" -pubout -outform DER |
        "$openssl" dgst -sha384 -binary | xxd -p -c 48 | sed 's/../&:/g; s/:$//'
}

key_options=(-algorithm ML-DSA-87)
digest=default
subject_alt_names=DNS:pqc.test
if [[ ${1:-} == --browser-hybrid || ${1:-} == --browser-hybrid-lab ]]; then
    key_options=(-algorithm EC -pkeyopt ec_paramgen_curve:secp384r1)
    digest=sha384
    subject_alt_names=DNS:pqc.test,DNS:localhost,IP:127.0.0.1
fi
"$openssl" genpkey "${key_options[@]}" -out root.key
"$openssl" genpkey "${key_options[@]}" -out leaf.key
root_ski=$(key_identifier root.key)
leaf_ski=$(key_identifier leaf.key)
[[ $root_ski != "$leaf_ski" && ${#root_ski} == 143 && ${#leaf_ski} == 143 ]] ||
    die 'unexpected SHA-384 key identifiers'
touch index.txt
printf '1000\n' >serial
printf '1000\n' >crlnumber
cat >ca.cnf <<EOF
[req]
distinguished_name = dn
[dn]
[ca]
default_ca = lab
[lab]
database = index.txt
new_certs_dir = .
serial = serial
crlnumber = crlnumber
certificate = root.pem
private_key = root.key
default_days = 2
default_crl_days = 1
default_md = $digest
policy = leaf_dn
x509_extensions = leaf
crl_extensions = crl
[leaf_dn]
commonName = supplied
[root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = $root_ski
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $subject_alt_names
authorityKeyIdentifier = keyid:always
subjectKeyIdentifier = $leaf_ski
crlDistributionPoints = URI:http://127.0.0.1:$crl_port/lab.crl
[crl]
authorityKeyIdentifier = keyid:always
EOF

req_digest=()
if [[ $digest == sha384 ]]; then req_digest=(-sha384); fi
"$openssl" req -new -x509 -key root.key ${req_digest[@]+"${req_digest[@]}"} -config ca.cnf -extensions root \
    -days 2 -subj '/CN=PQC Milestone 1 Root' -out root.pem
"$openssl" req -new -key leaf.key -config ca.cnf -subj '/CN=pqc.test' -out leaf.csr
"$openssl" ca -config ca.cnf -batch -notext -in leaf.csr -out leaf.pem

check_der() {
    local file=$1 count=$2
    "$openssl" asn1parse -inform DER -in "$file" | awk -v expected="$count" '
      pending && /prim: *NULL/ { bad=1 }
      /prim: *OBJECT *:(id-)?(ml-dsa-87|ML-DSA-87)[[:space:]]*$/ { found++; pending=1; next }
      { pending=0 }
      END { exit bad || found != expected }
    ' || die "$file does not have the expected ML-DSA-87 identifiers with absent parameters"
}

for cert in root leaf; do
    "$openssl" x509 -in "$cert.pem" -outform DER -out "$cert.der"
    if [[ $digest == default ]]; then check_der "$cert.der" 3; fi
done
for cert in root leaf; do
    case $cert in root) expected=$root_ski;; leaf) expected=$leaf_ski;; esac
    actual=$("$openssl" x509 -in "$cert.pem" -noout -ext subjectKeyIdentifier |
        awk 'NR==2 {gsub(/[[:space:]]/, ""); print tolower($0)}')
    expected=$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')
    [[ $actual == "$expected" ]] || die "$cert certificate has an unexpected key identifier"
done
"$openssl" verify -CAfile root.pem -no-CApath -no-CAstore -x509_strict -check_ss_sig \
    -purpose sslserver -verify_hostname pqc.test leaf.pem

publish_crl() {
    "$openssl" ca -config ca.cnf -gencrl | "$openssl" crl -outform DER -out lab.crl.next
    if [[ $digest == default ]]; then check_der lab.crl.next 2; fi
    "$openssl" crl -inform DER -in lab.crl.next -noout -verify -CAfile root.pem
    mv -f lab.crl.next public/lab.crl
}
publish_crl

if (($#)); then
    if [[ $1 == --quic-reference ]]; then source "$script_dir/quic-interop.sh"
    elif [[ $1 == --quic ]]; then source "$script_dir/quic-interop.sh" "$2" "$3"
    elif [[ $1 == --native ]]; then source "$script_dir/native-tls.sh" "$2" "$3"
    elif [[ $1 == --browser-lab || $1 == --browser-lab-check ]]; then source "$script_dir/browser-lab.sh" "$1" "$2"
    elif [[ $1 == --browser-hybrid || $1 == --browser-hybrid-lab ]]; then source "$script_dir/browser-hybrid.sh" "$@"
    else source "$script_dir/https-interop.sh" "$2" "$3"
    fi
    exit
fi

profile=(-tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups MLKEM1024 -sigalgs mldsa87)
timeout -k 2 60 "$openssl" s_server -accept 127.0.0.1:0 "${profile[@]}" \
    -cert leaf.pem -key leaf.key -no_cache -no_ticket -num_tickets 0 -www \
    >server.log 2>&1 </dev/null &
tls_pid=$!
tls_port=$(wait_for_port "$tls_pid" server.log 's/^ACCEPT 127\.0\.0\.1:([0-9]+)$/\1/p')

request() {
    local host=$1
    shift
    printf 'GET / HTTP/1.0\r\nHost: pqc.test\r\n\r\n' |
        timeout -k 2 10 "$openssl" s_client -connect "127.0.0.1:$tls_port" "${profile[@]}" \
            -servername pqc.test -verify_hostname "$host" -verify_return_error \
            -verifyCAfile root.pem -no-CAfile -no-CApath -no-CAstore \
            -x509_strict -check_ss_sig -crl_check -crl_download \
            -brief -ign_eof -nocommands "$@"
}

if ! request pqc.test -trace -msgfile handshake.trace >good.log 2>&1; then
    cat good.log server.log http.log >&2
    die 'reference TLS handshake failed'
fi
for evidence in '^Protocol version: TLSv1\.3' '^Ciphersuite: TLS_AES_256_GCM_SHA384' \
    '^Negotiated TLS1\.3 group: MLKEM1024' '^Signature type: (id-)?(ML-DSA-87|mldsa87)' \
    '^Verification: OK' '^HTTP/1\.0 200 ok'; do
    grep -iEq "$evidence" good.log || { cat good.log >&2; die "missing TLS evidence: $evidence"; }
done
awk '
    /^[[:space:]]*ClientHello,/ { side="client"; hellos[side]++; next }
    /^[[:space:]]*ServerHello,/ { side="server"; hellos[side]++; next }
    /extension_type=key_share\(51\)/ {
        if (getline <= 0 || $0 !~ /NamedGroup: .* \(514\)$/) bad=1
        if (getline <= 0 || $0 !~ /key_exchange: +\(len=1568\):/) bad=1
        shares[side]++
    }
    END {
        exit bad || hellos["client"] != 1 || hellos["server"] != 1 ||
             shares["client"] != 1 || shares["server"] != 1
    }
' handshake.trace || die 'expected one initial ML-KEM-1024 exchange with 1568-byte shares and no retry'

require_rejection() {
    local host=$1 reason=$2 log=$3
    if request "$host" >"$log" 2>&1 || ! grep -Fiq "$reason" "$log" ||
       grep -q '^HTTP/' "$log"; then
        cat "$log" >&2
        die "expected TLS rejection: $reason"
    fi
}

require_rejection wrong.pqc.test 'hostname mismatch' bad-name.log
"$openssl" ca -config ca.cnf -revoke leaf.pem
publish_crl
require_rejection pqc.test 'certificate revoked' revoked.log
[[ $(grep -c '"GET /lab.crl HTTP/1\.[01]" 200' http.log) -ge 2 ]] ||
    { cat http.log >&2; die 'missing successful live CRL fetches'; }

grep -Ei '^(Protocol version|Ciphersuite|Negotiated TLS1\.3 group|Signature type|Verification|HTTP/)' good.log
printf 'PASS: initial ML-KEM-1024 key share and ciphertext verified; no retry\n'
printf 'PASS: wrong hostname and revoked leaf rejected using the private CA and live CRL\n'
