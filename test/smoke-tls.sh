#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 IMAGE (already present in the local Docker daemon)" >&2
    exit 2
fi

host=pqc-smoke.test
fixtures=$(mktemp -d)
image=$1
container=
backend=
network=
docker_local() { docker --host unix:///var/run/docker.sock "$@"; }
cleanup() {
    if [[ -n $container ]]; then docker_local rm -f "$container" >/dev/null 2>&1 || true; fi
    if [[ -n $backend ]]; then docker_local rm -f "$backend" >/dev/null 2>&1 || true; fi
    if [[ -n $network ]]; then docker_local network rm "$network" >/dev/null 2>&1 || true; fi
    rm -rf -- "$fixtures"
}
trap cleanup EXIT

# Use only short-lived fixture material. The local Docker daemon is explicit.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=PQC Smoke Test CA' \
    -keyout "$fixtures/ca.key" -out "$fixtures/ca.crt" 2>"$fixtures/openssl.log"
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$host" \
    -keyout "$fixtures/server.key" -out "$fixtures/server.csr" 2>>"$fixtures/openssl.log"
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$host" >"$fixtures/server.ext"
openssl x509 -req -in "$fixtures/server.csr" -CA "$fixtures/ca.crt" -CAkey "$fixtures/ca.key" \
    -CAcreateserial -days 1 -extfile "$fixtures/server.ext" -out "$fixtures/server.crt" 2>>"$fixtures/openssl.log"

client() {
    local protocol=$1 group=$2 hostname=$3
    timeout 10 docker --host unix:///var/run/docker.sock exec -i "$container" \
        openssl s_client -brief -connect 127.0.0.1:443 "-$protocol" -groups "$group" \
        -servername "$host" -verify_hostname "$hostname" -verify_return_error \
        -CAfile /pqc-ca.crt </dev/null
}

check_handshake() {
    local protocol=$1 expected_protocol=$2 group=$3 output
    output=$(client "$protocol" "$group" "$host" 2>&1) || {
        printf '%s\n' "$output" >&2
        return 1
    }
    grep -Fx "Protocol version: $expected_protocol" <<<"$output"
    grep -Fx 'Verification: OK' <<<"$output"
    grep -E "^(Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key): $group(,|[[:space:]]|$)" <<<"$output"
}

# Require linked NGINX build information and a capable CLI inside the image.
# The CLI version alone cannot establish what is linked into the NGINX server.
check_runtime() {
    local nginx_build
    nginx_build=$(docker_local exec "$container" nginx -V 2>&1)
    printf '%s\n' "$nginx_build" | grep -E '^(nginx version:|built with OpenSSL|running with OpenSSL)'
    grep -q '^built with OpenSSL' <<<"$nginx_build"
    docker_local exec "$container" sh -c 'ldd "$(command -v nginx)"' \
        | grep -E 'lib(ssl|crypto)\.so'
    docker_local exec "$container" openssl version
    docker_local exec "$container" openssl list -tls-groups | grep -qw X25519MLKEM768
}

check_bad_hostname() {
    local output
    if output=$(client tls1_3 X25519 invalid.test 2>&1); then
        echo 'Unexpected success for invalid certificate hostname' >&2
        return 1
    fi
    grep -qi 'hostname mismatch' <<<"$output" || { printf '%s\n' "$output" >&2; return 1; }
}

# Run in a disposable CI Docker daemon. The existing nginx-proxy integration
# uses a Docker socket for discovery; no ports are published here.
network="pqc-proxy-$(basename "$fixtures")"
docker_local network create --internal "$network" >/dev/null
backend=$(docker_local run --pull=never --detach --network "$network" --expose 80 \
    --env "VIRTUAL_HOST=$host" --env VIRTUAL_PORT=80 --entrypoint sh "$image" -c 'sleep 300')
container=$(docker_local run --pull=never --detach --network "$network" \
    --mount type=bind,src=/var/run/docker.sock,dst=/tmp/docker.sock,readonly \
    --mount "type=bind,src=$fixtures/server.crt,dst=/etc/nginx/certs/$host.crt,readonly" \
    --mount "type=bind,src=$fixtures/server.key,dst=/etc/nginx/certs/$host.key,readonly" \
    --mount "type=bind,src=$fixtures/ca.crt,dst=/pqc-ca.crt,readonly" "$image")

ready=false
for _ in {1..20}; do
    if client tls1_3 X25519 "$host" >"$fixtures/ready.log" 2>&1; then ready=true; break; fi
    sleep 1
done
if [[ $ready != true ]]; then
    cat "$fixtures/ready.log" >&2
    docker_local logs --tail 25 "$container" >&2
    exit 1
fi

check_runtime
docker_local exec "$container" nginx -T >"$fixtures/rendered.conf" 2>"$fixtures/nginx-config.log" \
    || { cat "$fixtures/nginx-config.log" >&2; exit 1; }
grep -Eq '^[[:space:]]*server_name[[:space:]]+pqc-smoke\.test;' "$fixtures/rendered.conf"
# No SSL_POLICY override was set. Assert the existing Mozilla-Intermediate
# default rendered its two protocol versions before exercising TLS 1.2.
grep -Eq '^[[:space:]]*ssl_protocols TLSv1\.2 TLSv1\.3;' "$fixtures/rendered.conf"

check_handshake tls1_3 TLSv1.3 X25519MLKEM768
check_handshake tls1_3 TLSv1.3 X25519
check_handshake tls1_2 TLSv1.2 X25519
check_bad_hostname
