#!/bin/sh
# Ephemeral test certificates. They live in the build's OUT_DIR (never in the
# repository) and are regenerated whenever a test binary is compiled. The
# private keys are throwaway RSA keys for loopback tests, not credentials.
set -eu

out=${1:?usage: gen-test-certs.sh <output-dir>}
mkdir -p "$out"
cd "$out"

# name, CN, subjectAltName
self_signed() {
    # These are server leaves, not CAs. OpenSSL 3 defaults a self-signed
    # certificate to CA:TRUE unless the extension is explicit; rustls then
    # rejects the handshake with CaUsedAsEndEntity (seen on the Linux runner).
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
        -keyout "$1.key" -out "$1.pem" -subj "/CN=$2" \
        -addext "subjectAltName=$3" \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
        -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1
}

self_signed cert localhost "DNS:localhost,IP:127.0.0.1"
mv cert.key key.pem
# P0-14/EXT-H-05: names `localhost` and deliberately carries no IP SAN, so a
# client that verifies the resolved address instead of the configured host
# fails against its own correctly named backend.
self_signed hostonly localhost "DNS:localhost"
self_signed alpha alpha.example.test "DNS:alpha.example.test"
self_signed alpha2 alpha.example.test "DNS:alpha.example.test"
self_signed beta beta.example.test "DNS:beta.example.test"
self_signed gamma gamma.example.test "DNS:gamma.example.test"
self_signed wild wild.example.test "DNS:*.wild.example.test"

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -keyout mtls-ca.key -out mtls-ca.pem -subj "/CN=EQProxy Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1

openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -keyout mtls-server.key -out server.csr -subj "/CN=localhost" >/dev/null 2>&1
cat > server.ext <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -sha256 -in server.csr -CA mtls-ca.pem -CAkey mtls-ca.key \
    -CAcreateserial -out mtls-server.pem -days 3650 -extfile server.ext >/dev/null 2>&1

openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -keyout mtls-client.key -out client.csr -subj "/CN=eqproxy-test-client" >/dev/null 2>&1
cat > client.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -sha256 -in client.csr -CA mtls-ca.pem -CAkey mtls-ca.key \
    -CAcreateserial -out mtls-client.pem -days 3650 -extfile client.ext >/dev/null 2>&1

# O-04 (v0.10.5) hot-rotation fixtures: two CAs, each with a server and a
# client leaf, so a server certificate, a client certificate and the trusted
# client CA can be rotated with an overlap window and verified on the wire.
rot_ca() {
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
        -keyout "$1.key" -out "$1.pem" -subj "/CN=$2" \
        -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1
}
rot_ca rot-ca-a "EQProxy Rotation CA A"
rot_ca rot-ca-b "EQProxy Rotation CA B"
cat > rot-server.ext <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
cat > rot-client.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF
rot_leaf() {
    openssl req -new -newkey rsa:2048 -nodes -sha256 \
        -keyout "$1.key" -out "$1.csr" -subj "/CN=$3" >/dev/null 2>&1
    openssl x509 -req -sha256 -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" \
        -CAcreateserial -out "$1.pem" -days 3650 -extfile "$4" >/dev/null 2>&1
    rm -f "$1.csr"
}
rot_leaf rot-server-a rot-ca-a localhost rot-server.ext
rot_leaf rot-server-b rot-ca-b localhost rot-server.ext
rot_leaf rot-client-a rot-ca-a eqproxy-client-a rot-client.ext
rot_leaf rot-client-b rot-ca-b eqproxy-client-b rot-client.ext
rm -f server.csr server.ext client.csr client.ext mtls-ca.srl rot-server.ext rot-client.ext rot-ca-a.srl rot-ca-b.srl
chmod 600 ./*.key
