#!/bin/bash
set -euo pipefail
TMP=$(mktemp -d /tmp/gdpr-certtest-XXXXXX)
trap 'rm -rf "$TMP"' EXIT

# Временный CA, чтобы проверить только команды openssl из fix_cert_san.sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/ca.key" -out "$TMP/ca.crt" \
  -days 2 -subj "/CN=Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1

cat > "$TMP/san.cnf" <<'EOF'
[req]
distinguished_name=req_distinguished_name
req_extensions=v3_req
prompt=no
[req_distinguished_name]
C=BY
ST=Grodno
L=Grodno
O=GDPR Lab
OU=Video Security
CN=videoserver
[v3_req]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=@alt
[alt]
DNS.1=videoserver
DNS.2=localhost
IP.1=192.168.56.240
IP.2=192.168.56.50
IP.3=127.0.0.1
EOF

openssl genrsa -out "$TMP/server.key" 2048 >/dev/null 2>&1
openssl req -new -key "$TMP/server.key" -out "$TMP/server.csr" -config "$TMP/san.cnf"
openssl x509 -req -in "$TMP/server.csr" \
  -CA "$TMP/ca.crt" -CAkey "$TMP/ca.key" -CAcreateserial \
  -out "$TMP/server.crt" -days 365 -sha256 \
  -extfile "$TMP/san.cnf" -extensions v3_req
openssl verify -CAfile "$TMP/ca.crt" "$TMP/server.crt"
openssl x509 -in "$TMP/server.crt" -noout -subject -issuer -ext subjectAltName
echo TEST_OK
