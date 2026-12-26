#!/bin/bash
# Перевыпуск сертификата сервера videoserver с SAN 192.168.56.240.
# CA остаётся тем же (GDPR Lab Root CA), поэтому на Windows достаточно
# один раз доверить gdpr-ca.crt.
#
# Запуск (нужен root, поэтому интерактивный sudo):
#   sudo bash /tmp/fix_cert_san.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Запусти через sudo: sudo bash $0" >&2
    exit 1
fi

DIR=/etc/ssl/gdpr
TS=$(date +%Y%m%d-%H%M%S)
TMP=$(mktemp -d /tmp/gdpr-cert-XXXXXX)
trap 'rm -rf "$TMP"' EXIT

# Бэкапы старого сертификата/ключа/конфига
cp "$DIR/server.crt" "$DIR/server.crt.bak-$TS"
cp "$DIR/server.key" "$DIR/server.key.bak-$TS"
if [ -f "$DIR/san.cnf" ]; then
    cp "$DIR/san.cnf" "$DIR/san.cnf.bak-$TS"
fi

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

# Сначала собираем всё во временном каталоге; живой сертификат не трогаем
# до успешной подписи и проверки.
openssl genrsa -out "$TMP/server.key" 2048
openssl req -new -key "$TMP/server.key" -out "$TMP/server.csr" -config "$TMP/san.cnf"
openssl x509 -req -in "$TMP/server.csr" \
    -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
    -out "$TMP/server.crt" -days 365 -sha256 \
    -extfile "$TMP/san.cnf" -extensions v3_req
openssl verify -CAfile "$DIR/ca.crt" "$TMP/server.crt"
openssl x509 -in "$TMP/server.crt" -noout -subject -issuer -ext subjectAltName

# Устанавливаем только после успешной проверки
install -m 600 "$TMP/server.key" "$DIR/server.key"
install -m 644 "$TMP/server.crt" "$DIR/server.crt"
install -m 644 "$TMP/san.cnf" "$DIR/san.cnf"

apache2ctl configtest
systemctl reload apache2
echo "OK: сертификат перевыпущен, Apache перечитан"
