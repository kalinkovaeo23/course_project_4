#!/bin/bash
CONF=/etc/apache2/sites-enabled/gdpr-ssl.conf
echo ---CONF---
grep -n -E 'SSLCertificateFile|SSLCertificateKeyFile|SSLCACertificateFile' "$CONF" 2>&1
echo ---FILES---
ls -l /etc/apache2/ssl/ 2>/dev/null
ls -l /var/www/html/gdpr/gdpr-ca.crt
echo ---CA---
openssl x509 -in /var/www/html/gdpr/gdpr-ca.crt -noout -subject -issuer -dates -ext basicConstraints,keyUsage 2>&1
CERT=$(awk '/SSLCertificateFile/{print $2; exit}' "$CONF")
echo "---SERVER_CERT: $CERT---"
openssl x509 -in "$CERT" -noout -subject -issuer -dates -ext subjectAltName 2>&1
echo ---VERIFY---
openssl verify -CAfile /var/www/html/gdpr/gdpr-ca.crt "$CERT" 2>&1
