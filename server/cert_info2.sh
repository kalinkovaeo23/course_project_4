#!/bin/bash
echo ---DIR---
ls -la /etc/ssl/gdpr/ 2>&1
echo ---WHOAMI---
id
echo ---CA_KEY_SEARCH---
for p in /etc/ssl/gdpr/ca.key /etc/ssl/gdpr/root-ca.key /etc/ssl/gdpr/gdpr-ca.key /home/kate/gdpr-ca.key /home/kate/ca.key; do
  [ -e "$p" ] && ls -l "$p"
done
echo ---CONF_FULL---
sed -n '1,40p' /etc/apache2/sites-enabled/gdpr-ssl.conf
