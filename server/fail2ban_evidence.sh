#!/bin/bash
echo "=== FAIL2BAN LOG ==="
grep -E 'apache-overflows|Ban 192.168.56.60' /var/log/fail2ban.log 2>&1 | tail -25
echo "=== APACHE ERROR ==="
grep -E 'Invalid method|EQWC' /var/log/apache2/gdpr_ssl_error.log 2>&1 | tail -10
echo "=== FAIL2BAN STATUS ==="
fail2ban-client status apache-overflows 2>&1 | head -20
