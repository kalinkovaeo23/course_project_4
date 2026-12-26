#!/bin/bash
# Stop the localhost.run tunnel.
pkill -f 'ssh .* -R 80:localhost:8088 .*localhost\.run' 2>/dev/null || true
echo "localhost.run tunnel stopped"
