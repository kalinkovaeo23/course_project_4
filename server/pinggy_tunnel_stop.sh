#!/bin/bash
# Stop the Pinggy tunnel.
pkill -f 'ssh .* -R0:localhost:8088 a\.pinggy\.io' 2>/dev/null || true
echo "Pinggy tunnel stopped"
