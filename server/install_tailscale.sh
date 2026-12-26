#!/bin/bash
# Install Tailscale on videoserver for a stable public HTTPS Funnel.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 1; fi
curl -fsSL https://tailscale.com/install.sh | sh
systemctl enable --now tailscaled
tailscale version
