#!/bin/bash
# Install Insights on this machine. Rocky Linux, CentOS, and RHEL.
# Usage: sudo bash deploy/install-server.sh
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo bash "$0" "$@"
fi

if command -v dnf >/dev/null 2>&1; then
  PM=dnf
elif command -v yum >/dev/null 2>&1; then
  PM=yum
else
  echo "This installer needs dnf or yum (Rocky Linux, CentOS, or RHEL)." >&2
  exit 1
fi

echo "Installing podman, curl, and openssl..."
"$PM" install -y podman curl openssl

if rpm -q firewalld >/dev/null 2>&1; then
  systemctl enable --now firewalld >/dev/null 2>&1 || true
fi

bash "$(cd "$(dirname "$0")" && pwd)/up.sh"
