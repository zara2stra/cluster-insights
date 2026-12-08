#!/bin/bash
# Copy Insights to a Rocky, CentOS, or RHEL host and install it.
# Usage: bash deploy/deploy-server.sh user@host
set -euo pipefail

TARGET="${1:-}"
if [[ -z "$TARGET" || "$TARGET" == -* ]]; then
  echo "Usage: bash deploy/deploy-server.sh user@host" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REMOTE_DIR="insights"

# A key is tried first. If it is not accepted, SSH asks for the account password.
SSH_DIR="$(mktemp -d)"
trap 'for sock in "$SSH_DIR"/*; do [[ -S "$sock" ]] || continue; ssh -O exit -o "ControlPath=$sock" x >/dev/null 2>&1 || true; done; rm -rf "$SSH_DIR"' EXIT
SSH_CMD="ssh -o PreferredAuthentications=publickey,keyboard-interactive,password -o PubkeyAuthentication=yes -o PasswordAuthentication=yes -o KbdInteractiveAuthentication=yes -o NumberOfPasswordPrompts=3 -o ControlMaster=auto -o ControlPersist=120 -o ControlPath=${SSH_DIR}/%r@%h:%p"

rsync -az -e "$SSH_CMD" \
  --exclude deploy/secrets.env \
  --exclude .git \
  --exclude __pycache__ \
  --exclude '*.pyc' \
  "$ROOT/" "${TARGET}:${REMOTE_DIR}/"

$SSH_CMD "$TARGET" "sudo bash \"\$HOME/${REMOTE_DIR}/deploy/install-server.sh\""
