#!/bin/bash
# Install the Insights agent on a host and attach it to an environment.
#
#   bash deploy/deploy-agent.sh root@10.69.0.102 EE10 --kind nutanix --description "Nutanix AHV cluster EE10"
#
# The ingest token is read from deploy/secrets.env. If that file is not here,
# it is copied from the Insights server (the host in --url, or --insights-host).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

usage() {
  echo "Usage: bash deploy/deploy-agent.sh user@host ENVIRONMENT [--kind KIND] [--description TEXT] [--url http://SERVER:8080] [--insights-host user@SERVER]" >&2
  exit 2
}

TARGET="${1:-}"
ENVIRONMENT="${2:-}"
if [[ -z "$TARGET" || -z "$ENVIRONMENT" || "$TARGET" == -* ]]; then
  usage
fi
shift 2

KIND="${ENVIRONMENT_KIND:-linux}"
DESCRIPTION="${ENVIRONMENT_DESCRIPTION:-}"
URL="${INSIGHTS_URL:-}"
INSIGHTS_HOST="${INSIGHTS_SSH:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --kind) KIND="${2:-}"; shift 2 ;;
    --description) DESCRIPTION="${2:-}"; shift 2 ;;
    --url) URL="${2:-}"; shift 2 ;;
    --insights-host) INSIGHTS_HOST="${2:-}"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; usage ;;
  esac
done

if [[ "$TARGET" != *@* ]]; then
  TARGET="root@${TARGET}"
fi

# A key is tried first. If it is not accepted, SSH asks for the account password
# on the terminal. The first connection is reused, so the password is typed once.
SSH_DIR="$(mktemp -d)"
SSH_OPTS=(
  -o PreferredAuthentications=publickey,keyboard-interactive,password
  -o PubkeyAuthentication=yes
  -o PasswordAuthentication=yes
  -o KbdInteractiveAuthentication=yes
  -o NumberOfPasswordPrompts=3
  -o ControlMaster=auto
  -o ControlPersist=120
  -o "ControlPath=${SSH_DIR}/%r@%h:%p"
)
cleanup() {
  local sock
  for sock in "$SSH_DIR"/*; do
    [[ -S "$sock" ]] || continue
    ssh -O exit -o "ControlPath=$sock" x >/dev/null 2>&1 || true
  done
  rm -rf "$SSH_DIR"
  [[ -n "${tmp:-}" ]] && rm -f "$tmp"
}
trap cleanup EXIT

host_of_url() {
  printf '%s' "$1" | sed -E 's#^[a-zA-Z]+://##' | cut -d/ -f1 | cut -d: -f1
}

load_token() {
  local file="$1"
  INGEST_TOKEN="$(awk -F= '$1=="INGEST_TOKEN" {print substr($0, index($0,"=")+1)}' "$file")"
  ADMIN_TOKEN="$(awk -F= '$1=="ADMIN_TOKEN" {print substr($0, index($0,"=")+1)}' "$file")"
  if [[ -z "$URL" ]]; then
    URL="$(awk -F= '$1=="INSIGHTS_URL" {print substr($0, index($0,"=")+1)}' "$file")"
  fi
}

SECRETS="$ROOT/deploy/secrets.env"
if [[ -f "$SECRETS" ]]; then
  load_token "$SECRETS"
fi

if [[ -z "${INGEST_TOKEN:-}" ]]; then
  tmp="$(mktemp)"
  fetched=0
  # Key only. This must not ask for a password: the password prompt belongs to
  # the user in the command (root@host, or whoever was written there).
  KEY_OPTS=(
    -o BatchMode=yes
    -o PreferredAuthentications=publickey
    -o PubkeyAuthentication=yes
    -o PasswordAuthentication=no
    -o KbdInteractiveAuthentication=no
    -o ConnectTimeout=8
  )
  secrets_from=()
  if [[ -n "$INSIGHTS_HOST" ]]; then
    secrets_from+=("$INSIGHTS_HOST")
  elif [[ -n "$URL" ]]; then
    host="$(host_of_url "$URL")"
    secrets_from+=("${USER}@${host}")
    short="${USER%%.*}"
    if [[ -n "$short" && "$short" != "$USER" ]]; then
      secrets_from+=("${short}@${host}")
    fi
  fi
  if [[ ${#secrets_from[@]} -gt 0 ]]; then
    for remote in "${secrets_from[@]}"; do
      if scp "${KEY_OPTS[@]}" "${remote}:insights/deploy/secrets.env" "$tmp"; then
        fetched=1
        break
      fi
    done
  fi
  if [[ "$fetched" != 1 ]]; then
    echo "No deploy/secrets.env here, and it could not be copied from the Insights server with an SSH key." >&2
    echo "Pass --insights-host user@SERVER, using the account that can log in to the Insights server." >&2
    exit 1
  fi
  load_token "$tmp"
fi

if [[ -z "${INGEST_TOKEN:-}" ]]; then
  echo "INGEST_TOKEN is missing from the secrets file." >&2
  exit 1
fi

if [[ -z "$URL" ]]; then
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')"
  if [[ -n "$ip" ]] && curl -sf --max-time 3 "http://${ip}:8080/api/v1/health" >/dev/null; then
    URL="http://${ip}:8080"
  fi
fi

if [[ -z "$URL" ]]; then
  echo "Pass --url http://SERVER:8080" >&2
  exit 1
fi
URL="${URL%/}"

echo "Installing agent on ${TARGET} for environment ${ENVIRONMENT} (${URL})"

# A host removed in the UI stays blocked until this install clears it.
# Otherwise the new agent would be told to uninstall itself on first push.
remote_name="$(ssh "${SSH_OPTS[@]}" "$TARGET" 'hostname' | tail -n 1 | tr -d '\r')"
if [[ -n "${ADMIN_TOKEN:-}" && -n "$remote_name" ]]; then
  payload="$(ENVIRONMENT="$ENVIRONMENT" HOSTNAME="$remote_name" python3 -c 'import json,os; print(json.dumps({"environment": os.environ["ENVIRONMENT"], "hostname": os.environ["HOSTNAME"]}))')"
  curl -sf -X POST "${URL}/api/v1/removed-hosts/clear" \
    -H "Content-Type: application/json" \
    -H "X-Admin-Token: ${ADMIN_TOKEN}" \
    -d "$payload" \
    >/dev/null || echo "Could not clear a previous removal for ${remote_name}. If this host was removed in the UI, the new agent may uninstall itself." >&2
fi

remote_root="$(ssh "${SSH_OPTS[@]}" "$TARGET" 'id -u' | tail -n 1 | tr -d '\r')"
if [[ "$remote_root" == "0" ]]; then
  copy_to() { ssh "${SSH_OPTS[@]}" "$TARGET" "cat > $(printf '%q' "$2")" < "$1"; }
  run_remote() { ssh "${SSH_OPTS[@]}" "$TARGET" "$1"; }
else
  ssh "${SSH_OPTS[@]}" "$TARGET" 'sudo -n true'
  copy_to() { ssh "${SSH_OPTS[@]}" "$TARGET" "sudo -n tee $(printf '%q' "$2") >/dev/null" < "$1"; }
  run_remote() { ssh "${SSH_OPTS[@]}" "$TARGET" "sudo -n bash -c $(printf '%q' "$1")"; }
fi

copy_to "$ROOT/agent/insights-agent" /tmp/insights-agent
copy_to "$ROOT/agent/insights-agent.service" /tmp/insights-agent.service
copy_to "$ROOT/deploy/install-agent.sh" /tmp/install-agent.sh

remote_env="$(printf 'INSIGHTS_URL=%q INGEST_TOKEN=%q ENVIRONMENT=%q ENVIRONMENT_KIND=%q ENVIRONMENT_DESCRIPTION=%q bash /tmp/install-agent.sh' \
  "$URL" "$INGEST_TOKEN" "$ENVIRONMENT" "$KIND" "$DESCRIPTION")"
run_remote "$remote_env"
echo "Agent installed on ${TARGET}. It will appear under ${ENVIRONMENT}."
