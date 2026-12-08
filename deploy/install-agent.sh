#!/bin/bash
# Install the Insights agent on a monitored host. Run as root.
set -euo pipefail

: "${INSIGHTS_URL:?}"
: "${INGEST_TOKEN:?}"
: "${ENVIRONMENT:?}"

# This script copies the agent and enables the service. It does not install
# packages. A missing dependency stops the install and says what to do.
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is not installed on $(hostname)." >&2
  echo "Insights does not install packages on monitored hosts." >&2
  echo "Install Python 3.6 or newer, then run deploy-agent.sh again." >&2
  echo "On Rocky, CentOS, or RHEL: sudo dnf install python3" >&2
  exit 1
fi
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 6) else 1)'; then
  echo "python3 on $(hostname) is $(python3 -V 2>&1). Insights needs Python 3.6 or newer." >&2
  echo "Install a newer Python 3, then run deploy-agent.sh again." >&2
  echo "On Rocky, CentOS, or RHEL: sudo dnf install python3" >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemctl is not available on $(hostname)." >&2
  echo "Insights does not install packages on monitored hosts." >&2
  echo "This installer needs systemd. Install it, then run deploy-agent.sh again." >&2
  exit 1
fi

install -d /etc/insights-agent /var/lib/insights-agent /usr/local/bin
install -m 0755 /tmp/insights-agent /usr/local/bin/insights-agent
ln -sfn /usr/local/bin/insights-agent /usr/bin/insights-agent || true
install -m 0644 /tmp/insights-agent.service /etc/systemd/system/insights-agent.service

python3 - <<'PY'
import json
import os

cfg = {
    "server_url": os.environ["INSIGHTS_URL"],
    "ingest_token": os.environ["INGEST_TOKEN"],
    "environment": os.environ["ENVIRONMENT"],
    "environment_kind": os.environ.get("ENVIRONMENT_KIND") or "linux",
    "environment_description": os.environ.get("ENVIRONMENT_DESCRIPTION") or "",
    "interval_seconds": 60,
    "push_interval_seconds": 1800,
    "include_virtual_nics": False,
    "extra_packages": [],
    "max_spool_samples": 720,
}
path = "/etc/insights-agent/config.json"
with open(path, "w") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
os.chmod(path, 0o600)
PY

restorecon -v /usr/local/bin/insights-agent /etc/systemd/system/insights-agent.service /etc/insights-agent/config.json /var/lib/insights-agent >/dev/null 2>&1 || true
systemctl daemon-reload
systemctl enable insights-agent
systemctl restart insights-agent
# The service pushes its first sample. This also sends immediately if the
# service is already running, which is the manual test path.
/usr/local/bin/insights-agent push
systemctl is-active insights-agent
echo "agent installed on $(hostname)"
