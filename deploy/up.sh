#!/bin/bash
# Build and start Insights on this host with rootful podman.
# Called by install-server.sh. Safe to run again: tokens and the database are kept.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOME_SECRETS="$ROOT/deploy/secrets.env"
cd "$ROOT"

as_root() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
  else
    sudo "$@"
  fi
}

primary_ip() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}'
}

if [[ ! -f "$HOME_SECRETS" ]]; then
  umask 077
  pg="$(openssl rand -hex 24)"
  ingest="$(openssl rand -hex 24)"
  admin="$(openssl rand -hex 16)"
  cat > "$HOME_SECRETS" <<EOF
POSTGRES_PASSWORD=${pg}
INGEST_TOKEN=${ingest}
ADMIN_TOKEN=${admin}
DATABASE_URL=postgresql://insights:${pg}@insights-db:5432/insights
EOF
  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    chown "${SUDO_USER}:" "$HOME_SECRETS" 2>/dev/null || as_root chown "${SUDO_USER}:" "$HOME_SECRETS"
  fi
fi
chmod 600 "$HOME_SECRETS" 2>/dev/null || as_root chmod 600 "$HOME_SECRETS"

ipaddr="$(primary_ip || true)"
if [[ -n "$ipaddr" ]] && ! grep -q '^INSIGHTS_URL=' "$HOME_SECRETS"; then
  printf 'INSIGHTS_URL=http://%s:8080\n' "$ipaddr" >> "$HOME_SECRETS"
fi

# systemd (under SELinux) cannot read an EnvironmentFile inside a home directory.
as_root install -d -m 0755 /etc/insights
as_root install -m 0600 "$HOME_SECRETS" /etc/insights/secrets.env
as_root restorecon -v /etc/insights/secrets.env >/dev/null 2>&1 || true
SECRETS=/etc/insights/secrets.env

echo "Pulling TimescaleDB and building the Insights image..."
as_root podman pull docker.io/timescale/timescaledb:latest-pg16
as_root podman build -t insights-server:latest -f "$ROOT/server/Containerfile" "$ROOT"

as_root tee /etc/systemd/system/insights-db.service >/dev/null <<EOF
[Unit]
Description=Insights TimescaleDB
After=network-online.target
Wants=network-online.target

[Service]
Restart=always
RestartSec=3
TimeoutStartSec=600
TimeoutStopSec=40
EnvironmentFile=${SECRETS}
ExecStartPre=-/usr/bin/podman network create insights-net
ExecStartPre=-/usr/bin/podman rm -f insights-db
ExecStart=/usr/bin/podman run --name insights-db --network insights-net -v insights-pg:/var/lib/postgresql/data:Z -e POSTGRES_PASSWORD -e POSTGRES_USER=insights -e POSTGRES_DB=insights docker.io/timescale/timescaledb:latest-pg16
ExecStop=/usr/bin/podman stop -t 20 insights-db
KillMode=none

[Install]
WantedBy=multi-user.target
EOF

as_root tee /etc/systemd/system/insights-app.service >/dev/null <<EOF
[Unit]
Description=Insights web and ingest
After=network-online.target insights-db.service
Wants=network-online.target insights-db.service

[Service]
Restart=always
RestartSec=3
TimeoutStartSec=600
TimeoutStopSec=30
EnvironmentFile=${SECRETS}
ExecStartPre=-/usr/bin/podman rm -f insights-app
ExecStart=/usr/bin/podman run --name insights-app --network insights-net --cap-add=NET_RAW -p 8080:8080 -e DATABASE_URL -e INGEST_TOKEN -e ADMIN_TOKEN -e INSIGHTS_URL insights-server:latest
ExecStop=/usr/bin/podman stop -t 15 insights-app
KillMode=none

[Install]
WantedBy=multi-user.target
EOF

as_root systemctl daemon-reload
as_root systemctl enable insights-db insights-app
as_root systemctl stop insights-app insights-db || true

if as_root firewall-cmd --state >/dev/null 2>&1; then
  as_root firewall-cmd --permanent --add-port=8080/tcp
  as_root firewall-cmd --reload
fi

as_root systemctl start insights-db

ready=0
for _ in $(seq 1 60); do
  if as_root podman exec insights-db pg_isready -U insights >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if [[ "$ready" != 1 ]]; then
  echo "database did not become ready" >&2
  as_root journalctl -u insights-db -n 80 --no-pager || true
  exit 1
fi

as_root systemctl restart insights-app

healthy=0
for _ in $(seq 1 60); do
  if curl -sf http://127.0.0.1:8080/api/v1/health >/dev/null; then
    healthy=1
    break
  fi
  sleep 2
done
if [[ "$healthy" != 1 ]]; then
  echo "Insights did not become healthy" >&2
  as_root journalctl -u insights-app -n 100 --no-pager || true
  exit 1
fi

# shellcheck disable=SC1090
set -a
source "$HOME_SECRETS"
set +a
public_url="${INSIGHTS_URL:-http://${ipaddr:-127.0.0.1}:8080}"
echo "Insights is up at ${public_url}"
echo "ADMIN_TOKEN=${ADMIN_TOKEN}"
echo "Install an agent from this checkout with:"
echo "  bash deploy/deploy-agent.sh root@HOST ENVIRONMENT --url ${public_url}"
