"""Insights HTTP API and web UI."""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .alert_rules import catalog, reset_rules, save_rules
from .checks import parse_bond_show, parse_lldpctl, parse_nvme_log
from .deploy import deploy_many, public_url
from .db import clean, close_db, commit, fetchall, fetchone, init_db, tx
from .ingest import ENV_RE, HOST_RE, KIND_RE, NAME_RE, apply_payload
from .pinger import ping_loop

log = logging.getLogger("insights")
STATIC = Path(__file__).resolve().parent.parent / "static"

KIND_ORDER = {"physical": 0, "bond": 1, "bridge": 2, "vlan": 3, "virtual": 4, "other": 5}
KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _./:-]{0,79}$")
INV_FIELDS = (
    "collected_at",
    "kernel",
    "distro",
    "arch",
    "cpu_model",
    "sockets",
    "cores_per_socket",
    "threads_per_core",
    "cpus",
    "mem_total_bytes",
    "vm_count",
    "vms",
    "packages",
    "addresses",
    "extra",
    "hardware",
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        init_db()
    except Exception:
        log.exception("startup failed")
        raise
    stop_pings = asyncio.Event()
    ping_task = asyncio.create_task(ping_loop(stop_pings))
    yield
    stop_pings.set()
    ping_task.cancel()
    try:
        await ping_task
    except asyncio.CancelledError:
        pass
    close_db()


app = FastAPI(title="Insights", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})


@app.get("/api/v1/health")
def health():
    fetchone("SELECT 1 AS ok")
    return {"ok": True}


@app.get("/api/v1/admin/check")
def admin_check(request: Request):
    require_admin(request)
    return {"ok": True}


@app.get("/api/v1/tree")
def tree():
    envs = fetchall("SELECT id, name, kind FROM environments ORDER BY name")
    nodes = fetchall(
        """
        SELECT id, environment_id, hostname, primary_ip, last_seen, removed_at
        FROM nodes ORDER BY hostname
        """
    )
    disks = fetchall(
        """
        SELECT node_id, name FROM disks
        WHERE lower(btrim(coalesce(model, ''))) <> 'vdisk'
          AND lower(btrim(coalesce(model, ''))) NOT LIKE '%% vdisk'
        ORDER BY name
        """
    )
    nics = fetchall("SELECT node_id, name, kind FROM nics")
    labels = fetchall(
        """
        SELECT target_id, value FROM annotations
        WHERE target_type = 'node' AND key = 'label'
        """
    )
    size = fetchone("SELECT pg_size_pretty(pg_database_size(current_database())) AS size")
    open_alerts = fetchall(
        """
        SELECT environment_id, count(*) AS n
        FROM alerts WHERE status = 'open'
        GROUP BY environment_id
        """
    )
    alert_counts = {row["environment_id"]: int(row["n"]) for row in open_alerts}
    label_map = {row["target_id"]: row["value"] for row in labels}
    disk_map: dict = {}
    for row in disks:
        disk_map.setdefault(row["node_id"], []).append(row["name"])
    nic_map: dict = {}
    for row in nics:
        nic_map.setdefault(row["node_id"], []).append({"name": row["name"], "kind": row["kind"]})
    for items in nic_map.values():
        items.sort(key=lambda item: (KIND_ORDER.get(item["kind"] or "", 9), item["name"]))
    pings = latest_pings([row["id"] for row in nodes])
    node_map: dict = {}
    for row in nodes:
        ping = pings.get(str(row["id"]), {})
        node_map.setdefault(row["environment_id"], []).append(
            {
                "id": row["id"],
                "hostname": row["hostname"],
                "primary_ip": row["primary_ip"],
                "last_seen": row["last_seen"],
                "removed": row["removed_at"] is not None,
                "ping_ok": ping.get("ping_ok"),
                "ping_at": ping.get("ping_at"),
                "label": label_map.get(row["id"]),
                "disks": disk_map.get(row["id"], []),
                "nics": nic_map.get(row["id"], []),
            }
        )
    return clean(
        {
            "database_size": size["size"] if size else "",
            "environments": [
                {
                    "id": env["id"],
                    "name": env["name"],
                    "kind": env["kind"],
                    "open_alerts": alert_counts.get(env["id"], 0),
                    "nodes": node_map.get(env["id"], []),
                }
                for env in envs
            ],
        }
    )


@app.get("/api/v1/environments/{env_id}")
def get_environment(env_id: str):
    uid = parse_uuid(env_id)
    env = fetchone(
        "SELECT id, name, kind, description, created_at FROM environments WHERE id = %s",
        (uid,),
    )
    if not env:
        raise HTTPException(status_code=404, detail="environment not found")
    rows = fetchall(
        """
        SELECT n.id, n.hostname, n.primary_ip, n.last_seen, n.removed_at, n.agent_version,
               i.collected_at, i.kernel, i.distro, i.arch, i.cpu_model,
               i.sockets, i.cores_per_socket, i.threads_per_core, i.cpus,
               i.mem_total_bytes, i.vm_count, i.vms, i.packages, i.addresses, i.extra,
               i.hardware
        FROM nodes n
        LEFT JOIN node_inventory i ON i.node_id = n.id
        WHERE n.environment_id = %s
        ORDER BY n.hostname
        """,
        (uid,),
    )
    latest = latest_for([row["id"] for row in rows])
    pings = latest_pings([row["id"] for row in rows])
    annotations = fetchall(
        """
        SELECT id, key, value, updated_at FROM annotations
        WHERE target_type = 'environment' AND target_id = %s
        ORDER BY key
        """,
        (uid,),
    )
    return clean(
        {
            "environment": env,
            "annotations": annotations,
            "nodes": [shape_node(row, latest, pings) for row in rows],
        }
    )


@app.post("/api/v1/hosts/deploy")
def deploy_hosts(payload: dict, request: Request):
    """Install the agent on one or more hosts. Same result as deploy-agent.sh."""
    require_admin(request)
    try:
        url = public_url(os.environ.get("INSIGHTS_URL", ""), str(request.base_url))
        results = deploy_many(payload, url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"results": results}


@app.post("/api/v1/environments")
def create_environment(payload: dict, request: Request):
    require_admin(request)
    name = str(payload.get("name") or "").strip()
    if not ENV_RE.match(name):
        raise HTTPException(status_code=400, detail="invalid name")
    kind = str(payload.get("kind") or "linux").strip().lower()
    if not KIND_RE.match(kind):
        raise HTTPException(status_code=400, detail="invalid kind")
    description = str(payload.get("description") or "")[:2000]
    if fetchone("SELECT id FROM environments WHERE name = %s", (name,)):
        raise HTTPException(status_code=409, detail="environment already exists")
    row = commit(
        """
        INSERT INTO environments (name, kind, description)
        VALUES (%s, %s, %s)
        RETURNING id, name, kind, description
        """,
        (name, kind, description),
    )
    return clean(row)


@app.patch("/api/v1/environments/{env_id}")
def patch_environment(env_id: str, payload: dict, request: Request):
    require_admin(request)
    uid = parse_uuid(env_id)
    kind = str(payload.get("kind") or "").strip().lower()
    if not KIND_RE.match(kind):
        raise HTTPException(status_code=400, detail="invalid kind")
    description = str(payload.get("description") or "")[:2000]
    row = commit(
        """
        UPDATE environments SET kind = %s, description = %s
        WHERE id = %s
        RETURNING id, name, kind, description
        """,
        (kind, description, uid),
    )
    if not row:
        raise HTTPException(status_code=404, detail="environment not found")
    return clean(row)


@app.get("/api/v1/nodes/{node_id}")
def get_node(node_id: str):
    uid = parse_uuid(node_id)
    row = fetchone(
        """
        SELECT n.id, n.hostname, n.primary_ip, n.last_seen, n.removed_at, n.agent_version,
               e.id AS environment_id, e.name AS environment_name, e.kind AS environment_kind,
               i.collected_at, i.kernel, i.distro, i.arch, i.cpu_model,
               i.sockets, i.cores_per_socket, i.threads_per_core, i.cpus,
               i.mem_total_bytes, i.vm_count, i.vms, i.packages, i.addresses, i.extra,
               i.hardware
        FROM nodes n
        JOIN environments e ON e.id = n.environment_id
        LEFT JOIN node_inventory i ON i.node_id = n.id
        WHERE n.id = %s
        """,
        (uid,),
    )
    if not row:
        raise HTTPException(status_code=404, detail="host not found")
    disks = fetchall(
        """
        SELECT name, size_bytes, rotational, model FROM disks
        WHERE node_id = %s
          AND lower(btrim(coalesce(model, ''))) <> 'vdisk'
          AND lower(btrim(coalesce(model, ''))) NOT LIKE '%% vdisk'
        ORDER BY name
        """,
        (uid,),
    )
    nics = fetchall(
        """
        SELECT name, mac, operstate, addresses, kind, speed_mbps
        FROM nics WHERE node_id = %s
        """,
        (uid,),
    )
    nics.sort(key=lambda item: (KIND_ORDER.get(item["kind"] or "", 9), item["name"]))
    annotations = fetchall(
        """
        SELECT id, key, value, updated_at FROM annotations
        WHERE target_type = 'node' AND target_id = %s
        ORDER BY key
        """,
        (uid,),
    )
    latest = latest_for([uid])
    shaped = shape_node(row, latest, latest_pings([uid]))
    shaped["environment"] = {
        "id": row["environment_id"],
        "name": row["environment_name"],
        "kind": row["environment_kind"],
    }
    shaped["disks"] = disks
    shaped["nics"] = nics
    shaped["annotations"] = annotations
    return clean(shaped)


def alert_target(node_id: UUID, kind: str, key: str) -> str:
    if kind == "ping":
        return "#/n/%s/net" % node_id
    if kind == "ipmi":
        return "#/n/%s/ipmi" % node_id
    if kind == "boot":
        return "#/n/%s/boot" % node_id
    if kind == "smart":
        return "#/n/%s/disk/%s" % (node_id, key.split(":", 1)[0])
    if kind == "nic":
        return "#/n/%s/nic/%s" % (node_id, key.split(":", 1)[0])
    return "#/n/%s" % node_id


ALERT_PAGE = 100


@app.get("/api/v1/alert-settings")
def get_alert_settings():
    return {"groups": catalog()}


@app.put("/api/v1/alert-settings")
def put_alert_settings(payload: dict, request: Request):
    require_admin(request)
    try:
        save_rules((payload or {}).get("rules"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"groups": catalog()}


@app.delete("/api/v1/alert-settings")
def delete_alert_settings(request: Request):
    require_admin(request)
    reset_rules()
    return {"groups": catalog()}


@app.get("/api/v1/environments/{env_id}/alerts")
def list_alerts(env_id: str, status: str = "open", page: int = 1):
    uid = parse_uuid(env_id)
    if not fetchone("SELECT id FROM environments WHERE id = %s", (uid,)):
        raise HTTPException(status_code=404, detail="environment not found")
    if status not in ("open", "acknowledged"):
        raise HTTPException(status_code=400, detail="status must be open or acknowledged")
    counts = {
        row["status"]: int(row["n"])
        for row in fetchall(
            """
            SELECT status, count(*) AS n
            FROM alerts
            WHERE environment_id = %s
            GROUP BY status
            """,
            (uid,),
        )
    }
    total = counts.get(status, 0)
    pages = (total + ALERT_PAGE - 1) // ALERT_PAGE if total else 1
    if page < 1:
        page = 1
    if page > pages:
        page = pages
    rows = fetchall(
        """
        SELECT a.id, a.kind, a.alert_key, a.title, a.detail, a.status, a.active,
               a.opened_at, a.acked_at, a.updated_at, n.id AS node_id, n.hostname
        FROM alerts a
        JOIN nodes n ON n.id = a.node_id
        WHERE a.environment_id = %s AND a.status = %s
        ORDER BY a.updated_at DESC, a.id DESC
        LIMIT %s OFFSET %s
        """,
        (uid, status, ALERT_PAGE, (page - 1) * ALERT_PAGE),
    )
    for row in rows:
        row["href"] = alert_target(row["node_id"], row["kind"], row["alert_key"])
    return clean({
        "open": counts.get("open", 0),
        "acknowledged": counts.get("acknowledged", 0),
        "page": page,
        "pages": pages,
        "alerts": rows,
    })


@app.post("/api/v1/alerts/{alert_id}/ack")
def ack_alert(alert_id: str, request: Request):
    require_admin(request)
    uid = parse_uuid(alert_id)
    row = commit(
        """
        UPDATE alerts
        SET status = 'acknowledged', acked_at = now(), updated_at = now(),
            acked_value = last_value
        WHERE id = %s AND status = 'open'
        RETURNING id, status
        """,
        (uid,),
    )
    if not row:
        raise HTTPException(status_code=404, detail="alert not found")
    return clean(row)


@app.post("/api/v1/environments/{env_id}/alerts/ack")
def ack_environment_alerts(env_id: str, request: Request):
    """Acknowledge every open alert in this environment."""
    require_admin(request)
    uid = parse_uuid(env_id)
    if not fetchone("SELECT id FROM environments WHERE id = %s", (uid,)):
        raise HTTPException(status_code=404, detail="environment not found")
    with tx() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE alerts
                SET status = 'acknowledged', acked_at = now(), updated_at = now(),
                    acked_value = last_value
                WHERE environment_id = %s AND status = 'open'
                """,
                (uid,),
            )
            count = cur.rowcount
    return {"ok": True, "acknowledged": count}


@app.get("/api/v1/nodes/{node_id}/pings")
def node_pings(node_id: str, start: str | None = None, end: str | None = None):
    uid = parse_uuid(node_id)
    if not fetchone("SELECT id FROM nodes WHERE id = %s", (uid,)):
        raise HTTPException(status_code=404, detail="host not found")
    start_dt, end_dt = parse_range(start, end)
    rows = fetchall(
        """
        SELECT ts, ok, rtt_ms FROM ping_results
        WHERE node_id = %s AND ts >= %s AND ts < %s
        ORDER BY ts
        """,
        (uid, start_dt, end_dt),
    )
    return {
        "points": [
            {"t": ms(row["ts"]), "ok": bool(row["ok"]), "rtt_ms": r3(row["rtt_ms"])}
            for row in rows
        ]
    }


@app.get("/api/v1/nodes/{node_id}/smart/{device}")
def node_smart(node_id: str, device: str):
    uid = parse_uuid(node_id)
    row = fetchone(
        """
        SELECT collected_at, body, counters FROM disk_smart
        WHERE node_id = %s AND device = %s
        """,
        (uid, device),
    )
    if not row:
        return {"collected_at": None, "text": "", "counters": {}, "nvme": None}
    body = row["body"] or ""
    return clean({
        "collected_at": row["collected_at"],
        "text": body,
        "counters": row["counters"],
        "nvme": parse_nvme_log(body),
    })


@app.get("/api/v1/nodes/{node_id}/nic-stats/{iface}")
def node_nic_stats(node_id: str, iface: str):
    uid = parse_uuid(node_id)
    row = fetchone(
        """
        SELECT collected_at, counters FROM nic_counters
        WHERE node_id = %s AND iface = %s
        """,
        (uid, iface),
    )
    if not row:
        return {"collected_at": None, "counters": {}}
    return clean(row)


@app.get("/api/v1/nodes/{node_id}/bonds")
def node_bonds(node_id: str):
    uid = parse_uuid(node_id)
    if not fetchone("SELECT id FROM nodes WHERE id = %s", (uid,)):
        raise HTTPException(status_code=404, detail="host not found")
    row = fetchone(
        "SELECT collected_at, body FROM host_bonds WHERE node_id = %s",
        (uid,),
    )
    if not row:
        return {"collected_at": None, "bonds": []}
    return clean({
        "collected_at": row["collected_at"],
        "bonds": parse_bond_show(row["body"] or ""),
    })


@app.get("/api/v1/nodes/{node_id}/lldp")
def node_lldp(node_id: str):
    uid = parse_uuid(node_id)
    if not fetchone("SELECT id FROM nodes WHERE id = %s", (uid,)):
        raise HTTPException(status_code=404, detail="host not found")
    row = fetchone(
        "SELECT collected_at, available, body FROM host_lldp WHERE node_id = %s",
        (uid,),
    )
    if not row:
        return {"collected_at": None, "available": True, "neighbors": []}
    available = bool(row["available"])
    return clean({
        "collected_at": row["collected_at"],
        "available": available,
        "neighbors": parse_lldpctl(row["body"] or "") if available else [],
    })


@app.get("/api/v1/nodes/{node_id}/boot")
def node_boot(node_id: str):
    uid = parse_uuid(node_id)
    if not fetchone("SELECT id FROM nodes WHERE id = %s", (uid,)):
        raise HTTPException(status_code=404, detail="host not found")
    row = fetchone(
        "SELECT collected_at, body FROM host_boot WHERE node_id = %s",
        (uid,),
    )
    if not row:
        return {"collected_at": None, "controllers": []}
    body = row["body"] if isinstance(row["body"], dict) else {}
    return clean({
        "collected_at": row["collected_at"],
        "controllers": body.get("controllers") or [],
    })


@app.get("/api/v1/nodes/{node_id}/ipmi")
def node_ipmi(node_id: str):
    uid = parse_uuid(node_id)
    if not fetchone("SELECT id FROM nodes WHERE id = %s", (uid,)):
        raise HTTPException(status_code=404, detail="host not found")
    rows = fetchall(
        """
        SELECT record_id, recorded_at, message, raw, first_seen
        FROM ipmi_events WHERE node_id = %s
        ORDER BY first_seen DESC, record_id DESC
        LIMIT 500
        """,
        (uid,),
    )
    return clean({"events": rows})


@app.get("/api/v1/nodes/{node_id}/series")
def node_series(
    node_id: str,
    metric: str,
    start: str | None = None,
    end: str | None = None,
    cpu: str = "all",
    device: str | None = None,
    iface: str | None = None,
):
    uid = parse_uuid(node_id)
    if not fetchone("SELECT id FROM nodes WHERE id = %s", (uid,)):
        raise HTTPException(status_code=404, detail="host not found")
    start_dt, end_dt = parse_range(start, end)
    step, step_seconds = choose_step(start_dt, end_dt)
    if metric == "load":
        rows = fetchall(
            """
            SELECT time_bucket(%s::interval, ts) AS bucket,
                   avg(load1) AS load1, avg(load5) AS load5, avg(load15) AS load15
            FROM metric_load
            WHERE node_id = %s AND ts >= %s AND ts < %s
            GROUP BY bucket ORDER BY bucket
            """,
            (step, uid, start_dt, end_dt),
        )
        points = [
            {
                "t": ms(row["bucket"]),
                "load1": r3(row["load1"]),
                "load5": r3(row["load5"]),
                "load15": r3(row["load15"]),
            }
            for row in rows
        ]
    elif metric == "mem":
        rows = fetchall(
            """
            SELECT time_bucket(%s::interval, ts) AS bucket,
                   avg(mem_total) AS mem_total,
                   avg(mem_available) AS mem_available,
                   avg(mem_free) AS mem_free,
                   avg(buffers) AS buffers,
                   avg(cached) AS cached,
                   avg(swap_total) AS swap_total,
                   avg(swap_free) AS swap_free
            FROM metric_mem
            WHERE node_id = %s AND ts >= %s AND ts < %s
            GROUP BY bucket ORDER BY bucket
            """,
            (step, uid, start_dt, end_dt),
        )
        points = [
            {
                "t": ms(row["bucket"]),
                "mem_total": r3(row["mem_total"]),
                "mem_available": r3(row["mem_available"]),
                "mem_free": r3(row["mem_free"]),
                "buffers": r3(row["buffers"]),
                "cached": r3(row["cached"]),
                "swap_total": r3(row["swap_total"]),
                "swap_free": r3(row["swap_free"]),
            }
            for row in rows
        ]
    elif metric == "cpu":
        if not re.match(r"^(all|\d{1,4})$", cpu):
            raise HTTPException(status_code=400, detail="bad cpu")
        rows = fetchall(
            """
            SELECT time_bucket(%s::interval, ts) AS bucket,
                   avg(usr) AS usr, avg(nice) AS nice, avg(sys) AS sys,
                   avg(iowait) AS iowait, avg(irq) AS irq, avg(soft) AS soft,
                   avg(steal) AS steal, avg(guest) AS guest, avg(idle) AS idle
            FROM metric_cpu
            WHERE node_id = %s AND cpu = %s AND ts >= %s AND ts < %s
            GROUP BY bucket ORDER BY bucket
            """,
            (step, uid, cpu, start_dt, end_dt),
        )
        points = [
            {
                "t": ms(row["bucket"]),
                "usr": r3(row["usr"]),
                "nice": r3(row["nice"]),
                "sys": r3(row["sys"]),
                "iowait": r3(row["iowait"]),
                "irq": r3(row["irq"]),
                "soft": r3(row["soft"]),
                "steal": r3(row["steal"]),
                "guest": r3(row["guest"]),
                "idle": r3(row["idle"]),
            }
            for row in rows
        ]
    elif metric == "disk":
        if not device or not NAME_RE.match(device):
            raise HTTPException(status_code=400, detail="bad device")
        rows = fetchall(
            """
            SELECT time_bucket(%s::interval, ts) AS bucket,
                   avg(read_await_ms) AS read_await_ms,
                   avg(write_await_ms) AS write_await_ms,
                   avg(read_iops) AS read_iops,
                   avg(write_iops) AS write_iops,
                   avg(read_bps) AS read_bps,
                   avg(write_bps) AS write_bps
            FROM metric_disk
            WHERE node_id = %s AND device = %s AND ts >= %s AND ts < %s
            GROUP BY bucket ORDER BY bucket
            """,
            (step, uid, device, start_dt, end_dt),
        )
        points = [
            {
                "t": ms(row["bucket"]),
                "read_await_ms": r3(row["read_await_ms"]),
                "write_await_ms": r3(row["write_await_ms"]),
                "read_iops": r3(row["read_iops"]),
                "write_iops": r3(row["write_iops"]),
                "read_bps": r3(row["read_bps"]),
                "write_bps": r3(row["write_bps"]),
            }
            for row in rows
        ]
    elif metric == "net":
        if not iface or not NAME_RE.match(iface):
            raise HTTPException(status_code=400, detail="bad interface")
        rows = fetchall(
            """
            SELECT time_bucket(%s::interval, ts) AS bucket,
                   avg(rx_bps) AS rx_bps, avg(tx_bps) AS tx_bps,
                   avg(rx_pps) AS rx_pps, avg(tx_pps) AS tx_pps
            FROM metric_net
            WHERE node_id = %s AND iface = %s AND ts >= %s AND ts < %s
            GROUP BY bucket ORDER BY bucket
            """,
            (step, uid, iface, start_dt, end_dt),
        )
        points = [
            {
                "t": ms(row["bucket"]),
                "rx_bps": r3(row["rx_bps"]),
                "tx_bps": r3(row["tx_bps"]),
                "rx_pps": r3(row["rx_pps"]),
                "tx_pps": r3(row["tx_pps"]),
            }
            for row in rows
        ]
    else:
        raise HTTPException(status_code=400, detail="unknown metric")
    return {"step_seconds": step_seconds, "points": points}


@app.get("/api/v1/environments/{env_id}/series")
def environment_series(
    env_id: str,
    metric: str,
    start: str | None = None,
    end: str | None = None,
):
    uid = parse_uuid(env_id)
    if metric not in ("cpu_busy", "mem_used", "mem_available"):
        raise HTTPException(status_code=400, detail="unknown metric")
    nodes = fetchall(
        "SELECT id, hostname FROM nodes WHERE environment_id = %s ORDER BY hostname",
        (uid,),
    )
    if not nodes and not fetchone("SELECT id FROM environments WHERE id = %s", (uid,)):
        raise HTTPException(status_code=404, detail="environment not found")
    start_dt, end_dt = parse_range(start, end)
    step, step_seconds = choose_step(start_dt, end_dt)
    ids = [row["id"] for row in nodes]
    grouped: dict = {row["id"]: [] for row in nodes}
    if ids and metric == "cpu_busy":
        rows = fetchall(
            """
            SELECT time_bucket(%s::interval, ts) AS bucket, node_id,
                   avg(100.0 - idle) AS value
            FROM metric_cpu
            WHERE node_id = ANY(%s) AND cpu = 'all' AND ts >= %s AND ts < %s
            GROUP BY bucket, node_id
            ORDER BY bucket, node_id
            """,
            (step, ids, start_dt, end_dt),
        )
    elif ids and metric == "mem_used":
        rows = fetchall(
            """
            SELECT time_bucket(%s::interval, ts) AS bucket, node_id,
                   avg((mem_total - mem_available)::double precision
                       / NULLIF(mem_total, 0) * 100.0) AS value
            FROM metric_mem
            WHERE node_id = ANY(%s) AND ts >= %s AND ts < %s
            GROUP BY bucket, node_id
            ORDER BY bucket, node_id
            """,
            (step, ids, start_dt, end_dt),
        )
    elif ids:
        rows = fetchall(
            """
            SELECT time_bucket(%s::interval, ts) AS bucket, node_id,
                   avg(mem_available) AS value
            FROM metric_mem
            WHERE node_id = ANY(%s) AND ts >= %s AND ts < %s
            GROUP BY bucket, node_id
            ORDER BY bucket, node_id
            """,
            (step, ids, start_dt, end_dt),
        )
    else:
        rows = []
    for row in rows:
        if row["value"] is None:
            continue
        grouped[row["node_id"]].append({"t": ms(row["bucket"]), "value": r3(row["value"])})
    return {
        "step_seconds": step_seconds,
        "series": [
            {
                "node_id": str(row["id"]),
                "hostname": row["hostname"],
                "points": grouped.get(row["id"], []),
            }
            for row in nodes
        ],
    }


@app.post("/api/v1/annotations")
def add_annotation(payload: dict, request: Request):
    require_admin(request)
    target_type = payload.get("target_type")
    if target_type not in ("environment", "node"):
        raise HTTPException(status_code=400, detail="bad target")
    target_id = parse_uuid(str(payload.get("target_id") or ""))
    key = str(payload.get("key") or "").strip()
    if not KEY_RE.match(key):
        raise HTTPException(status_code=400, detail="invalid key")
    value = str(payload.get("value") or "")[:2000]
    table = "environments" if target_type == "environment" else "nodes"
    if not fetchone(f"SELECT id FROM {table} WHERE id = %s", (target_id,)):
        raise HTTPException(status_code=404, detail="target not found")
    row = commit(
        """
        INSERT INTO annotations (target_type, target_id, key, value)
        VALUES (%s, %s, %s, %s)
        ON CONFLICT (target_type, target_id, key) DO UPDATE SET
            value = EXCLUDED.value,
            updated_at = now()
        RETURNING id, target_type, target_id, key, value, updated_at
        """,
        (target_type, target_id, key, value),
    )
    return clean(row)


@app.delete("/api/v1/annotations/{ann_id}")
def delete_annotation(ann_id: str, request: Request):
    require_admin(request)
    uid = parse_uuid(ann_id)
    row = commit("DELETE FROM annotations WHERE id = %s RETURNING id", (uid,))
    if not row:
        raise HTTPException(status_code=404, detail="detail not found")
    return {"ok": True}


METRIC_TABLES = ("metric_load", "metric_mem", "metric_cpu", "metric_disk", "metric_net")


def block_host(cur, environment_name: str, hostname: str) -> None:
    cur.execute(
        """
        INSERT INTO removed_hosts (environment_name, hostname, removed_at)
        VALUES (%s, %s, now())
        ON CONFLICT (environment_name, hostname)
        DO UPDATE SET removed_at = now()
        """,
        (environment_name, hostname),
    )


def remove_node_record(uid: UUID, mode: str) -> dict:
    with tx() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT n.hostname, e.name AS environment_name
                FROM nodes n
                JOIN environments e ON e.id = n.environment_id
                WHERE n.id = %s
                """,
                (uid,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="host not found")
            if mode == "keep":
                cur.execute("UPDATE nodes SET removed_at = now() WHERE id = %s", (uid,))
            else:
                cur.execute("DELETE FROM ping_results WHERE node_id = %s", (uid,))
                for table in METRIC_TABLES:
                    cur.execute("DELETE FROM " + table + " WHERE node_id = %s", (uid,))
                cur.execute(
                    """
                    DELETE FROM annotations
                    WHERE target_type = 'node' AND target_id = %s
                    """,
                    (uid,),
                )
                cur.execute("DELETE FROM nodes WHERE id = %s", (uid,))
            block_host(cur, row["environment_name"], row["hostname"])
    return {
        "ok": True,
        "mode": mode,
        "hostname": row["hostname"],
        "environment": row["environment_name"],
    }


@app.post("/api/v1/nodes/{node_id}/remove")
def remove_node(node_id: str, payload: dict, request: Request):
    require_admin(request)
    mode = str((payload or {}).get("mode") or "")
    if mode not in ("keep", "purge"):
        raise HTTPException(status_code=400, detail="mode must be keep or purge")
    return remove_node_record(parse_uuid(node_id), mode)


@app.delete("/api/v1/nodes/{node_id}")
def delete_node(node_id: str, request: Request):
    require_admin(request)
    return remove_node_record(parse_uuid(node_id), "purge")


@app.post("/api/v1/removed-hosts/clear")
def clear_removed_host(payload: dict, request: Request):
    """Let a fresh install of this hostname push again."""
    require_admin(request)
    environment = str(payload.get("environment") or "").strip()
    hostname = str(payload.get("hostname") or "").strip()
    if not ENV_RE.match(environment) or not HOST_RE.match(hostname):
        raise HTTPException(status_code=400, detail="invalid host")
    with tx() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                DELETE FROM removed_hosts
                WHERE environment_name = %s AND hostname = %s
                RETURNING hostname
                """,
                (environment, hostname),
            )
            cleared_block = cur.fetchone()
            cur.execute(
                """
                UPDATE nodes n SET removed_at = NULL
                FROM environments e
                WHERE n.environment_id = e.id
                  AND e.name = %s
                  AND n.hostname = %s
                  AND n.removed_at IS NOT NULL
                RETURNING n.hostname
                """,
                (environment, hostname),
            )
            cleared_node = cur.fetchone()
    return {"ok": True, "cleared": bool(cleared_block or cleared_node)}


@app.post("/api/v1/ingest")
def ingest(payload: dict, request: Request):
    require_ingest(request)
    try:
        return apply_payload(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def shape_node(row: dict, latest: dict, pings: dict | None = None) -> dict:
    inventory = None
    if row.get("collected_at") is not None:
        inventory = {field: row.get(field) for field in INV_FIELDS}
    ping = (pings or {}).get(str(row["id"]), {})
    return {
        "id": row["id"],
        "hostname": row["hostname"],
        "primary_ip": row["primary_ip"],
        "last_seen": row["last_seen"],
        "removed": row.get("removed_at") is not None,
        "ping_ok": ping.get("ping_ok"),
        "ping_at": ping.get("ping_at"),
        "agent_version": row["agent_version"],
        "inventory": inventory,
        "latest": latest.get(str(row["id"]), {}),
    }


def latest_pings(node_ids: list[UUID]) -> dict:
    result = {str(node_id): {} for node_id in node_ids}
    if not node_ids:
        return result
    rows = fetchall(
        """
        SELECT DISTINCT ON (node_id) node_id, ts, ok
        FROM ping_results
        WHERE node_id = ANY(%s)
        ORDER BY node_id, ts DESC
        """,
        (node_ids,),
    )
    for row in rows:
        result[str(row["node_id"])] = {"ping_ok": row["ok"], "ping_at": row["ts"]}
    return result


def latest_for(node_ids: list[UUID]) -> dict:
    result = {str(node_id): {} for node_id in node_ids}
    if not node_ids:
        return result
    loads = fetchall(
        """
        SELECT DISTINCT ON (node_id) node_id, ts, load1, load5, load15
        FROM metric_load WHERE node_id = ANY(%s)
        ORDER BY node_id, ts DESC
        """,
        (node_ids,),
    )
    mems = fetchall(
        """
        SELECT DISTINCT ON (node_id)
               node_id, ts, mem_total, mem_available, mem_free, swap_free
        FROM metric_mem WHERE node_id = ANY(%s)
        ORDER BY node_id, ts DESC
        """,
        (node_ids,),
    )
    cpus = fetchall(
        """
        SELECT DISTINCT ON (node_id)
               node_id, ts, usr, nice, sys, iowait, irq, soft, steal, guest, idle,
               (100.0 - idle) AS busy
        FROM metric_cpu
        WHERE node_id = ANY(%s) AND cpu = 'all'
        ORDER BY node_id, ts DESC
        """,
        (node_ids,),
    )
    for row in loads:
        result[str(row["node_id"])].update(
            {
                "load_ts": row["ts"],
                "load1": row["load1"],
                "load5": row["load5"],
                "load15": row["load15"],
            }
        )
    for row in mems:
        result[str(row["node_id"])].update(
            {
                "mem_ts": row["ts"],
                "mem_total": row["mem_total"],
                "mem_available": row["mem_available"],
                "mem_free": row["mem_free"],
            }
        )
    for row in cpus:
        result[str(row["node_id"])].update(
            {
                "cpu_ts": row["ts"],
                "cpu_busy": row["busy"],
                "usr": row["usr"],
                "nice": row["nice"],
                "sys": row["sys"],
                "iowait": row["iowait"],
                "irq": row["irq"],
                "soft": row["soft"],
                "steal": row["steal"],
                "guest": row["guest"],
                "idle": row["idle"],
            }
        )
    return result


def parse_uuid(value: str) -> UUID:
    try:
        return UUID(str(value))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="bad id") from None


def parse_iso(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=400, detail="bad timestamp") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def parse_range(start: str | None, end: str | None):
    now = datetime.now(timezone.utc)
    end_dt = parse_iso(end) if end else now
    start_dt = parse_iso(start) if start else end_dt - timedelta(hours=6)
    if end_dt <= start_dt:
        raise HTTPException(status_code=400, detail="empty range")
    if end_dt - start_dt > timedelta(days=400):
        start_dt = end_dt - timedelta(days=400)
    return start_dt, end_dt


def choose_step(start: datetime, end: datetime):
    span = end - start
    if span <= timedelta(hours=26):
        return "1 minute", 60
    if span <= timedelta(days=8):
        return "5 minutes", 300
    if span <= timedelta(days=35):
        return "30 minutes", 1800
    return "2 hours", 7200


def ms(value: datetime) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return int(value.timestamp() * 1000)


def r3(value):
    if value is None:
        return None
    return round(float(value), 3)


def require_admin(request: Request) -> None:
    expected = os.environ.get("ADMIN_TOKEN", "")
    got = request.headers.get("x-admin-token", "")
    if not secret_equal(got, expected):
        raise HTTPException(status_code=401, detail="admin token required")


def require_ingest(request: Request) -> None:
    expected = os.environ.get("INGEST_TOKEN", "")
    header = request.headers.get("authorization", "")
    prefix = "Bearer "
    token = header[len(prefix):] if header.startswith(prefix) else ""
    if not secret_equal(token, expected):
        raise HTTPException(status_code=401, detail="invalid ingest token")


def secret_equal(got: str, expected: str) -> bool:
    if not expected or not got or len(got) != len(expected):
        return False
    return hmac.compare_digest(got, expected)
