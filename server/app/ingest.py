"""Accept a batch pushed by insights-agent."""

from __future__ import annotations

import logging
import math
import re
from datetime import datetime, timedelta, timezone
from uuid import UUID

from psycopg.types.json import Json

from .alert_rules import agent_schedule
from .checks import apply_checks
from .db import tx

log = logging.getLogger("insights.ingest")

ENV_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,252}$")
KIND_RE = re.compile(r"^[a-z0-9_\-]{1,32}$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")


def apply_payload(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    samples = payload.get("samples") or []
    if not isinstance(samples, list):
        raise ValueError("samples must be a list")
    if len(samples) > 5000:
        raise ValueError("too many samples")

    parsed = []
    rejected = 0
    for sample in samples:
        try:
            parsed.append(parse_sample(sample))
        except (TypeError, ValueError):
            rejected += 1

    with tx() as conn:
        if host_was_removed(conn, payload):
            log.info(
                "ingest dropped for removed host %s/%s",
                payload.get("environment"),
                payload.get("hostname"),
            )
            return {"removed": True, "accepted": 0, "rejected": 0}
        env_id = upsert_environment(conn, payload)
        node_id = upsert_node(conn, env_id, payload)
        inventory = payload.get("inventory")
        if isinstance(inventory, dict):
            save_inventory(conn, node_id, inventory)
        for sample in parsed:
            insert_sample(conn, node_id, sample)
        with conn.cursor() as cur:
            cur.execute("SAVEPOINT checks")
        try:
            apply_checks(conn, env_id, node_id, payload.get("checks"))
        except Exception:
            log.exception("checks for %s failed", payload.get("hostname"))
            with conn.cursor() as cur:
                cur.execute("ROLLBACK TO SAVEPOINT checks")
        else:
            with conn.cursor() as cur:
                cur.execute("RELEASE SAVEPOINT checks")

    log.info(
        "ingest %s/%s accepted=%d rejected=%d",
        payload.get("environment"),
        payload.get("hostname"),
        len(parsed),
        rejected,
    )
    return {
        "accepted": len(parsed),
        "rejected": rejected,
        "node_id": str(node_id),
        "schedule": agent_schedule(),
    }


def host_was_removed(conn, payload: dict) -> bool:
    hostname = str(payload.get("hostname") or "").strip()
    environment = str(payload.get("environment") or "").strip()
    if not HOST_RE.match(hostname) or not ENV_RE.match(environment):
        return False
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT 1 FROM removed_hosts
            WHERE environment_name = %s AND hostname = %s
            UNION ALL
            SELECT 1 FROM nodes n
            JOIN environments e ON e.id = n.environment_id
            WHERE e.name = %s AND n.hostname = %s AND n.removed_at IS NOT NULL
            LIMIT 1
            """,
            (environment, hostname, environment, hostname),
        )
        return cur.fetchone() is not None


def upsert_environment(conn, payload: dict) -> UUID:
    name = str(payload.get("environment") or "").strip()
    if not ENV_RE.match(name):
        raise ValueError("invalid environment name")
    kind = str(payload.get("environment_kind") or "linux").strip().lower()
    if not KIND_RE.match(kind):
        kind = "linux"
    description = str(payload.get("environment_description") or "")[:2000]
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO environments (name, kind, description)
            VALUES (%s, %s, %s)
            ON CONFLICT (name) DO UPDATE SET name = environments.name
            RETURNING id
            """,
            (name, kind, description),
        )
        return cur.fetchone()["id"]


def upsert_node(conn, env_id: UUID, payload: dict) -> UUID:
    hostname = str(payload.get("hostname") or "").strip()
    if not HOST_RE.match(hostname):
        raise ValueError("invalid hostname")
    primary_ip = ipv4(payload.get("primary_ip"))
    inventory = payload.get("inventory") if isinstance(payload.get("inventory"), dict) else {}
    if not primary_ip:
        primary_ip = ipv4(inventory.get("primary_ip"))
    version = str(payload.get("agent_version") or "")[:40]
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO nodes (environment_id, hostname, primary_ip, agent_version, last_seen)
            VALUES (%s, %s, %s, %s, now())
            ON CONFLICT (environment_id, hostname) DO UPDATE SET
                primary_ip = EXCLUDED.primary_ip,
                agent_version = EXCLUDED.agent_version,
                last_seen = now(),
                removed_at = NULL
            RETURNING id
            """,
            (env_id, hostname, primary_ip or None, version),
        )
        return cur.fetchone()["id"]


def is_vdisk(model) -> bool:
    text = str(model or "").strip().lower()
    return text == "vdisk" or text.endswith(" vdisk")


def clip_tree(value, depth: int = 0):
    if depth > 6:
        return None
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value[:400]
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return value
    if isinstance(value, list):
        return [clip_tree(item, depth + 1) for item in value[:160]]
    if isinstance(value, dict):
        kept = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 48:
                break
            kept[str(key)[:80]] = clip_tree(item, depth + 1)
        return kept
    return None


def save_inventory(conn, node_id: UUID, inventory: dict) -> None:
    disks = inventory.get("disks") if isinstance(inventory.get("disks"), list) else []
    nics = inventory.get("nics") if isinstance(inventory.get("nics"), list) else []
    vms = inventory.get("vms") if isinstance(inventory.get("vms"), list) else []
    packages = inventory.get("packages") if isinstance(inventory.get("packages"), dict) else {}
    addresses = inventory.get("addresses") if isinstance(inventory.get("addresses"), list) else []
    extra = inventory.get("extra") if isinstance(inventory.get("extra"), dict) else {}
    hardware = inventory.get("hardware") if isinstance(inventory.get("hardware"), dict) else {}
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO node_inventory (
                node_id, collected_at, kernel, distro, arch, cpu_model, sockets,
                cores_per_socket, threads_per_core, cpus, mem_total_bytes, vm_count,
                vms, packages, addresses, extra, hardware
            ) VALUES (
                %s, now(), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
            )
            ON CONFLICT (node_id) DO UPDATE SET
                collected_at = now(),
                kernel = EXCLUDED.kernel,
                distro = EXCLUDED.distro,
                arch = EXCLUDED.arch,
                cpu_model = EXCLUDED.cpu_model,
                sockets = EXCLUDED.sockets,
                cores_per_socket = EXCLUDED.cores_per_socket,
                threads_per_core = EXCLUDED.threads_per_core,
                cpus = EXCLUDED.cpus,
                mem_total_bytes = EXCLUDED.mem_total_bytes,
                vm_count = EXCLUDED.vm_count,
                vms = EXCLUDED.vms,
                packages = EXCLUDED.packages,
                addresses = EXCLUDED.addresses,
                extra = EXCLUDED.extra,
                hardware = EXCLUDED.hardware
            """,
            (
                node_id,
                clip(inventory.get("kernel"), 200),
                clip(inventory.get("distro"), 200),
                clip(inventory.get("arch"), 40),
                clip(inventory.get("cpu_model"), 200),
                as_int(inventory.get("sockets")),
                as_int(inventory.get("cores_per_socket")),
                as_int(inventory.get("threads_per_core")),
                as_int(inventory.get("cpus")),
                as_int(inventory.get("mem_total_bytes")),
                as_int(inventory.get("vm_count")),
                Json(vms[:500]),
                Json({str(k)[:80]: clip(v, 120) for k, v in list(packages.items())[:50]}),
                Json(addresses[:100]),
                Json({str(k)[:80]: clip(v, 2000) for k, v in list(extra.items())[:40]}),
                Json(clip_tree(hardware) or {}),
            ),
        )
        cur.execute("DELETE FROM disks WHERE node_id = %s", (node_id,))
        disk_rows = []
        seen = set()
        for disk in disks[:200]:
            if not isinstance(disk, dict) or not NAME_RE.match(str(disk.get("name") or "")):
                continue
            name = str(disk["name"])
            if name in seen or is_vdisk(disk.get("model")):
                continue
            seen.add(name)
            disk_rows.append(
                (
                    node_id,
                    name,
                    as_int(disk.get("size_bytes")),
                    as_bool(disk.get("rotational")),
                    clip(disk.get("model"), 200),
                )
            )
        if disk_rows:
            cur.executemany(
                """
                INSERT INTO disks (node_id, name, size_bytes, rotational, model)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (node_id, name) DO UPDATE SET
                    size_bytes = EXCLUDED.size_bytes,
                    rotational = EXCLUDED.rotational,
                    model = EXCLUDED.model
                """,
                disk_rows,
            )
        cur.execute("DELETE FROM nics WHERE node_id = %s", (node_id,))
        nic_rows = []
        seen = set()
        for nic in nics[:200]:
            if not isinstance(nic, dict) or not NAME_RE.match(str(nic.get("name") or "")):
                continue
            name = str(nic["name"])
            if name in seen:
                continue
            seen.add(name)
            addrs = nic.get("addresses") if isinstance(nic.get("addresses"), list) else []
            nic_rows.append(
                (
                    node_id,
                    name,
                    clip(nic.get("mac"), 40),
                    clip(nic.get("operstate"), 40),
                    Json([clip(a, 80) for a in addrs[:16]]),
                    clip(nic.get("kind"), 20),
                    as_int(nic.get("speed_mbps")),
                )
            )
        if nic_rows:
            cur.executemany(
                """
                INSERT INTO nics (node_id, name, mac, operstate, addresses, kind, speed_mbps)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (node_id, name) DO UPDATE SET
                    mac = EXCLUDED.mac,
                    operstate = EXCLUDED.operstate,
                    addresses = EXCLUDED.addresses,
                    kind = EXCLUDED.kind,
                    speed_mbps = EXCLUDED.speed_mbps
                """,
                nic_rows,
            )


def insert_sample(conn, node_id: UUID, sample: dict) -> None:
    ts = sample["ts"]
    with conn.cursor() as cur:
        if sample["load"] is not None:
            load1, load5, load15 = sample["load"]
            cur.execute(
                """
                INSERT INTO metric_load (ts, node_id, load1, load5, load15)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (node_id, ts) DO NOTHING
                """,
                (ts, node_id, load1, load5, load15),
            )
        if sample["mem"] is not None:
            cur.execute(
                """
                INSERT INTO metric_mem (
                    ts, node_id, mem_total, mem_available, mem_free,
                    buffers, cached, swap_total, swap_free
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (node_id, ts) DO NOTHING
                """,
                (ts, node_id, *sample["mem"]),
            )
        if sample["cpu"]:
            cur.executemany(
                """
                INSERT INTO metric_cpu (
                    ts, node_id, cpu, usr, nice, sys, iowait, irq, soft, steal, guest, idle
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (node_id, cpu, ts) DO NOTHING
                """,
                [(ts, node_id, *row) for row in sample["cpu"]],
            )
        if sample["disks"]:
            cur.executemany(
                """
                INSERT INTO metric_disk (
                    ts, node_id, device, read_await_ms, write_await_ms,
                    read_iops, write_iops, read_bps, write_bps
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (node_id, device, ts) DO NOTHING
                """,
                [(ts, node_id, *row) for row in sample["disks"]],
            )
        if sample["nics"]:
            cur.executemany(
                """
                INSERT INTO metric_net (
                    ts, node_id, iface, rx_bps, tx_bps, rx_pps, tx_pps
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (node_id, iface, ts) DO NOTHING
                """,
                [(ts, node_id, *row) for row in sample["nics"]],
            )


def parse_sample(sample: dict) -> dict:
    if not isinstance(sample, dict):
        raise ValueError("sample")
    parsed = {
        "ts": parse_ts(sample.get("ts")),
        "load": None,
        "mem": None,
        "cpu": [],
        "disks": [],
        "nics": [],
    }
    load = sample.get("load")
    if isinstance(load, dict):
        parsed["load"] = (
            req_num(load.get("load1"), 1e6),
            req_num(load.get("load5"), 1e6),
            req_num(load.get("load15"), 1e6),
        )
    mem = sample.get("mem")
    if isinstance(mem, dict):
        parsed["mem"] = tuple(
            req_int(mem.get(key), 1 << 60)
            for key in (
                "mem_total",
                "mem_available",
                "mem_free",
                "buffers",
                "cached",
                "swap_total",
                "swap_free",
            )
        )
    for row in (sample.get("cpu") or [])[:512]:
        if not isinstance(row, dict):
            continue
        cpu = str(row.get("cpu") or "")
        if not re.match(r"^(all|\d{1,4})$", cpu):
            continue
        try:
            parsed["cpu"].append(
                (
                    cpu,
                    req_pct(row.get("usr")),
                    req_pct(row.get("nice")),
                    req_pct(row.get("sys")),
                    req_pct(row.get("iowait")),
                    req_pct(row.get("irq")),
                    req_pct(row.get("soft")),
                    req_pct(row.get("steal")),
                    req_pct(row.get("guest")),
                    req_pct(row.get("idle")),
                )
            )
        except (TypeError, ValueError):
            continue
    for row in (sample.get("disks") or [])[:256]:
        if not isinstance(row, dict) or not NAME_RE.match(str(row.get("device") or "")):
            continue
        try:
            parsed["disks"].append(
                (
                    str(row["device"]),
                    opt_num(row.get("read_await_ms"), 1e7),
                    opt_num(row.get("write_await_ms"), 1e7),
                    req_num(row.get("read_iops"), 1e9),
                    req_num(row.get("write_iops"), 1e9),
                    req_num(row.get("read_bps"), 1e15),
                    req_num(row.get("write_bps"), 1e15),
                )
            )
        except (TypeError, ValueError):
            continue
    for row in (sample.get("nics") or [])[:256]:
        if not isinstance(row, dict) or not NAME_RE.match(str(row.get("iface") or "")):
            continue
        try:
            parsed["nics"].append(
                (
                    str(row["iface"]),
                    req_num(row.get("rx_bps"), 1e15),
                    req_num(row.get("tx_bps"), 1e15),
                    req_num(row.get("rx_pps"), 1e12),
                    req_num(row.get("tx_pps"), 1e12),
                )
            )
        except (TypeError, ValueError):
            continue
    if not any((parsed["load"], parsed["mem"], parsed["cpu"], parsed["disks"], parsed["nics"])):
        raise ValueError("empty sample")
    return parsed


def parse_ts(value) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp")
    text = value.strip().replace("Z", "+00:00")
    ts = datetime.fromisoformat(text)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    if ts > now + timedelta(minutes=10) or ts < now - timedelta(days=400):
        raise ValueError("timestamp out of range")
    return ts


def finite(value, limit: float) -> float:
    number = float(value)
    if not math.isfinite(number) or abs(number) > limit:
        raise ValueError("bad number")
    return number


def req_num(value, limit: float) -> float:
    if value is None:
        raise ValueError("missing number")
    return finite(value, limit)


def opt_num(value, limit: float):
    if value is None:
        return None
    return finite(value, limit)


def req_pct(value) -> float:
    number = req_num(value, 1000)
    if number < 0:
        raise ValueError("negative percent")
    return number


def req_int(value, limit: int) -> int:
    number = int(req_num(value, limit))
    if number < 0:
        raise ValueError("negative")
    return number


def as_int(value):
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def as_bool(value):
    if isinstance(value, bool):
        return value
    return None


def ipv4(value) -> str:
    text = str(value or "").strip()
    parts = text.split(".")
    if len(parts) != 4:
        return ""
    try:
        if all(0 <= int(part) <= 255 and str(int(part)) == part for part in parts):
            return text
    except ValueError:
        return ""
    return ""


def clip(value, limit: int) -> str:
    if value is None:
        return ""
    return str(value)[:limit]
