"""SMART, IPMI, NIC-counter, and bond checks pushed by the agent."""

from __future__ import annotations

import logging
import re
from uuid import UUID

from psycopg.types.json import Json

from .alert_rules import ABOVE, INCREASE, enabled, number, refresh_rules
from .alerts import signal_down, signal_up

log = logging.getLogger("insights.checks")

CRC_WORDS = ("crc", "fcs", "align", "symbol", "frame")
DROP_WORDS = ("drop", "discard", "miss")


def apply_checks(conn, env_id: UUID, node_id: UUID, checks) -> None:
    if not isinstance(checks, dict):
        return
    refresh_rules()
    smart = checks.get("smart")
    if isinstance(smart, list):
        for item in smart[:32]:
            if isinstance(item, dict):
                save_smart(conn, env_id, node_id, item)
    ipmi = checks.get("ipmi")
    if isinstance(ipmi, list):
        save_ipmi(conn, env_id, node_id, ipmi)
    ethtool = checks.get("ethtool")
    if isinstance(ethtool, list):
        for item in ethtool[:64]:
            if isinstance(item, dict):
                save_ethtool(conn, env_id, node_id, item)
    bonds = checks.get("bonds")
    if isinstance(bonds, dict):
        save_bonds(conn, node_id, bonds)
    lldp = checks.get("lldp")
    if isinstance(lldp, dict):
        save_lldp(conn, node_id, lldp)
    marvell = checks.get("marvell")
    if isinstance(marvell, dict):
        save_marvell(conn, env_id, node_id, marvell)


def save_smart(conn, env_id: UUID, node_id: UUID, item: dict) -> None:
    device = str(item.get("device") or "").strip()
    if not device or len(device) > 64:
        return
    body = str(item.get("text") or "")[:20000]
    nvme = parse_nvme_log(body)
    if nvme:
        _save_nvme_log(conn, env_id, node_id, device, body, nvme)
        return
    counters = ints(item.get("counters"))
    with conn.cursor() as cur:
        cur.execute(
            "SELECT counters FROM disk_smart WHERE node_id = %s AND device = %s",
            (node_id, device),
        )
        previous = cur.fetchone()
        cur.execute(
            """
            INSERT INTO disk_smart (node_id, device, collected_at, body, counters)
            VALUES (%s, %s, now(), %s, %s)
            ON CONFLICT (node_id, device) DO UPDATE SET
                collected_at = now(), body = EXCLUDED.body, counters = EXCLUDED.counters
            """,
            (node_id, device, body, Json(counters)),
        )
    old = previous["counters"] if previous and isinstance(previous["counters"], dict) else {}
    for name, value in counters.items():
        key = "%s:%s" % (device, name)
        if name in ABOVE:
            rule_id = ABOVE[name]
            if not enabled(rule_id):
                continue
            if value > number(rule_id, "threshold"):
                signal_down(
                    conn, env_id, node_id, "smart", key,
                    "%s %s" % (device, name),
                    "%s is %s" % (name, value),
                    value,
                )
            else:
                signal_up(conn, node_id, "smart", key, "%s %s is %s" % (device, name, value))
            continue
        if name == "Media_Wearout_Indicator":
            # This raw value is percent of life remaining. 100 is new.
            if not enabled("smart.wear"):
                continue
            if value <= number("smart.wear", "remaining"):
                signal_down(
                    conn, env_id, node_id, "smart", key,
                    "%s wear is at %s%%" % (device, value),
                    "Media wearout indicator is %s%% remaining" % value,
                    100 - value,
                )
            else:
                signal_up(conn, node_id, "smart", key, "%s wear indicator is %s%%" % (device, value))
            continue
        if name not in INCREASE or not enabled(INCREASE[name]) or not previous:
            continue
        try:
            before = int(old.get(name) or 0)
        except (TypeError, ValueError):
            before = 0
        if value > before and (value - before) >= number(INCREASE[name], "min_increase"):
            signal_down(
                conn,
                env_id,
                node_id,
                "smart",
                key,
                "%s %s increased" % (device, name),
                "%s went from %s to %s" % (name, before, value),
                value,
            )


def _save_nvme_log(conn, env_id: UUID, node_id: UUID, device: str, body: str, nvme: dict) -> None:
    counters = {}
    for key, value in nvme.items():
        if isinstance(value, int):
            counters[key] = value
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO disk_smart (node_id, device, collected_at, body, counters)
            VALUES (%s, %s, now(), %s, %s)
            ON CONFLICT (node_id, device) DO UPDATE SET
                collected_at = now(), body = EXCLUDED.body, counters = EXCLUDED.counters
            """,
            (node_id, device, body, Json(counters)),
        )
    _alert_nvme_log(conn, env_id, node_id, device, nvme)


_NVME_RULES = {
    "warning": "nvme.warning",
    "spare": "nvme.spare",
    "used": "nvme.used",
    "media": "nvme.media",
    "errlog": "nvme.errlog",
    "error_count": "nvme.error_count",
    "endurance": "nvme.endurance",
    "critical_temp": "nvme.critical_temp",
}


def nvme_faults(nvme: dict) -> list[tuple[str, int, str]]:
    """Conditions that mean this NVMe disk should be replaced or is already failing.

    Critical warning is a bit field: 1 means spare is already below the drive's
    own threshold. Wear, power loss, and warm-temperature time are not faults.
    """
    faults = []

    def over(rule_id, value):
        return isinstance(value, int) and enabled(rule_id) and value > number(rule_id, "threshold")

    warning = nvme.get("critical_warning")
    if over("nvme.warning", warning):
        faults.append(("warning", warning, "critical warning is %s" % warning))
    spare = nvme.get("available_spare")
    threshold = nvme.get("spare_threshold")
    if enabled("nvme.spare") and isinstance(spare, int) and isinstance(threshold, int) and spare < threshold:
        faults.append(("spare", threshold - spare, "available spare is %s%%, threshold %s%%" % (spare, threshold)))
    used = nvme.get("percentage_used")
    if over("nvme.used", used):
        faults.append(("used", used, "percentage used is %s%%" % used))
    media = nvme.get("media_errors")
    if over("nvme.media", media):
        faults.append(("media", media, "media errors are %s" % media))
    entries = nvme.get("error_log_entries")
    if over("nvme.errlog", entries):
        faults.append(("errlog", entries, "error log entries are %s" % entries))
    errors = nvme.get("error_count")
    if over("nvme.error_count", errors):
        faults.append(("error_count", errors, "nvme error-log count is %s" % errors))
    endurance = nvme.get("endurance_warning")
    if over("nvme.endurance", endurance):
        faults.append(("endurance", endurance, "endurance group critical warning is %s" % endurance))
    critical_temp = nvme.get("critical_temp_time")
    if over("nvme.critical_temp", critical_temp):
        faults.append(("critical_temp", critical_temp, "critical temperature time is %s" % critical_temp))
    return faults


def _alert_nvme_log(conn, env_id: UUID, node_id: UUID, device: str, nvme: dict) -> None:
    titles = {
        "warning": "%s critical warning" % device,
        "spare": "%s spare is below threshold" % device,
        "used": "%s is worn out" % device,
        "media": "%s media errors" % device,
        "errlog": "%s error log entries" % device,
        "error_count": "%s NVMe error log" % device,
        "endurance": "%s endurance warning" % device,
        "critical_temp": "%s was over critical temperature" % device,
    }
    open_keys = set()
    for suffix, value, detail in nvme_faults(nvme):
        open_keys.add(suffix)
        signal_down(
            conn, env_id, node_id, "smart", "%s:%s" % (device, suffix),
            titles.get(suffix, "%s %s" % (device, suffix)),
            detail,
            value,
        )
    for suffix, field in (
        ("warning", "critical_warning"),
        ("spare", "available_spare"),
        ("used", "percentage_used"),
        ("media", "media_errors"),
        ("errlog", "error_log_entries"),
        ("error_count", "error_count"),
        ("endurance", "endurance_warning"),
        ("critical_temp", "critical_temp_time"),
    ):
        if suffix in open_keys or nvme.get(field) is None or not enabled(_NVME_RULES[suffix]):
            continue
        if suffix == "spare" and nvme.get("spare_threshold") is None:
            continue
        signal_up(conn, node_id, "smart", "%s:%s" % (device, suffix), "%s %s is clear" % (device, field))


def parse_nvme_log(text: str) -> dict | None:
    """Parse `nvme smart-log` plus `error_count` lines from `nvme error-log`."""
    if "critical_warning" not in (text or "").lower():
        return None
    fields: dict[str, str] = {}
    error_counts = []
    sensors = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = re.sub(r"[\s_]+", " ", key.strip()).lower()
        value = re.split(r"\s+<[=-]", value.strip())[0].strip()
        if not key:
            continue
        if key == "error count":
            number = _first_int(value)
            if number is not None:
                error_counts.append(number)
            continue
        sensor = re.match(r"temperature sensor (\d+)$", key)
        if sensor:
            number = _first_int(value)
            if number is not None:
                sensors.append((int(sensor.group(1)), number))
            continue
        if key not in fields:
            fields[key] = value
    if "critical warning" not in fields:
        return None
    parsed = {
        "critical_warning": _first_int(fields.get("critical warning")),
        "temperature_c": _first_int(fields.get("temperature")),
        "available_spare": _percent(fields.get("available spare")),
        "spare_threshold": _percent(fields.get("available spare threshold")),
        "percentage_used": _percent(fields.get("percentage used")),
        "endurance_warning": _first_int(fields.get("endurance group critical warning summary")),
        "media_errors": _first_int(fields.get("media errors")),
        "error_log_entries": _first_int(fields.get("num err log entries")),
        "power_on_hours": _first_int(fields.get("power on hours")),
        "power_cycles": _first_int(fields.get("power cycles")),
        "unsafe_shutdowns": _first_int(fields.get("unsafe shutdowns")),
        "data_read": _amount(fields.get("data units read")),
        "data_written": _amount(fields.get("data units written")),
        "warning_temp_time": _first_int(fields.get("warning temperature time")),
        "critical_temp_time": _first_int(fields.get("critical composite temperature time")),
    }
    if error_counts:
        parsed["error_count"] = max(error_counts)
    if sensors:
        parsed["sensors"] = [value for _index, value in sorted(sensors)]
    return parsed


def save_ipmi(conn, env_id: UUID, node_id: UUID, events: list) -> None:
    rows = []
    seen = set()
    for item in events[:400]:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()[:240]
        if not key or key in seen:
            continue
        seen.add(key)
        rows.append(
            (
                key,
                str(item.get("id") or "")[:40],
                str(item.get("when") or "")[:80],
                str(item.get("message") or "")[:500],
                str(item.get("raw") or "")[:500],
            )
        )
    if not rows:
        return
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM ipmi_events WHERE node_id = %s", (node_id,))
        baselined = int(cur.fetchone()["n"]) > 0
        cur.execute(
            "SELECT event_key FROM ipmi_events WHERE node_id = %s AND event_key = ANY(%s)",
            (node_id, [row[0] for row in rows]),
        )
        known = {item["event_key"] for item in cur.fetchall()}
        fresh = [row for row in rows if row[0] not in known]
        if fresh:
            cur.executemany(
                """
                INSERT INTO ipmi_events (node_id, event_key, record_id, recorded_at, message, raw)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (node_id, event_key) DO NOTHING
                """,
                [(node_id, *row) for row in fresh],
            )
    if not baselined or not enabled("ipmi.new"):
        return
    for key, record_id, when, message, raw in fresh:
        signal_down(
            conn,
            env_id,
            node_id,
            "ipmi",
            key,
            "IPMI event %s" % (record_id or ""),
            " ".join(part for part in (when, message or raw) if part),
        )


def save_ethtool(conn, env_id: UUID, node_id: UUID, item: dict) -> None:
    iface = str(item.get("iface") or "").strip()
    if not iface or len(iface) > 64:
        return
    counters = ints(item.get("counters"))
    with conn.cursor() as cur:
        cur.execute(
            "SELECT counters FROM nic_counters WHERE node_id = %s AND iface = %s",
            (node_id, iface),
        )
        previous = cur.fetchone()
        cur.execute(
            """
            INSERT INTO nic_counters (node_id, iface, collected_at, counters)
            VALUES (%s, %s, now(), %s)
            ON CONFLICT (node_id, iface) DO UPDATE SET
                collected_at = now(), counters = EXCLUDED.counters
            """,
            (node_id, iface, Json(counters)),
        )
    if not previous:
        return
    old = previous["counters"] if isinstance(previous["counters"], dict) else {}
    for name, value in counters.items():
        try:
            before = int(old.get(name) or 0)
        except (TypeError, ValueError):
            before = 0
        if value <= before:
            continue
        delta = value - before
        if not notable(name, delta):
            continue
        signal_down(
            conn,
            env_id,
            node_id,
            "nic",
            "%s:%s" % (iface, name),
            "%s %s increased" % (iface, name),
            "%s went from %s to %s (+%s since the previous collection)" % (name, before, value, delta),
            value,
        )


def ignored_nic_counter(name: str) -> bool:
    # Flow Director misses are normal on these NICs, not link errors.
    return "fdir_miss" in name.lower()


def notable(name: str, delta: int) -> bool:
    text = name.lower()
    if ignored_nic_counter(text):
        return False
    if any(word in text for word in CRC_WORDS):
        return enabled("nic.crc") and delta >= number("nic.crc", "min_increase")
    if any(word in text for word in DROP_WORDS):
        return enabled("nic.drop") and delta >= number("nic.drop", "min_increase")
    return enabled("nic.other") and delta >= number("nic.other", "min_increase")


_BOND_HEADER = re.compile(r"^----\s+(\S+)\s+----\s*$")
_BOND_MEMBER = re.compile(r"^(?:member|slave)\s+(\S+?):\s*(\S+)", re.IGNORECASE)
_BOND_HASH = re.compile(r"^hash\s+\d+\s*:", re.IGNORECASE)
_BOND_ACTIVE_MAC = re.compile(
    r"^active\s+(?:member|slave)\s+mac:.*\(([^)]+)\)\s*$",
    re.IGNORECASE,
)


def save_bonds(conn, node_id: UUID, item: dict) -> None:
    lines = []
    for line in str(item.get("text") or "").splitlines():
        if _BOND_HASH.match(line.strip()):
            continue
        lines.append(line.rstrip())
        if len(lines) >= 500:
            break
    body = "\n".join(lines).strip()[:30000]
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO host_bonds (node_id, collected_at, body)
            VALUES (%s, now(), %s)
            ON CONFLICT (node_id) DO UPDATE SET
                collected_at = now(), body = EXCLUDED.body
            """,
            (node_id, body),
        )


def parse_bond_show(text: str) -> list[dict]:
    """Turn `ovs-appctl bond/show` into mode, LACP, fallback, and member roles.

    Hash bucket lines are ignored. Current Open vSwitch prints
    "active-backup primary:" for every bond, including LACP, so that line is
    not treated as the operating mode. A bare "active-backup" or "active-active"
    line is the older format and does select the mode.
    """
    bonds: list[dict] = []
    current: dict | None = None
    member: dict | None = None

    def finish_member() -> None:
        nonlocal member
        member = None

    for raw in (text or "").splitlines():
        line = raw.strip()
        header = _BOND_HEADER.match(line)
        if header:
            current = {
                "name": header.group(1)[:64],
                "mode": "",
                "lacp_status": "",
                "fallback_raw": "",
                "layout": "",
                "active_name": "",
                "members": [],
            }
            bonds.append(current)
            finish_member()
            continue
        if current is None:
            continue
        if not line:
            finish_member()
            continue
        if _BOND_HASH.match(line):
            continue
        if line.startswith("bond_mode:"):
            current["mode"] = line.split(":", 1)[1].strip()[:40]
            finish_member()
            continue
        if line.startswith("lacp_status:"):
            current["lacp_status"] = line.split(":", 1)[1].strip().lower()[:40]
            finish_member()
            continue
        if line.startswith("lacp_fallback_ab:"):
            current["fallback_raw"] = line.split(":", 1)[1].strip().lower()[:20]
            finish_member()
            continue
        if line in ("active-backup", "active-active"):
            current["layout"] = line
            finish_member()
            continue
        if line.startswith("active-backup primary:"):
            finish_member()
            continue
        mac = _BOND_ACTIVE_MAC.match(line)
        if mac:
            name = mac.group(1).strip()
            if name and name.lower() not in ("none", "unknown", "<none>", "<unknown>"):
                current["active_name"] = name[:64]
            finish_member()
            continue
        found = _BOND_MEMBER.match(line)
        if found:
            member = {
                "name": found.group(1)[:64],
                "enabled": found.group(2).lower().startswith("enable"),
                "active": False,
                "may_enable": None,
            }
            current["members"].append(member)
            continue
        if member is None:
            continue
        lowered = line.lower()
        if lowered in ("active member", "active slave"):
            member["active"] = True
        elif lowered.startswith("may_enable:"):
            member["may_enable"] = lowered.endswith("true")
    return [_public_bond(bond) for bond in bonds]


def _public_bond(bond: dict) -> dict:
    lacp = bond["lacp_status"] or "off"
    mode = bond["mode"] or "—"
    fallback_raw = bond["fallback_raw"]
    if fallback_raw == "true":
        fallback = "active-backup"
    elif fallback_raw == "false":
        fallback = "off"
    else:
        fallback = "—"
    bundle = _bond_forwards_on_many(bond)
    members = []
    for item in bond["members"]:
        members.append({"name": item["name"], "role": _member_role(bond, item, bundle)})
    return {
        "name": bond["name"],
        "mode": mode,
        "lacp_status": lacp,
        "fallback": fallback,
        "members": members,
    }


def _bond_forwards_on_many(bond: dict) -> bool:
    """True when more than one member can forward at the same time."""
    if bond["layout"] == "active-backup":
        return False
    if bond["lacp_status"] == "negotiated" or bond["layout"] == "active-active":
        return True
    return bond["mode"] == "balance-slb"


def _member_role(bond: dict, member: dict, bundle: bool) -> str:
    up = member["enabled"] or member["may_enable"] is True
    if bundle:
        if member["may_enable"] is False or not up:
            return "down"
        return "active"
    marked = member["active"] or member["name"] == bond["active_name"]
    if marked and up:
        return "active"
    if member["may_enable"] is False or not member["enabled"]:
        return "down"
    return "passive"


def save_lldp(conn, node_id: UUID, item: dict) -> None:
    available = item.get("available")
    if available is None:
        available = True
    body = str(item.get("text") or "").strip()[:40000]
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO host_lldp (node_id, collected_at, available, body)
            VALUES (%s, now(), %s, %s)
            ON CONFLICT (node_id) DO UPDATE SET
                collected_at = now(), available = EXCLUDED.available, body = EXCLUDED.body
            """,
            (node_id, bool(available), body),
        )


_LLDP_INTERFACE = re.compile(
    r"^Interface:\s*(?P<iface>.+?),\s*via:\s*(?P<via>.+?),\s*RID:\s*[^,]+,\s*Time:\s*(?P<age>.+)$",
    re.IGNORECASE,
)
_LLDP_TYPED = ("mac", "ip", "ifname", "ifalias", "local", "chassiscomp")
_LLDP_ON = ("on", "yes", "enabled", "true")


def parse_lldpctl(text: str) -> list[dict]:
    """Turn `lldpctl` text into one record per neighbor."""
    neighbors: list[dict] = []
    current: dict | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("---"):
            continue
        if line.lower().startswith("interface:"):
            if len(neighbors) >= 64:
                break
            current = _new_neighbor(line)
            neighbors.append(current)
            continue
        if current is None or ":" not in line:
            if current is not None and line and current["sys_descr"]:
                current["sys_descr"] = (current["sys_descr"] + " " + line)[:2000]
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue
        if key == "chassisid":
            kind, ident = _split_typed(value)
            current["chassis_type"] = kind
            current["chassis_id"] = ident[:120]
        elif key == "sysname":
            current["sys_name"] = value[:200]
        elif key == "sysdescr":
            current["sys_descr"] = value[:2000]
        elif key in ("mgmtip", "mgmtip6"):
            if value not in current["mgmt_ips"] and len(current["mgmt_ips"]) < 8:
                current["mgmt_ips"].append(value[:80])
        elif key == "capability":
            name = _capability_name(value)
            if name and name not in current["capabilities"] and len(current["capabilities"]) < 8:
                current["capabilities"].append(name)
        elif key == "portid":
            kind, ident = _split_typed(value)
            current["port_type"] = kind
            current["port"] = ident[:160]
        elif key == "portdescr":
            current["port_descr"] = value[:300]
        elif key == "vlan" and len(current["vlans"]) < 16:
            current["vlans"].append(value[:120])
        elif key == "ttl" and not current["ttl"]:
            current["ttl"] = value[:20]
    return [_public_neighbor(item) for item in neighbors if item["iface"]]


def _new_neighbor(line: str) -> dict:
    match = _LLDP_INTERFACE.match(line)
    if match:
        iface = match.group("iface").strip()
        via = match.group("via").strip()
        age = match.group("age").strip()
    else:
        iface = line.split(":", 1)[1].split(",", 1)[0].strip()
        via = ""
        age = ""
    return {
        "iface": iface[:64],
        "via": via[:20],
        "age": age[:40],
        "sys_name": "",
        "sys_descr": "",
        "chassis_type": "",
        "chassis_id": "",
        "mgmt_ips": [],
        "capabilities": [],
        "port_type": "",
        "port": "",
        "port_descr": "",
        "vlans": [],
        "ttl": "",
    }


def _split_typed(value: str) -> tuple[str, str]:
    parts = value.split(None, 1)
    if len(parts) == 2 and parts[0].lower() in _LLDP_TYPED:
        return parts[0].lower(), parts[1].strip()
    return "", value


def _capability_name(value: str) -> str:
    if "," not in value:
        return ""
    name, flag = value.rsplit(",", 1)
    if flag.strip().lower() not in _LLDP_ON:
        return ""
    return name.strip()[:40]


def _public_neighbor(item: dict) -> dict:
    descr = item["port_descr"]
    if descr and descr == item["port"]:
        descr = ""
    return {
        "iface": item["iface"],
        "via": item["via"] or "LLDP",
        "age": item["age"],
        "sys_name": item["sys_name"],
        "sys_descr": item["sys_descr"],
        "chassis_type": item["chassis_type"],
        "chassis_id": item["chassis_id"],
        "mgmt_ips": item["mgmt_ips"],
        "capabilities": item["capabilities"],
        "port_type": item["port_type"],
        "port": item["port"],
        "port_descr": descr,
        "vlans": [_tidy_vlan(vlan) for vlan in item["vlans"]],
    }


def _tidy_vlan(value: str) -> str:
    parts = [part.strip() for part in value.split(",") if part.strip()]
    if not parts:
        return value[:120]
    vid = parts[0]
    name = ""
    pvid = False
    for part in parts[1:]:
        if ":" not in part:
            continue
        key, raw = part.split(":", 1)
        key = key.strip().lower()
        raw = raw.strip()
        if key == "name" and raw:
            name = raw
        elif key == "pvid" and raw.lower() in _LLDP_ON:
            pvid = True
    extra = []
    if name:
        extra.append(name)
    if pvid:
        extra.append("pvid")
    if not extra:
        return vid[:120]
    return "%s (%s)" % (vid, ", ".join(extra))[:120]


_VD_GOOD = {"functional", "optimal", "ok", "online", "normal", "healthy"}
_SMART_OK = {"ok", "passed", "pass"}
_SMART_ATTR = re.compile(
    r"^\s*([0-9A-Fa-f]{2})\s+(.*?)\s+(\d+)\s+(\d+)\s+(\d+)\s+([0-9A-Fa-f]{1,16})\s*$"
)
_SMART_STATUS = re.compile(r"SMART STATUS RETURN:\s*([A-Za-z]+)", re.IGNORECASE)
_NVME_DEVICE = re.compile(r"^(/dev/\S+)")


def save_marvell(conn, env_id: UUID, node_id: UUID, item: dict) -> None:
    parsed = parse_marvell(item)
    if not parsed.get("controllers"):
        return
    with conn.cursor() as cur:
        cur.execute("SELECT body FROM host_boot WHERE node_id = %s", (node_id,))
        previous = cur.fetchone()
        cur.execute(
            """
            INSERT INTO host_boot (node_id, collected_at, body)
            VALUES (%s, now(), %s)
            ON CONFLICT (node_id) DO UPDATE SET
                collected_at = now(), body = EXCLUDED.body
            """,
            (node_id, Json(parsed)),
        )
    old = previous["body"] if previous and isinstance(previous["body"], dict) else {}
    _alert_boot(conn, env_id, node_id, old, parsed)


def parse_marvell(item: dict) -> dict:
    """Normalize mvcli and mnv_cli output into controllers, virtual disks, and members."""
    controllers = []
    raw_items = item.get("controllers") if isinstance(item, dict) else None
    if not isinstance(raw_items, list):
        return {"controllers": []}
    for raw in raw_items[:4]:
        if not isinstance(raw, dict):
            continue
        parsed = _parse_controller(raw)
        if parsed:
            controllers.append(parsed)
    return {"controllers": controllers}


def _parse_controller(raw: dict) -> dict | None:
    tool = str(raw.get("tool") or "").strip().lower()
    if tool not in ("mvcli", "mnv_cli"):
        return None
    hba = str(raw.get("hba") or "")
    vd_text = str(raw.get("vd") or "")
    hba_rows = _colon_records(hba, ())
    hba_row = hba_rows[0] if hba_rows else {}
    virtual_disks = [_public_vd(row) for row in _colon_records(vd_text, ("id", "vd id"))]
    virtual_disks = [row for row in virtual_disks if row.get("id") or row.get("status") or row.get("raid")]
    disks = []
    for entry in (raw.get("disks") or [])[:4]:
        if not isinstance(entry, dict):
            continue
        disk = _parse_member(entry, tool)
        if disk:
            disks.append(disk)
    if not hba_row and not virtual_disks and not disks:
        return None
    pieces = [hba, vd_text, str(raw.get("pd") or ""), str(raw.get("blk") or ""), str(raw.get("devmap") or ""), str(raw.get("nvme") or ""), str(raw.get("pci") or "")]
    for entry in (raw.get("disks") or [])[:4]:
        if isinstance(entry, dict):
            pieces.append(str(entry.get("info") or ""))
            pieces.append(str(entry.get("smart") or ""))
    raw_text = "\n\n".join(part.strip() for part in pieces if part and part.strip())[:40000]
    return {
        "tool": tool,
        "label": "Marvell NVMe" if tool == "mnv_cli" else "Marvell SATA",
        "pci": str(raw.get("pci") or "").strip()[:2000],
        "controller": _public_hba(hba_row),
        "virtual_disks": virtual_disks,
        "disks": disks,
        "nvme": _parse_nvme_list(str(raw.get("nvme") or "")),
        "devices": _os_devices(str(raw.get("devmap") or ""), str(raw.get("blk") or "")),
        "raw": raw_text,
    }


def _colon_records(text: str, id_keys: tuple) -> list[dict]:
    records = []
    current: dict = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = re.sub(r"\s+", " ", key.strip()).lower()
        value = re.split(r"\s+<[=-]", value.strip())[0].strip()
        if not key or key.startswith("total #") or not value:
            continue
        if key in id_keys and key in current:
            records.append(current)
            current = {}
        current[key] = value[:300]
    if current:
        records.append(current)
    return records


def _pick(row: dict, *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if value:
            return str(value)
    return ""


def _public_hba(row: dict) -> dict:
    speed = _pick(row, "current pcie speed")
    link = _pick(row, "current pcie link")
    pcie = ""
    if speed and link:
        pcie = "%s x%s" % (speed, link)
    elif speed:
        pcie = speed
    health = []
    for key, value in row.items():
        if not key.endswith("health"):
            continue
        health.append({
            "name": key.title()[:80],
            "value": value[:80],
            "ok": value.strip().lower() in ("healthy", "ok", "good"),
        })
    return {
        "product": _pick(row, "product"),
        "sub_product": _pick(row, "sub product"),
        "firmware": _pick(row, "firmware version", "firmware"),
        "bios": _pick(row, "bios version", "bios"),
        "raid": _pick(row, "supported raid mode", "raid mode"),
        "ports": _pick(row, "# of ports", "ports"),
        "pcie": pcie,
        "health": health[:8],
    }


def _public_vd(row: dict) -> dict:
    running = _pick(row, "running os").lower()
    return {
        "id": _pick(row, "id", "vd id"),
        "name": _pick(row, "name"),
        "status": _pick(row, "status"),
        "raid": _pick(row, "raid mode"),
        "size": _pick(row, "size"),
        "members": _pick(row, "pd raid setup", "pds"),
        "stripe": _pick(row, "stripe size", "stripe block size"),
        "bga_status": _pick(row, "bga status"),
        "progress": _pick(row, "bga progress"),
        "boot": running in ("yes", "true"),
    }


def _parse_member(entry: dict, tool: str) -> dict | None:
    disk_id = str(entry.get("id") or "").strip()
    info = _colon_records(str(entry.get("info") or ""), ("pd id",))
    info_row = info[0] if info else {}
    if not disk_id:
        disk_id = _pick(info_row, "pd id")
    smart_text = str(entry.get("smart") or "")
    if not disk_id and not info_row and not smart_text.strip():
        return None
    nvme = _parse_nvme_smart(smart_text) if tool == "mnv_cli" or "critical warning" in smart_text.lower() else None
    status_match = _SMART_STATUS.search(smart_text)
    return {
        "id": disk_id or "?",
        "model": _pick(info_row, "model"),
        "serial": _pick(info_row, "serial"),
        "firmware": _pick(info_row, "firmware version", "firmware"),
        "size": _pick(info_row, "size"),
        "speed": _pick(info_row, "current speed"),
        "kind": _pick(info_row, "ssd type", "type"),
        "smart_status": (status_match.group(1) if status_match else ""),
        "attributes": [] if nvme else _parse_smart_attrs(smart_text),
        "nvme": nvme,
    }


def _parse_smart_attrs(text: str) -> list[dict]:
    rows = []
    for line in (text or "").splitlines():
        match = _SMART_ATTR.match(line)
        if not match:
            continue
        raw_hex = match.group(6).lower()
        try:
            raw = int(raw_hex, 16)
        except ValueError:
            raw = None
        attr_id = match.group(1).lower()
        rows.append({
            "id": attr_id,
            "name": re.sub(r"\s+", " ", match.group(2)).strip()[:80],
            "current": int(match.group(3)),
            "worst": int(match.group(4)),
            "threshold": int(match.group(5)),
            "raw": raw,
            "display": _raw_display(attr_id, raw, raw_hex),
        })
        if len(rows) >= 40:
            break
    return rows


def _raw_display(attr_id: str, raw: int | None, raw_hex: str) -> str:
    if attr_id in ("c2", "be") and raw is not None:
        return "%d °C" % (raw & 0xFF)
    if raw is None:
        return raw_hex
    if raw > 10**9:
        return "0x" + (raw_hex.lstrip("0") or "0")
    return str(raw)


def _parse_nvme_smart(text: str) -> dict | None:
    if "critical warning" not in (text or "").lower():
        return None
    fields = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = re.sub(r"\s+", " ", key.strip()).lower()
        value = re.split(r"\s+<[=-]", value.strip())[0].strip()
        if key:
            fields[key] = value
    spare = _percent(fields.get("available spare"))
    threshold = _percent(fields.get("available spare threshold"))
    return {
        "critical_warning": _first_int(fields.get("critical warning")),
        "temperature_c": _first_int(fields.get("composite temperature")),
        "available_spare": spare,
        "spare_threshold": threshold,
        "percentage_used": _percent(fields.get("percentage used")),
        "media_errors": _first_int(fields.get("media and data integrity errors")),
        "error_log_entries": _first_int(fields.get("num err log entries")),
        "power_on_hours": _first_int(fields.get("power on hours")),
        "power_cycles": _first_int(fields.get("power cycles")),
        "unsafe_shutdowns": _first_int(fields.get("unsafe shutdowns")),
        "data_read": _amount(fields.get("data units read")),
        "data_written": _amount(fields.get("data units written")),
        "warning_temp_time": _first_int(fields.get("warning composite temperature time")),
        "critical_temp_time": _first_int(fields.get("critical composite temperature time")),
        "endurance_warning": _first_int(fields.get("endurance group critical warning summary")),
    }


def _first_int(text: str | None) -> int | None:
    if not text:
        return None
    hex_match = re.search(r"0x([0-9a-fA-F]+)", text)
    if hex_match:
        return int(hex_match.group(1), 16)
    match = re.search(r"\d+", text.replace(",", ""))
    if not match:
        return None
    return int(match.group(0))


def _percent(text: str | None) -> int | None:
    if not text:
        return None
    match = re.search(r"(\d+(?:\.\d+)?)\s*%", text)
    if not match:
        return _first_int(text)
    value = float(match.group(1))
    return int(value) if value.is_integer() else int(value)


def _amount(text: str | None) -> str:
    if not text:
        return ""
    match = re.search(r"\(([^)]+)\)", text)
    if match:
        return match.group(1).strip()[:80]
    return text[:80]


def _parse_nvme_list(text: str) -> list[dict]:
    rows = []
    for line in (text or "").splitlines():
        match = _NVME_DEVICE.match(line.strip())
        if not match:
            continue
        parts = line.split()
        rows.append({
            "device": parts[0],
            "serial": parts[1] if len(parts) > 1 else "",
            "firmware": parts[-1] if len(parts) > 3 else "",
            "line": line.strip()[:240],
        })
        if len(rows) >= 8:
            break
    return rows


def _os_devices(*chunks: str) -> list[str]:
    found = []
    for chunk in chunks:
        for match in re.finditer(r"/dev/[A-Za-z0-9/_-]+", chunk or ""):
            name = match.group(0)
            if name not in found:
                found.append(name)
    return found[:8]


def _alert_boot(conn, env_id: UUID, node_id: UUID, previous: dict, parsed: dict) -> None:
    old = {}
    for ctrl in previous.get("controllers") or []:
        if isinstance(ctrl, dict) and ctrl.get("tool"):
            old[ctrl["tool"]] = ctrl
    for ctrl in parsed.get("controllers") or []:
        tool = ctrl.get("tool") or ""
        _alert_controller(conn, env_id, node_id, tool, old.get(tool), ctrl)


def _alert_controller(conn, env_id, node_id, tool, previous, ctrl) -> None:
    for vd in ctrl.get("virtual_disks") or []:
        status = str(vd.get("status") or "").strip()
        key = "vd:%s:%s" % (tool, vd.get("id") or vd.get("name") or "0")
        label = vd.get("name") or ("VD %s" % (vd.get("id") or "0"))
        if not enabled("boot.vd"):
            continue
        if status and status.lower() not in _VD_GOOD:
            signal_down(
                conn, env_id, node_id, "boot", key,
                "Boot %s is %s" % (label, status),
                "%s reports %s%s" % (ctrl.get("label") or "Boot controller", status, _progress_note(vd)),
                1,
            )
        elif status:
            signal_up(conn, node_id, "boot", key, "%s is %s" % (label, status))
    seen = _previous_disks(previous)
    for disk in ctrl.get("disks") or []:
        _alert_member(conn, env_id, node_id, tool, disk, seen.get(str(disk.get("id"))))


def _progress_note(vd: dict) -> str:
    progress = vd.get("progress") or ""
    if not progress:
        return ""
    return " (%s)" % progress


def _previous_disks(ctrl) -> dict:
    found = {}
    if not isinstance(ctrl, dict):
        return found
    for disk in ctrl.get("disks") or []:
        if isinstance(disk, dict):
            found[str(disk.get("id"))] = disk
    return found


def _alert_member(conn, env_id, node_id, tool, disk: dict, previous) -> None:
    disk_id = disk.get("id") or "?"
    name = disk.get("model") or ("disk %s" % disk_id)
    status = str(disk.get("smart_status") or "").strip()
    status_key = "smart:%s:%s" % (tool, disk_id)
    if enabled("boot.smart_status") and status and status.strip(" .").lower() not in _SMART_OK:
        signal_down(
            conn, env_id, node_id, "boot", status_key,
            "Boot disk %s SMART is %s" % (disk_id, status),
            "%s reports SMART status %s" % (name, status),
            1,
        )
    elif enabled("boot.smart_status") and status:
        signal_up(conn, node_id, "boot", status_key, "%s SMART status is %s" % (name, status))
    nvme = disk.get("nvme") if isinstance(disk.get("nvme"), dict) else None
    if nvme:
        _alert_nvme(conn, env_id, node_id, tool, disk_id, name, nvme)
        return
    old_raw = {}
    if isinstance(previous, dict):
        for attr in previous.get("attributes") or []:
            if isinstance(attr, dict) and attr.get("raw") is not None:
                old_raw[str(attr.get("id"))] = attr.get("raw")
    for attr in disk.get("attributes") or []:
        attr_id = str(attr.get("id") or "")
        raw = attr.get("raw")
        label = attr.get("name") or attr_id
        if attr_id in _SATA_PRESENT and isinstance(raw, int) and enabled("boot.sata_present"):
            raw_key = "attr:%s:%s:%s" % (tool, disk_id, attr_id)
            if raw > number("boot.sata_present", "threshold"):
                signal_down(
                    conn, env_id, node_id, "boot", raw_key,
                    "Boot disk %s %s" % (disk_id, label),
                    "%s is %s" % (label, raw),
                    raw,
                )
            else:
                signal_up(conn, node_id, "boot", raw_key, "%s is 0" % label)
        elif previous is not None and attr_id in _SATA_GROW and raw is not None and attr_id in old_raw:
            try:
                before = int(old_raw[attr_id])
                current = int(raw)
            except (TypeError, ValueError):
                before = current = 0
            if enabled("boot.sata_crc") and current > before and (current - before) >= number("boot.sata_crc", "min_increase"):
                signal_down(
                    conn, env_id, node_id, "boot",
                    "attr:%s:%s:%s" % (tool, disk_id, attr_id),
                    "Boot disk %s %s increased" % (disk_id, label),
                    "%s went from %s to %s" % (label, before, current),
                    current,
                )
        if not enabled("boot.sata_health") or not _sata_health(attr_id, label):
            continue
        threshold = attr.get("threshold") or 0
        current_norm = attr.get("current")
        thresh_key = "thresh:%s:%s:%s" % (tool, disk_id, attr_id)
        limit = int(threshold) + number("boot.sata_health", "margin")
        if threshold and current_norm is not None and current_norm <= limit:
            signal_down(
                conn, env_id, node_id, "boot", thresh_key,
                "Boot disk %s %s reached its threshold" % (disk_id, label),
                "%s current %s, threshold %s" % (label, current_norm, threshold),
                int(threshold) - int(current_norm) + 1,
            )
        elif threshold and current_norm is not None:
            signal_up(conn, node_id, "boot", thresh_key, "%s current %s is above threshold %s" % (label, current_norm, threshold))


# Media and spare attributes. A raw value above zero is already a failed sector
# or a grown defect. CRC is a link error and only alerts when it increases.
_SATA_PRESENT = {"05", "c5", "c6", "bb", "aa", "ac", "b8"}
_SATA_GROW = {"c7"}
_SATA_HEALTH = {"e8", "f5", "b3", "b4", "aa", "b8"}


def _sata_health(attr_id: str, name: str) -> bool:
    if attr_id in _SATA_HEALTH:
        return True
    text = (name or "").lower()
    return any(word in text for word in ("reserved", "spare", "life remaining", "end-to-end", "grown"))


def _alert_nvme(conn, env_id, node_id, tool, disk_id, name, nvme: dict) -> None:
    titles = {
        "warning": "Boot disk %s critical warning" % disk_id,
        "spare": "Boot disk %s spare is below threshold" % disk_id,
        "used": "Boot disk %s is worn out" % disk_id,
        "media": "Boot disk %s media errors" % disk_id,
        "errlog": "Boot disk %s error log entries" % disk_id,
        "error_count": "Boot disk %s NVMe error log" % disk_id,
        "endurance": "Boot disk %s endurance warning" % disk_id,
        "critical_temp": "Boot disk %s was over critical temperature" % disk_id,
    }
    open_keys = set()
    for suffix, value, detail in nvme_faults(nvme):
        open_keys.add(suffix)
        signal_down(
            conn, env_id, node_id, "boot", "nvme:%s:%s:%s" % (tool, disk_id, suffix),
            titles.get(suffix, "Boot disk %s %s" % (disk_id, suffix)),
            "%s: %s" % (name, detail),
            value,
        )
    for suffix, field in (
        ("warning", "critical_warning"),
        ("spare", "available_spare"),
        ("used", "percentage_used"),
        ("media", "media_errors"),
        ("errlog", "error_log_entries"),
        ("error_count", "error_count"),
        ("endurance", "endurance_warning"),
        ("critical_temp", "critical_temp_time"),
    ):
        if suffix in open_keys or nvme.get(field) is None or not enabled(_NVME_RULES[suffix]):
            continue
        if suffix == "spare" and nvme.get("spare_threshold") is None:
            continue
        signal_up(conn, node_id, "boot", "nvme:%s:%s:%s" % (tool, disk_id, suffix), "%s %s is clear" % (name, field))


def ints(value) -> dict:
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, item in list(value.items())[:80]:
        if ignored_nic_counter(str(key)):
            continue
        try:
            out[str(key)[:80]] = int(item)
        except (TypeError, ValueError):
            continue
    return out
