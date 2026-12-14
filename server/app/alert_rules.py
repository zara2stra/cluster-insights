"""Every alert Insights can raise.

Add a rule here before opening it with signal_down. The alerting page is this
list, and a saved row only overrides the default. A rule left out of this
file cannot be turned off or retuned.
"""

from __future__ import annotations

import threading
import time

_lock = threading.Lock()
_cache = {"at": 0.0, "stored": {}}
_TTL = 5.0


def _field(key, label, default, low, high, unit=""):
    return {
        "key": key,
        "label": label,
        "unit": unit,
        "default": default,
        "min": low,
        "max": high,
    }


def _above(rule_id, group, title, detail, counter, default=0):
    return {
        "id": rule_id,
        "group": group,
        "title": title,
        "detail": detail,
        "counter": counter,
        "mode": "above",
        "fields": [_field("threshold", "Alert when the count is above", default, 0, 10000000)],
    }


def _increase(rule_id, group, title, detail, counter, default=1):
    return {
        "id": rule_id,
        "group": group,
        "title": title,
        "detail": detail,
        "counter": counter,
        "mode": "increase",
        "fields": [_field("min_increase", "Alert when the count rises by at least", default, 1, 10000000)],
    }


def _toggle(rule_id, group, title, detail):
    return {"id": rule_id, "group": group, "title": title, "detail": detail, "fields": []}


GROUPS = (
    ("reachability", "Reachability", "Ping runs on the server. Turning the alert off still records replies for the reachability chart."),
    ("host", "Host status", "These change the live, late, disconnected, and down labels. They do not add a row on the Alerts page."),
    ("disks", "Disks", "smartctl attributes. A count above the threshold opens an alert on the first report. CRC errors and command timeouts wait until the count rises."),
    ("nvme", "NVMe", "The same rules cover nvme smart-log and a Marvell NVMe boot member. Critical warning is a bit field: 1 already means spare is below the drive's own limit."),
    ("network", "Network", "ethtool error counters. Flow Director misses are never an alert. The increase is since the previous collection."),
    ("ipmi", "IPMI", "Events already in the log the first time are stored without an alert."),
    ("boot", "Boot disks", "Marvell SATA and NVMe risers. NVMe members use the NVMe rules above."),
    ("collection", "How often to check", "Ping changes on the server immediately. The other intervals are sent to the agent on its next push. An agent older than 0.2.5 keeps the schedule it was installed with. SMART, NIC, IPMI, and LLDP are collected when a push is due and this interval has passed, so they cannot run more often than the push interval."),
)

RULES = (
    {
        "id": "ping.down",
        "group": "reachability",
        "title": "Host does not answer ping",
        "detail": "No reply from the host address opens an alert. A later reply clears it.",
        "fields": [_field("interval_seconds", "Check every", 600, 30, 86400, "seconds")],
    },
    {
        "id": "host.late",
        "group": "host",
        "title": "Late",
        "detail": "The agent has not pushed, and the host is not yet disconnected or down.",
        "fields": [_field("minutes", "Show late after", 45, 5, 1440, "minutes")],
    },
    {
        "id": "host.disconnected",
        "group": "host",
        "title": "Disconnected",
        "detail": "The machine still answers ping, but the agent has not pushed. An upgrade or a reinstall looks like this.",
        "fields": [_field("minutes", "Show disconnected after", 90, 5, 10080, "minutes")],
    },
    {
        "id": "host.down",
        "group": "host",
        "title": "Down",
        "detail": "The agent has not pushed and the last pings did not answer.",
        "fields": [_field("minutes", "Show down after", 180, 5, 10080, "minutes")],
    },
    _above("smart.reallocated", "disks", "Reallocated sectors", "smartctl Reallocated_Sector_Ct. Sectors the disk has already remapped.", "Reallocated_Sector_Ct"),
    _above("smart.pending", "disks", "Pending sectors", "smartctl Current_Pending_Sector. Sectors waiting to be remapped or retired.", "Current_Pending_Sector"),
    _above("smart.offline", "disks", "Offline uncorrectable", "smartctl Offline_Uncorrectable.", "Offline_Uncorrectable"),
    _above("smart.reported", "disks", "Reported uncorrectable", "smartctl Reported_Uncorrect.", "Reported_Uncorrect"),
    _above("smart.end_to_end", "disks", "End-to-end errors", "smartctl End-to-End_Error.", "End-to-End_Error"),
    _above("smart.spin_retry", "disks", "Spin retries", "smartctl Spin_Retry_Count.", "Spin_Retry_Count"),
    _above("smart.reallocated_event", "disks", "Reallocated events", "smartctl Reallocated_Event_Count.", "Reallocated_Event_Count"),
    _above("smart.uncorrectable", "disks", "Uncorrectable errors", "smartctl Uncorrectable_Error_Cnt.", "Uncorrectable_Error_Cnt"),
    _above("smart.media_errors", "disks", "Media errors", "smartctl media_errors, when that counter is present.", "media_errors"),
    _above("smart.error_log", "disks", "Error log entries", "smartctl error_log_entries, when that counter is present.", "error_log_entries"),
    _above("smart.critical_warning", "disks", "Critical warning", "smartctl critical_warning, when that counter is present.", "critical_warning"),
    _above("smart.later_bad_block", "disks", "Grown bad blocks", "SATADOM Later_Bad_Block. Factory defects in Total_Bad_Block_Count are not an alert.", "Later_Bad_Block"),
    _above("smart.program_fail", "disks", "Program failures", "smartctl Program_Fail_Count.", "Program_Fail_Count"),
    _above("smart.erase_fail", "disks", "Erase failures", "smartctl Erase_Fail_Count.", "Erase_Fail_Count"),
    _above("smart.bad_cluster", "disks", "Bad clusters", "smartctl Bad_Cluster_Table_Count.", "Bad_Cluster_Table_Count"),
    _above("smart.phy", "disks", "SATA PHY errors", "smartctl SATA_PHY_Error_Count.", "SATA_PHY_Error_Count"),
    {
        "id": "smart.wear",
        "group": "disks",
        "title": "Wear",
        "detail": "Media_Wearout_Indicator is the percent of life remaining. 100 is a new disk. Spare-remaining raw 0 is not an alert while the normalized value is still 100.",
        "counter": "Media_Wearout_Indicator",
        "mode": "wear",
        "fields": [_field("remaining", "Alert when life remaining is at or below", 10, 0, 100, "%")],
    },
    _increase("smart.crc", "disks", "CRC errors", "smartctl UDMA_CRC_Error_Count. A link error, so the first report does not alert.", "UDMA_CRC_Error_Count"),
    _increase("smart.timeout", "disks", "Command timeouts", "smartctl Command_Timeout. The first report does not alert.", "Command_Timeout"),
    _above("nvme.warning", "nvme", "Critical warning", "Alert when the critical warning value is above this. 0 alerts on any warning bit.", "", 0),
    _toggle("nvme.spare", "nvme", "Spare below the drive threshold", "Available spare compared with the drive's own spare threshold."),
    _above("nvme.used", "nvme", "Percentage used", "Wear of an NVMe disk. Alert when percentage used is above this.", "", 90),
    _above("nvme.media", "nvme", "Media errors", "NVMe media errors.", "", 0),
    _above("nvme.errlog", "nvme", "Error log entries", "NVMe num_err_log_entries.", "", 0),
    _above("nvme.error_count", "nvme", "Error log count", "The highest error_count from nvme error-log.", "", 0),
    _above("nvme.endurance", "nvme", "Endurance warning", "Endurance group critical warning.", "", 0),
    _above("nvme.critical_temp", "nvme", "Critical temperature time", "Minutes the disk has spent over its critical temperature. Warning temperature time does not alert.", "", 0),
    _increase("nic.crc", "network", "CRC and frame errors", "Counters whose name contains crc, fcs, align, symbol, or frame.", ""),
    _increase("nic.drop", "network", "Drops", "Counters whose name contains drop, discard, or miss.", "", 100),
    _increase("nic.other", "network", "Other NIC errors", "Any other ethtool error counter that increased.", ""),
    _toggle("ipmi.new", "ipmi", "New IPMI event", "An event that appears after the first collection."),
    _toggle("boot.vd", "boot", "Virtual disk not healthy", "Status other than functional, optimal, ok, online, normal, or healthy. Degraded and rebuilding are included."),
    _toggle("boot.smart_status", "boot", "Member SMART status", "A boot member whose SMART status is not ok or passed."),
    _above("boot.sata_present", "boot", "Boot disk grown defects", "SATA attributes 05, C5, C6, BB, AA, AC, and B8. The raw value is a defect count.", ""),
    _increase("boot.sata_crc", "boot", "Boot disk CRC", "SATA attribute C7. A link error, so the first report does not alert.", ""),
    {
        "id": "boot.sata_health",
        "group": "boot",
        "title": "Boot disk attribute threshold",
        "detail": "Normalized value at or below the disk's own threshold for spare, life, and end-to-end attributes. The extra points alert earlier than the disk does.",
        "fields": [_field("margin", "Extra points above the disk threshold", 0, 0, 100, "points")],
    },
    {
        "id": "collect.sample",
        "group": "collection",
        "title": "Sample interval",
        "detail": "How often the agent reads CPU, memory, load, disks, and NICs.",
        "fields": [_field("interval_seconds", "Sample every", 60, 10, 3600, "seconds")],
    },
    {
        "id": "collect.push",
        "group": "collection",
        "title": "Push interval",
        "detail": "How often the agent sends what it has collected.",
        "fields": [_field("interval_seconds", "Push every", 1800, 30, 86400, "seconds")],
    },
    {
        "id": "collect.smart",
        "group": "collection",
        "title": "SMART and boot disks",
        "detail": "smartctl, nvme smart-log, and the Marvell boot riser.",
        "fields": [_field("interval_seconds", "Collect every", 3600, 300, 604800, "seconds")],
    },
    {
        "id": "collect.nic",
        "group": "collection",
        "title": "NIC counters and IPMI",
        "detail": "ethtool -S and ipmitool sel list.",
        "fields": [_field("interval_seconds", "Collect every", 1800, 60, 86400, "seconds")],
    },
    {
        "id": "collect.lldp",
        "group": "collection",
        "title": "LLDP",
        "detail": "lldpctl. This does not open an alert.",
        "fields": [_field("interval_seconds", "Collect every", 86400, 3600, 604800, "seconds")],
    },
)

BY_ID = {rule["id"]: rule for rule in RULES}
ABOVE = {rule["counter"]: rule["id"] for rule in RULES if rule.get("mode") == "above" and rule.get("counter")}
INCREASE = {rule["counter"]: rule["id"] for rule in RULES if rule.get("mode") == "increase" and rule.get("counter")}


def _clamp(value, low, high, default):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    if number < low:
        return low
    if number > high:
        return high
    return number


def _stored_map(rows) -> dict:
    found = {}
    for row in rows or []:
        values = row.get("values")
        if isinstance(values, str):
            values = {}
        if not isinstance(values, dict):
            values = {}
        found[row["rule_id"]] = {"enabled": bool(row.get("enabled", True)), "values": values}
    return found


def merge(stored=None) -> list:
    """Rules with defaults replaced by saved values."""
    saved = stored or {}
    groups = []
    for group_id, title, note in GROUPS:
        rules = []
        for rule in RULES:
            if rule["group"] != group_id:
                continue
            override = saved.get(rule["id"]) or {}
            values = override.get("values") or {}
            fields = []
            for field in rule["fields"]:
                raw = values.get(field["key"], field["default"])
                fields.append(dict(field, value=_clamp(raw, field["min"], field["max"], field["default"])))
            rules.append({
                "id": rule["id"],
                "title": rule["title"],
                "detail": rule["detail"],
                "enabled": bool(override.get("enabled", True)) if override else True,
                "fields": fields,
            })
        groups.append({"id": group_id, "title": title, "note": note, "rules": rules})
    return groups


def refresh_rules(force: bool = False) -> None:
    now = time.monotonic()
    with _lock:
        if not force and now - _cache["at"] < _TTL:
            return
    from .db import fetchall

    try:
        rows = fetchall("SELECT rule_id, enabled, values FROM alert_settings")
    except Exception:
        rows = []
    stored = _stored_map(rows)
    with _lock:
        _cache["stored"] = stored
        _cache["at"] = time.monotonic()


def invalidate() -> None:
    with _lock:
        _cache["at"] = 0.0


def _saved(rule_id: str) -> dict:
    refresh_rules()
    with _lock:
        return _cache["stored"].get(rule_id) or {}


def enabled(rule_id: str) -> bool:
    if rule_id not in BY_ID:
        return True
    saved = _saved(rule_id)
    if not saved:
        return True
    return bool(saved.get("enabled", True))


def number(rule_id: str, key: str) -> int:
    rule = BY_ID[rule_id]
    field = next(item for item in rule["fields"] if item["key"] == key)
    saved = _saved(rule_id).get("values") or {}
    return _clamp(saved.get(key, field["default"]), field["min"], field["max"], field["default"])


def catalog() -> list:
    refresh_rules()
    with _lock:
        stored = dict(_cache["stored"])
    return merge(stored)


def save_rules(updates) -> None:
    from psycopg.types.json import Json

    from .db import tx

    if not isinstance(updates, list) or not updates:
        raise ValueError("no rules")
    rows = []
    for item in updates:
        if not isinstance(item, dict):
            continue
        rule = BY_ID.get(str(item.get("id") or ""))
        if not rule:
            continue
        incoming = item.get("values") if isinstance(item.get("values"), dict) else {}
        values = {}
        for field in rule["fields"]:
            values[field["key"]] = _clamp(
                incoming.get(field["key"], field["default"]),
                field["min"],
                field["max"],
                field["default"],
            )
        rows.append((rule["id"], bool(item.get("enabled", True)), Json(values)))
    if not rows:
        raise ValueError("no rules")
    with tx() as conn:
        with conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO alert_settings (rule_id, enabled, values, updated_at)
                VALUES (%s, %s, %s, now())
                ON CONFLICT (rule_id) DO UPDATE SET
                    enabled = EXCLUDED.enabled,
                    values = EXCLUDED.values,
                    updated_at = now()
                """,
                rows,
            )
    invalidate()


def reset_rules() -> None:
    from .db import commit

    commit("DELETE FROM alert_settings")
    invalidate()


def agent_schedule() -> dict:
    """Intervals the agent can apply on its next push."""
    return {
        "interval_seconds": number("collect.sample", "interval_seconds"),
        "push_interval_seconds": number("collect.push", "interval_seconds"),
        "smart_seconds": number("collect.smart", "interval_seconds"),
        "nic_seconds": number("collect.nic", "interval_seconds"),
        "lldp_seconds": number("collect.lldp", "interval_seconds"),
    }
