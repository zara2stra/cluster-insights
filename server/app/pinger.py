"""Ping each monitored host from the Insights server every 10 minutes."""

from __future__ import annotations

import asyncio
import logging
import re
import subprocess

from .alert_rules import enabled, number, refresh_rules
from .alerts import signal_down, signal_up
from .db import fetchall, tx

log = logging.getLogger("insights.ping")

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
INTERVAL = 600


async def ping_loop(stop: asyncio.Event) -> None:
    await asyncio.sleep(8)
    while not stop.is_set():
        try:
            await asyncio.to_thread(ping_round)
        except Exception:
            log.exception("ping round failed")
        try:
            refresh_rules()
            await asyncio.wait_for(stop.wait(), number("ping.down", "interval_seconds"))
        except asyncio.TimeoutError:
            pass


def ping_round() -> None:
    refresh_rules()
    rows = fetchall(
        """
        SELECT n.id, n.hostname, n.primary_ip, n.environment_id
        FROM nodes n
        WHERE n.removed_at IS NULL AND n.primary_ip IS NOT NULL AND n.primary_ip <> ''
        ORDER BY n.hostname
        """
    )
    for row in rows:
        ip = str(row["primary_ip"] or "")
        if not IP_RE.match(ip):
            continue
        try:
            ok, rtt = ping_ip(ip)
        except FileNotFoundError:
            log.warning("ping is not installed; host reachability checks are skipped")
            return
        with tx() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO ping_results (ts, node_id, ok, rtt_ms)
                    VALUES (now(), %s, %s, %s)
                    """,
                    (row["id"], ok, rtt),
                )
            if not enabled("ping.down"):
                log.info("ping %s %s %s", row["hostname"], "ok" if ok else "down", rtt)
                continue
            if ok:
                signal_up(
                    conn,
                    row["id"],
                    "ping",
                    "down",
                    "Reachable again at %s (%s ms)." % (ip, rtt if rtt is not None else "—"),
                )
            else:
                signal_down(
                    conn,
                    row["environment_id"],
                    row["id"],
                    "ping",
                    "down",
                    "%s does not answer ping" % row["hostname"],
                    "No reply from %s." % ip,
                )
        log.info("ping %s %s %s", row["hostname"], "ok" if ok else "down", rtt)


def ping_ip(ip: str):
    try:
        proc = subprocess.run(
            ["ping", "-n", "-c", "2", "-W", "2", ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("ping %s failed to run: %s", ip, exc)
        return False, None
    if proc.returncode != 0:
        return False, None
    rtt = None
    for line in (proc.stdout or "").splitlines():
        if "min/avg/max" in line and "=" in line:
            try:
                rtt = round(float(line.split("=", 1)[1].split("/")[1]), 2)
            except (IndexError, ValueError):
                rtt = None
    return True, rtt
