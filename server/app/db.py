"""Database pool, schema bootstrap, and small query helpers."""

from __future__ import annotations

import logging
import os
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

log = logging.getLogger("insights.db")

DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgresql://insights:insights@insights-db:5432/insights"
)
SCHEMA_PATH = Path(__file__).with_name("schema.sql")

HYPERTABLES = (
    ("metric_load", "node_id"),
    ("metric_mem", "node_id"),
    ("metric_cpu", "node_id, cpu"),
    ("metric_disk", "node_id, device"),
    ("metric_net", "node_id, iface"),
    ("ping_results", "node_id"),
)

pool: ConnectionPool | None = None


def init_db() -> None:
    global pool
    last_error: Exception | None = None
    for attempt in range(90):
        try:
            with psycopg.connect(DATABASE_URL, connect_timeout=3) as conn:
                conn.execute("SELECT 1")
            break
        except Exception as exc:
            last_error = exc
            if attempt in (0, 10, 30):
                log.info("waiting for database: %s", exc)
            time.sleep(2)
    else:
        raise SystemExit("database not ready: %s" % last_error)

    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        apply_schema(conn)
        enable_compression(conn)

    pool = ConnectionPool(
        DATABASE_URL,
        min_size=1,
        max_size=8,
        kwargs={"row_factory": dict_row},
    )
    log.info("database ready")


def sql_statements(sql: str) -> list[str]:
    lines = []
    for line in sql.splitlines():
        if line.strip().startswith("--"):
            continue
        lines.append(line)
    parts = []
    for chunk in "\n".join(lines).split(";"):
        text = chunk.strip()
        if text:
            parts.append(text)
    return parts


def apply_schema(conn: psycopg.Connection) -> None:
    sql = SCHEMA_PATH.read_text()
    with conn.cursor() as cur:
        for statement in sql_statements(sql):
            cur.execute(statement)
            if cur.description:
                cur.fetchall()
    log.info("schema applied")


def enable_compression(conn: psycopg.Connection) -> None:
    for table, segmentby in HYPERTABLES:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "ALTER TABLE %s SET ("
                    "timescaledb.compress, "
                    "timescaledb.compress_segmentby = '%s', "
                    "timescaledb.compress_orderby = 'ts DESC')"
                    % (table, segmentby)
                )
            log.info("compression enabled on %s", table)
        except Exception as exc:
            conn.rollback()
            log.info("compression already set or unavailable for %s: %s", table, exc)
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT add_compression_policy('%s', INTERVAL '7 days', if_not_exists => TRUE)"
                    % table
                )
                cur.fetchall()
        except Exception as exc:
            conn.rollback()
            log.info("compression policy for %s: %s", table, exc)


def close_db() -> None:
    if pool is not None:
        pool.close()


@contextmanager
def tx():
    if pool is None:
        raise RuntimeError("database is not ready")
    with pool.connection() as conn:
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def fetchall(sql: str, params: tuple = ()):
    if pool is None:
        raise RuntimeError("database is not ready")
    with pool.connection() as conn:
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                return cur.fetchall()
        finally:
            conn.rollback()


def fetchone(sql: str, params: tuple = ()):
    rows = fetchall(sql, params)
    return rows[0] if rows else None


def commit(sql: str, params: tuple = ()):
    if pool is None:
        raise RuntimeError("database is not ready")
    with pool.connection() as conn:
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                row = cur.fetchone() if cur.description else None
            conn.commit()
            return row
        except Exception:
            conn.rollback()
            raise


def clean(value):
    if isinstance(value, dict):
        return {key: clean(item) for key, item in value.items()}
    if isinstance(value, list):
        return [clean(item) for item in value]
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Decimal):
        return float(value)
    return value
