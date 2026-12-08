"""Open, refresh, and acknowledge alerts."""

from __future__ import annotations

from uuid import UUID


def signal_down(conn, env_id: UUID, node_id: UUID, kind: str, key: str, title: str, detail: str, value=None) -> None:
    """Record a problem. A new incident, or a counter past the acknowledged value, is open again."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, status, active, acked_value
            FROM alerts
            WHERE node_id = %s AND kind = %s AND alert_key = %s
            """,
            (node_id, kind, key),
        )
        row = cur.fetchone()
        if not row:
            cur.execute(
                """
                INSERT INTO alerts (
                    environment_id, node_id, kind, alert_key, title, detail, last_value
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (env_id, node_id, kind, key, title[:300], detail[:2000], value),
            )
            return
        grew = (
            value is not None
            and row["acked_value"] is not None
            and value > row["acked_value"]
            and row["status"] == "acknowledged"
        )
        new_incident = not row["active"]
        if new_incident or grew:
            cur.execute(
                """
                UPDATE alerts
                SET status = 'open', active = TRUE, title = %s, detail = %s,
                    last_value = %s, opened_at = now(), acked_at = NULL,
                    updated_at = now()
                WHERE id = %s
                """,
                (title[:300], detail[:2000], value, row["id"]),
            )
            return
        cur.execute(
            """
            UPDATE alerts
            SET active = TRUE, title = %s, detail = %s, last_value = COALESCE(%s, last_value),
                updated_at = now()
            WHERE id = %s
            """,
            (title[:300], detail[:2000], value, row["id"]),
        )


def signal_up(conn, node_id: UUID, kind: str, key: str, detail: str) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE alerts
            SET active = FALSE, detail = %s, updated_at = now()
            WHERE node_id = %s AND kind = %s AND alert_key = %s AND active = TRUE
            """,
            (detail[:2000], node_id, kind, key),
        )
