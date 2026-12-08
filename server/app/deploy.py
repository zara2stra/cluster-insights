"""Install the Insights agent over SSH.

This follows deploy/deploy-agent.sh: copy the agent over the SSH shell (these
hosts have no SFTP), install it as root, clear a previous removal, and push
once. The password is used for that connection and is not stored.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
import time
from pathlib import Path

log = logging.getLogger("insights.deploy")

BUNDLE = Path(os.environ.get("INSIGHTS_BUNDLE", "/opt/insights"))
AGENT_FILES = (
    (BUNDLE / "agent" / "insights-agent", "/tmp/insights-agent"),
    (BUNDLE / "agent" / "insights-agent.service", "/tmp/insights-agent.service"),
    (BUNDLE / "install-agent.sh", "/tmp/install-agent.sh"),
)

USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
ADDR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")


class DeployError(Exception):
    pass


def public_url(configured: str, request_base: str) -> str:
    for candidate in (configured, request_base):
        text = (candidate or "").strip().rstrip("/")
        if text.startswith(("http://", "https://")) and " " not in text:
            return text
    raise ValueError("the server URL is not configured")


def parse_targets(text: str, default_user: str) -> list[tuple[str, str]]:
    if not USER_RE.match(default_user or ""):
        raise ValueError("invalid SSH user")
    targets = []
    seen = set()
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.count("@") > 1:
            raise ValueError("invalid host %s" % line[:80])
        if "@" in line:
            user, host = line.split("@", 1)
        else:
            user, host = default_user, line
        user = user.strip()
        host = host.strip()
        if not USER_RE.match(user) or not ADDR_RE.match(host):
            raise ValueError("invalid host %s" % line[:80])
        key = (user, host)
        if key in seen:
            continue
        seen.add(key)
        targets.append(key)
    if not targets:
        raise ValueError("enter at least one host")
    if len(targets) > 20:
        raise ValueError("at most 20 hosts at a time")
    return targets


def deploy_many(payload, url: str) -> list[dict]:
    from .ingest import ENV_RE, KIND_RE

    if not isinstance(payload, dict):
        raise ValueError("invalid request")
    environment = str(payload.get("environment") or "").strip()
    if not ENV_RE.match(environment):
        raise ValueError("invalid environment name")
    kind = str(payload.get("kind") or "linux").strip().lower()
    if not KIND_RE.match(kind):
        kind = "linux"
    description = str(payload.get("description") or "")[:2000]
    default_user = str(payload.get("user") or "root").strip()
    password = payload.get("password")
    if not isinstance(password, str) or password == "" or any(ch in password for ch in "\r\n\x00"):
        raise ValueError("enter the SSH password")
    if len(password) > 256:
        raise ValueError("SSH password is too long")
    targets = parse_targets(str(payload.get("hosts") or ""), default_user)
    node_id = str(payload.get("node_id") or "").strip()
    if node_id:
        if len(targets) != 1:
            raise ValueError("add one preserved host at a time")
        assert_preserved(node_id, environment)
    missing = [path.name for path, _remote in AGENT_FILES if not path.is_file()]
    if missing:
        raise ValueError("the agent files are not on the server")
    token = os.environ.get("INGEST_TOKEN", "")
    if not token:
        raise ValueError("the ingest token is not configured")
    results = []
    for user, host in targets:
        label = "%s@%s" % (user, host)
        try:
            detail = install_one(
                user, host, password, environment, kind, description, url, token, node_id or None
            )
            results.append({"host": label, "ok": True, "detail": scrub(detail, password, token)})
            log.info("deployed agent on %s for %s", label, environment)
        except Exception as exc:
            detail = scrub(str(exc), password, token) or "install failed"
            log.info("deploy %s failed: %s", label, detail)
            results.append({"host": label, "ok": False, "detail": detail})
    return results


def install_one(user, host, password, environment, kind, description, url, token, node_id=None) -> str:
    from .ingest import HOST_RE

    client = connect(host, user, password)
    try:
        code, out, err = exec_cmd(client, "hostname", 25)
        if code != 0:
            raise DeployError(failure("could not read the hostname", err, out))
        hostname = last_line(out)
        if not HOST_RE.match(hostname):
            raise DeployError("remote hostname is not usable")
        code, out, err = exec_cmd(client, "id -u", 25)
        if code != 0:
            raise DeployError(failure("could not check the user", err, out))
        root = last_line(out) == "0"
        if not root:
            code, out, err = exec_cmd(client, "sudo -n true", 25)
            if code != 0:
                raise DeployError("this user is not root and does not have passwordless sudo")
        for local, remote in AGENT_FILES:
            code, out, err = exec_cmd(client, copy_command(remote, root), 40, local.read_bytes())
            if code != 0:
                raise DeployError(failure("could not copy %s" % local.name, err, out))
        if node_id:
            resume_preserved(node_id, environment, hostname)
        else:
            clear_removal(environment, hostname)
        code, out, err = exec_cmd(client, install_command(url, token, environment, kind, description, root), 240)
        if code != 0:
            raise DeployError(failure("install failed", err, out))
        message = last_line(out) or "agent installed"
        if node_id:
            message += ". New samples continue on the existing page."
        return message
    finally:
        client.close()


def connect(host: str, user: str, password: str):
    import paramiko

    logging.getLogger("paramiko").setLevel(logging.WARNING)
    try:
        transport = paramiko.Transport((host, 22))
        transport.banner_timeout = 15
        transport.start_client(timeout=15)
    except Exception as exc:
        message = str(exc).strip() or "connection failed"
        raise DeployError("could not connect: %s" % message) from None
    try:
        authenticate(transport, user, password)
    except Exception:
        transport.close()
        raise
    client = paramiko.SSHClient()
    client._transport = transport
    return client


def authenticate(transport, user: str, password: str) -> None:
    import paramiko

    allowed = []
    try:
        transport.auth_none(user)
    except paramiko.BadAuthenticationType as exc:
        allowed = list(exc.allowed_types or [])
    except paramiko.AuthenticationException:
        allowed = []
    try:
        if "password" in allowed or not allowed:
            transport.auth_password(user, password)
            return
    except paramiko.AuthenticationException:
        raise DeployError("the SSH password was not accepted") from None
    except paramiko.BadAuthenticationType as exc:
        allowed = list(exc.allowed_types or allowed)
    if "keyboard-interactive" not in allowed:
        raise DeployError("the SSH server rejected password login")

    def handler(_title, _instructions, prompts):
        return [password for _prompt in prompts]

    try:
        transport.auth_interactive(user, handler)
    except paramiko.AuthenticationException:
        raise DeployError("the SSH password was not accepted") from None
    if not transport.is_authenticated():
        raise DeployError("the SSH password was not accepted")


def exec_cmd(client, command: str, timeout: int, data: bytes | None = None):
    stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    channel = stdout.channel
    if data:
        stdin.write(data)
        stdin.flush()
    channel.shutdown_write()
    out = bytearray()
    err = bytearray()
    deadline = time.time() + timeout
    while True:
        if channel.recv_ready():
            out += channel.recv(65536)
        if channel.recv_stderr_ready():
            err += channel.recv_stderr(65536)
        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            break
        if time.time() > deadline:
            channel.close()
            raise DeployError("timed out")
        if not channel.recv_ready() and not channel.recv_stderr_ready():
            time.sleep(0.05)
    while channel.recv_ready():
        out += channel.recv(65536)
    while channel.recv_stderr_ready():
        err += channel.recv_stderr(65536)
    code = channel.recv_exit_status()
    return code, bytes(out).decode("utf-8", "replace"), bytes(err).decode("utf-8", "replace")


def copy_command(remote: str, root: bool) -> str:
    quoted = shlex.quote(remote)
    if root:
        return "cat > %s" % quoted
    return "sudo -n tee %s >/dev/null" % quoted


def install_command(url, token, environment, kind, description, root: bool) -> str:
    inner = " ".join(
        (
            "INSIGHTS_URL=%s" % shlex.quote(url),
            "INGEST_TOKEN=%s" % shlex.quote(token),
            "ENVIRONMENT=%s" % shlex.quote(environment),
            "ENVIRONMENT_KIND=%s" % shlex.quote(kind),
            "ENVIRONMENT_DESCRIPTION=%s" % shlex.quote(description),
            "bash /tmp/install-agent.sh",
        )
    )
    if root:
        return inner
    return "sudo -n bash -c %s" % shlex.quote(inner)


def assert_preserved(node_id: str, environment: str):
    """The host is still in the database with its history, and collection is stopped."""
    from uuid import UUID

    from .db import fetchone

    try:
        uid = UUID(str(node_id))
    except ValueError:
        raise ValueError("invalid host") from None
    row = fetchone(
        """
        SELECT n.removed_at, e.name AS environment_name
        FROM nodes n
        JOIN environments e ON e.id = n.environment_id
        WHERE n.id = %s
        """,
        (uid,),
    )
    if not row:
        raise ValueError("this host was removed completely, so there is no page to continue")
    if row["environment_name"] != environment:
        raise ValueError("this host belongs to %s" % row["environment_name"])
    if row["removed_at"] is None:
        raise ValueError("this host is already active")
    return uid


def resume_preserved(node_id: str, environment: str, remote_hostname: str) -> None:
    """Clear the removal and keep this page, even if the machine's hostname changed."""
    from uuid import UUID

    from .db import tx

    uid = UUID(str(node_id))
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
                raise DeployError("this host was removed completely, so there is no page to continue")
            if row["environment_name"] != environment:
                raise DeployError("this host belongs to %s" % row["environment_name"])
            previous = row["hostname"]
            if remote_hostname != previous:
                cur.execute(
                    """
                    SELECT n.id
                    FROM nodes n
                    JOIN environments e ON e.id = n.environment_id
                    WHERE e.name = %s AND n.hostname = %s AND n.id <> %s
                    """,
                    (environment, remote_hostname, uid),
                )
                if cur.fetchone():
                    raise DeployError("another host in this environment is already named %s" % remote_hostname)
                cur.execute("UPDATE nodes SET hostname = %s WHERE id = %s", (remote_hostname, uid))
            cur.execute(
                """
                DELETE FROM removed_hosts
                WHERE environment_name = %s AND hostname IN (%s, %s)
                """,
                (environment, previous, remote_hostname),
            )
            cur.execute("UPDATE nodes SET removed_at = NULL WHERE id = %s", (uid,))


def clear_removal(environment: str, hostname: str) -> None:
    from .db import tx

    with tx() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                DELETE FROM removed_hosts
                WHERE environment_name = %s AND hostname = %s
                """,
                (environment, hostname),
            )
            cur.execute(
                """
                UPDATE nodes n SET removed_at = NULL
                FROM environments e
                WHERE n.environment_id = e.id
                  AND e.name = %s
                  AND n.hostname = %s
                  AND n.removed_at IS NOT NULL
                """,
                (environment, hostname),
            )


def last_line(text: str) -> str:
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return lines[-1] if lines else ""


def failure(prefix: str, err: str, out: str) -> str:
    detail = useful(err) or useful(out)
    if detail:
        return "%s: %s" % (prefix, detail[:500])
    return prefix


def useful(text: str) -> str:
    kept = []
    for line in (text or "").splitlines():
        lowered = line.lower()
        if "permanently added" in lowered or "post-quantum" in lowered:
            continue
        if line.strip():
            kept.append(line.strip())
    return " ".join(kept)[-500:]


def scrub(text: str, password: str, token: str) -> str:
    out = text or ""
    for secret in (password, token):
        if secret and len(secret) >= 4:
            out = out.replace(secret, "••••")
    return out.strip()[:2000]
