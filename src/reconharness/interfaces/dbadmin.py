"""Database administration: a local PostgreSQL container, and moving data from SQLite into it.

The local server is for one machine: it listens on 127.0.0.1 only, keeps its data in a named
Docker volume, and its password is generated here and written to secrets.yaml (never printed).
A shared team server is configured the same way: set database_url and the db_password secret.
"""

from __future__ import annotations

import os
import secrets as pysecrets
import sqlite3
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from reconharness.core.config import Settings, load_secrets
from reconharness.core.store import TABLES, PostgresStore, SQLiteStore, SqlStore

PG_IMAGE = "postgres:16-alpine"
PG_CONTAINER = "reconharness-postgres"
PG_VOLUME = "reconharness-pgdata"
PG_USER = "reconharness"
PG_DB = "reconharness"
PG_PORT = 54329


class DbAdminError(Exception):
    pass


def _docker(settings: Settings, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([settings.docker_bin, *args], capture_output=True, text=True, timeout=300,
                          env={**os.environ, **(env or {})}, check=False)


def _update_yaml(path: Path, **values: Any) -> None:
    data: dict[str, Any] = {}
    if path.exists():
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    data.update(values)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=True), encoding="utf-8")
    try:
        path.chmod(0o600)  # owner-only where the file system supports it (no effect on Windows)
    except OSError:
        pass


def local_url(port: int = PG_PORT) -> str:
    return f"postgresql://{PG_USER}@127.0.0.1:{port}/{PG_DB}"


def container_state(settings: Settings) -> str:
    """'running', 'stopped' or 'absent'."""
    r = _docker(settings, "inspect", "-f", "{{.State.Running}}", PG_CONTAINER)
    if r.returncode != 0:
        return "absent"
    return "running" if r.stdout.strip() == "true" else "stopped"


def pg_up(settings: Settings, say: Callable[[str], None], port: int = PG_PORT) -> str:
    """Start (or create) the local PostgreSQL container and point the configuration at it."""
    known = load_secrets(settings)
    password = known.get("db_password")
    state = container_state(settings)
    if state == "absent":
        vol = _docker(settings, "volume", "inspect", PG_VOLUME)
        if vol.returncode == 0 and not password:
            raise DbAdminError(f"The data volume {PG_VOLUME} exists but its password is not in secrets.yaml. "
                               "Put the password back as db_password, or remove the volume to start empty.")
        if not password:
            password = pysecrets.token_urlsafe(32)
            _update_yaml(settings.home / "secrets.yaml", db_password=password)
            say("Generated a database password and saved it in secrets.yaml.")
        say(f"Creating {PG_CONTAINER} from {PG_IMAGE} on 127.0.0.1:{port} ...")
        r = _docker(
            settings, "run", "-d", "--name", PG_CONTAINER, "--restart", "unless-stopped",
            "-e", f"POSTGRES_USER={PG_USER}", "-e", f"POSTGRES_DB={PG_DB}", "-e", "POSTGRES_PASSWORD",
            "-p", f"127.0.0.1:{port}:5432", "-v", f"{PG_VOLUME}:/var/lib/postgresql/data",
            "--memory", "1g", "--security-opt", "no-new-privileges", PG_IMAGE,
            env={"POSTGRES_PASSWORD": password},  # passed through the environment, not the command line
        )
        if r.returncode != 0:
            raise DbAdminError(f"Could not start PostgreSQL: {r.stderr.strip()[:400]}")
    elif state == "stopped":
        say(f"Starting {PG_CONTAINER} ...")
        r = _docker(settings, "start", PG_CONTAINER)
        if r.returncode != 0:
            raise DbAdminError(f"Could not start PostgreSQL: {r.stderr.strip()[:400]}")
    if not password:
        raise DbAdminError("The container exists but db_password is missing from secrets.yaml.")
    mapped = _docker(settings, "port", PG_CONTAINER, "5432/tcp").stdout.strip().splitlines()
    if mapped:
        port = int(mapped[0].rsplit(":", 1)[1])
    url = local_url(port)
    wait_ready(url, password)
    _update_yaml(settings.home / "config.yaml", database_url=url)
    return url


def pg_stop(settings: Settings) -> bool:
    return _docker(settings, "stop", PG_CONTAINER).returncode == 0


def wait_ready(url: str, password: str | None, seconds: int = 60) -> None:
    import psycopg

    deadline = time.monotonic() + seconds
    last = ""
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(url, password=password, connect_timeout=3) as conn:
                conn.execute("SELECT 1")
                return
        except psycopg.OperationalError as exc:
            last = str(exc).strip().splitlines()[0] if str(exc).strip() else repr(exc)
            time.sleep(1)
    raise DbAdminError(f"PostgreSQL did not accept connections within {seconds} s: {last}")


def migrate_sqlite(source: Path, target: SqlStore, say: Callable[[str], None]) -> dict[str, int]:
    """Copy every table from a SQLite file into an empty target database, then check the copy.

    The source is opened and read, never changed. The copy is one transaction on the target.
    """
    if not source.is_file():
        raise DbAdminError(f"No SQLite database at {source}.")
    if not isinstance(target, PostgresStore):
        raise DbAdminError("The configured database is not PostgreSQL. Run 'reconharness db up' first.")
    existing = {t: n for t, n in target.table_counts().items() if n}
    if existing:
        raise DbAdminError("The PostgreSQL database already holds data ("
                           + ", ".join(f"{n} {t}" for t, n in existing.items())
                           + "). Migration only fills an empty database, so nothing was copied.")
    with tempfile.TemporaryDirectory(prefix="rh-migrate-") as tmp:
        # Work on a snapshot: opening a store upgrades its schema, and the original must stay as it is.
        snapshot = Path(tmp) / "snapshot.db"
        ro = sqlite3.connect(f"{source.resolve().as_uri()}?mode=ro", uri=True)
        out = sqlite3.connect(snapshot)
        try:
            ro.backup(out)
        finally:
            ro.close()
            out.close()
        src = SQLiteStore(snapshot)
        try:
            want = src.table_counts()
            src_chain = src.verify_audit()
            if not src_chain.ok:
                say(f"Warning: the audit chain in the SQLite file is already broken at entry {src_chain.bad_seq} "
                    f"({src_chain.reason}). It is copied as it is.")
            data = {t: src.dump_table(t) for t in TABLES}
        finally:
            src.close()
    target.load_all(data)
    got = target.table_counts()
    if got != want:
        diff = {t: (want[t], got[t]) for t in TABLES if want[t] != got[t]}
        raise DbAdminError(f"Row counts differ after the copy (source, target): {diff}")
    chain = target.verify_audit()
    if chain.ok != src_chain.ok or chain.entries != src_chain.entries:
        raise DbAdminError(f"The audit chain does not verify after the copy: entry {chain.bad_seq}, {chain.reason}")
    return got
