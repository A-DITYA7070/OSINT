"""User accounts, sign-in, roles, and the database layer (schema versions, SQLite -> PostgreSQL copy)."""

from __future__ import annotations

import sqlite3
from datetime import timedelta

import pytest
from conftest import PG_URL, FakeDnsx, FakeHttpx, FakeSubfinder, make_store
from fastapi.testclient import TestClient
from test_active import PASSWORD, POST, _signed_in, _ui, _wait

import reconharness.core.auth as auth_mod
from reconharness.core.audit import AuditLog
from reconharness.core.auth import AuthError, AuthService, Role, hash_password, verify_password
from reconharness.core.config import Settings
from reconharness.core.store import MIGRATIONS, SCHEMA_VERSION, TABLES, SQLiteStore, open_store
from reconharness.sdk.models import utcnow


def _auth(tmp_path) -> AuthService:  # noqa: ANN001
    store = make_store(tmp_path)
    return AuthService(store, AuditLog(store, actor="setup", interface="cli"))


# ---- passwords and accounts ---------------------------------------------------------
def test_passwords_are_hashed_and_rules_apply(tmp_path):
    h = hash_password(PASSWORD)
    assert h.startswith("scrypt$") and PASSWORD not in h and hash_password(PASSWORD) != h  # salted
    assert verify_password(PASSWORD, h) and not verify_password(PASSWORD + "x", h)
    assert not verify_password(PASSWORD, "not-a-hash") and not verify_password("x" * 300, h)
    auth = _auth(tmp_path)
    for bad in ("short", "aaaaaaaaaaaaaaaa", "alice-is-my-name-1"):
        with pytest.raises(AuthError):
            auth.create_user("alice", bad, Role.TESTER, by="setup")
    for bad_name in ("a", "Has Space", "../etc", "x" * 40):
        with pytest.raises(AuthError):
            auth.create_user(bad_name, PASSWORD, Role.TESTER, by="setup")
    u = auth.create_user("Alice", PASSWORD, Role.TESTER, by="setup")
    assert u.username == "alice" and auth.store.get_user("alice").password_hash != PASSWORD
    with pytest.raises(AuthError):
        auth.create_user("alice", PASSWORD, Role.VIEWER, by="setup")
    logged = [e for e in auth.audit.entries() if e.action == "user.created"]
    assert len(logged) == 1 and PASSWORD not in str(logged[0].detail)


def test_lockout_sessions_and_revocation(tmp_path):
    auth = _auth(tmp_path)
    auth.create_user("alice", PASSWORD, Role.TESTER, by="setup")
    with pytest.raises(AuthError, match="Wrong username or password"):
        auth.login("nobody", PASSWORD)
    for _ in range(auth_mod.MAX_FAILED):
        with pytest.raises(AuthError, match="Wrong username or password"):
            auth.login("alice", "wrong wrong wrong")
    with pytest.raises(AuthError, match="Too many"):
        auth.login("alice", PASSWORD)  # locked, even with the right password
    locked = auth.store.get_user("alice")
    locked.locked_until = utcnow() - timedelta(seconds=1)
    auth.store.save_user(locked)

    user, token = auth.login("ALICE", PASSWORD)
    assert auth.resolve(token).username == "alice" and auth.resolve("guess") is None and auth.resolve(None) is None
    assert auth.store.get_session(token) is None  # only the hash is stored

    sess = auth.store.get_session(auth_mod.token_hash(token))
    auth.store.touch_session(sess.token_hash, (utcnow() - auth_mod.SESSION_IDLE - timedelta(minutes=1)).isoformat())
    assert auth.resolve(token) is None  # idle too long

    _, token = auth.login("alice", PASSWORD)
    auth.set_password("alice", "another long password", by="setup")
    assert auth.resolve(token) is None  # a password change ends every session
    _, token = auth.login("alice", "another long password")
    auth.set_disabled("alice", True, by="setup")
    assert auth.resolve(token) is None
    with pytest.raises(AuthError, match="Wrong username or password"):
        auth.login("alice", "another long password")
    actions = [e.action for e in auth.audit.entries()]
    assert {"auth.login", "auth.login_failed", "user.password_changed", "user.disabled"} <= set(actions)


def test_last_admin_is_protected(tmp_path):
    auth = _auth(tmp_path)
    auth.create_user("root", PASSWORD, Role.ADMIN, by="setup")
    with pytest.raises(AuthError, match="last admin"):
        auth.set_role("root", Role.VIEWER, by="setup")
    with pytest.raises(AuthError, match="last admin"):
        auth.set_disabled("root", True, by="setup")
    auth.create_user("second", PASSWORD, Role.ADMIN, by="setup")
    assert auth.set_role("root", Role.VIEWER, by="setup").role is Role.VIEWER


# ---- API: sign-in and roles -----------------------------------------------------------
def test_api_roles_are_enforced_on_the_server(tmp_path):
    api, eng = _ui(tmp_path, [FakeSubfinder(), FakeDnsx(), FakeHttpx()])
    viewer = _signed_in(api, "vera", Role.VIEWER)
    tester = _signed_in(api, "tess", Role.TESTER)
    admin = _signed_in(api, "adam", Role.ADMIN)
    try:
        assert viewer.get("/api/meta").json()["user"] == {"username": "vera", "role": "viewer", "can_scan": False,
                                                          "can_manage_users": False}
        body = {"target": "example.com"}
        assert viewer.post("/api/scans", json=body, headers=POST).status_code == 403
        assert eng.store.list_scans() == []
        started = tester.post("/api/scans", json=body, headers=POST)
        assert started.status_code == 201 and started.json()["created_by"] == "tess"
        scan_id = started.json()["id"]
        assert viewer.post(f"/api/scans/{scan_id}/cancel", headers=POST).status_code == 403
        _wait(tester, scan_id)
        assert viewer.get(f"/api/scans/{scan_id}/findings").status_code == 200  # viewers read

        for client in (viewer, tester):
            assert client.get("/api/users").status_code == 403
            assert client.post("/api/users", json={"username": "mallory", "password": PASSWORD, "role": "admin"},
                               headers=POST).status_code == 403
            assert client.patch("/api/users/vera", json={"role": "admin"}, headers=POST).status_code == 403
        assert eng.store.get_user("mallory") is None and eng.store.get_user("vera").role is Role.VIEWER

        users = admin.get("/api/users").json()["users"]
        assert {u["username"] for u in users} == {"adam", "tess", "vera"}
        assert all("password" not in k for u in users for k in u)  # no hash ever leaves the server
        made = admin.post("/api/users", json={"username": "nina", "password": PASSWORD, "role": "viewer"}, headers=POST)
        assert made.status_code == 201
        assert admin.post("/api/users", json={"username": "nina", "password": "short", "role": "viewer"},
                          headers=POST).status_code == 400
        assert admin.patch("/api/users/adam", json={"disabled": True}, headers=POST).status_code == 400  # not yourself
        assert admin.patch("/api/users/ghost", json={"disabled": True}, headers=POST).status_code == 404
        assert admin.patch("/api/users/vera", json={"role": "tester"}, headers=POST).json()["role"] == "tester"
        assert viewer.get("/api/scans").status_code == 401  # a role change ends that user's sessions
        assert admin.patch("/api/users/tess", json={"disabled": True}, headers=POST).json()["disabled"] is True
        assert tester.get("/api/scans").status_code == 401
    finally:
        for c in (viewer, tester, admin):
            c.__exit__(None, None, None)


def test_api_login_logout_and_password_change(tmp_path):
    api, eng = _ui(tmp_path)
    client = _signed_in(api, "tess", Role.TESTER)
    try:
        with TestClient(api, follow_redirects=False) as anon:
            login = {"username": "tess", "password": PASSWORD}
            assert anon.post("/auth/login", json=login).status_code == 403  # no custom header
            cross = anon.post("/auth/login", json=login, headers={**POST, "Origin": "http://evil.test"})
            assert cross.status_code == 403
            wrong = anon.post("/auth/login", json={"username": "tess", "password": "nope nope nope"}, headers=POST)
            unknown = anon.post("/auth/login", json={"username": "ghost", "password": "nope nope nope"}, headers=POST)
            assert wrong.status_code == unknown.status_code == 401 and wrong.json() == unknown.json()
            assert "rh_session" not in anon.cookies
        cookie = client.headers.get("cookie") or client.cookies.get("rh_session")
        assert cookie
        assert client.get("/").status_code == 200

        change = {"current": "not it at all", "new": "a brand new password"}
        bad = client.post("/api/me/password", json=change, headers=POST)
        assert bad.status_code == 400 and client.get("/api/scans").status_code == 200
        ok = client.post("/api/me/password", json={"current": PASSWORD, "new": "a brand new password"}, headers=POST)
        assert ok.status_code == 200 and client.get("/api/scans").status_code == 401

        again = client.post("/auth/login", json={"username": "tess", "password": "a brand new password"}, headers=POST)
        assert again.status_code == 200 and "httponly" in again.headers["set-cookie"].lower()
        assert "samesite=strict" in again.headers["set-cookie"].lower()
        assert client.post("/auth/logout", headers=POST).status_code == 200
        assert client.get("/api/scans").status_code == 401 and client.get("/").status_code == 303
        assert eng.store._x("SELECT COUNT(*) AS c FROM sessions").fetchone()["c"] == 0
    finally:
        client.__exit__(None, None, None)


def test_api_limits_sign_in_attempts_per_client(tmp_path):
    api, _ = _ui(tmp_path)
    with TestClient(api, follow_redirects=False) as anon:
        codes = [anon.post("/auth/login", json={"username": f"user{i}", "password": "nope nope nope"},
                           headers=POST).status_code for i in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]


# ---- database layer --------------------------------------------------------------------
def test_schema_is_versioned_and_an_old_database_is_upgraded(tmp_path):
    old = tmp_path / "old.db"
    raw = sqlite3.connect(old)  # a database as version 1 created it: no schema_version, no users
    for stmt in MIGRATIONS[0][1].format(serial="INTEGER PRIMARY KEY AUTOINCREMENT", big="INTEGER").split(";"):
        raw.execute(stmt)
    raw.execute("INSERT INTO scans VALUES ('scan_aaaaaaaaaaaa','example.com','std','completed','[\"example.com\"]',"
                "'[]','passive','2026-01-01T00:00:00+00:00',NULL,NULL)")
    raw.commit()
    raw.close()
    store = SQLiteStore(old)
    assert store.schema_version() == SCHEMA_VERSION
    scan = store.get_scan("scan_aaaaaaaaaaaa")
    assert scan.target == "example.com" and scan.created_by is None
    assert store.list_users() == []
    store.close()
    again = SQLiteStore(old)  # opening twice changes nothing
    assert again.schema_version() == SCHEMA_VERSION
    assert again._x("SELECT COUNT(*) AS c FROM schema_version").fetchone()["c"] == len(MIGRATIONS)
    again.close()


def test_store_choice_follows_the_configuration(tmp_path, monkeypatch):
    assert isinstance(s := open_store(None, tmp_path / "a.db"), SQLiteStore)
    s.close()
    with pytest.raises(ValueError):
        open_store("mysql://somewhere/db", tmp_path / "a.db")
    monkeypatch.setenv("RH_HOME", str(tmp_path))
    monkeypatch.setenv("RH_DATABASE_URL", "postgresql://u@127.0.0.1:1/db")
    assert Settings.load().database_url == "postgresql://u@127.0.0.1:1/db"
    monkeypatch.delenv("RH_DATABASE_URL")
    assert Settings.load().database_url is None


async def _filled_sqlite(tmp_path):  # noqa: ANN001, ANN202
    """A SQLite file holding one real (fake-tool) scan and a user."""
    from conftest import FakeRunner

    from reconharness.core.engine import Engine
    from reconharness.core.playbook import Playbook
    from reconharness.core.registry import Registry
    from reconharness.core.store import EvidenceStore
    from reconharness.modules import builtin_modules
    from reconharness.modules.collectors.web_sources import COLLECTORS
    from reconharness.sdk import Mode

    reg = Registry()
    skip = {c.id for c in COLLECTORS} | {"github"}
    for m in builtin_modules():
        if m.id not in skip:
            reg.register(m)
    for c in (FakeSubfinder(), FakeDnsx(), FakeHttpx()):
        reg.register(c)
    path = tmp_path / "source.db"
    store = SQLiteStore(path)
    eng = Engine(reg, store, EvidenceStore(tmp_path / "ev"), FakeRunner(),
                 {"std": Playbook(id="std", name="std", max_mode=Mode.LIGHT, job_budget=100, time_budget=30)})
    scan = eng.create_scan("example.com", "std", attested_authorized=True)
    await eng.run_scan(scan.id)
    AuthService(store, eng.audit).create_user("alice", PASSWORD, Role.ADMIN, by="setup")
    counts = store.table_counts()
    store.close()
    return path, scan.id, counts


@pytest.mark.skipif(not PG_URL, reason="needs RH_TEST_DATABASE_URL (a PostgreSQL test database)")
async def test_sqlite_data_moves_to_postgres_intact(tmp_path):
    from reconharness.interfaces.dbadmin import DbAdminError, migrate_sqlite

    path, scan_id, want = await _filled_sqlite(tmp_path)
    before = path.read_bytes()
    target = make_store(tmp_path)  # the emptied PostgreSQL test database
    said: list[str] = []
    got = migrate_sqlite(path, target, said.append)
    assert got == want and all(want[t] > 0 for t in TABLES if t != "relations" or want[t])
    assert path.read_bytes() == before  # the source file was not touched

    check = target.verify_audit()
    assert check.ok and check.entries == want["audit"]  # hashes still chain after the move
    assert target.get_scan(scan_id).target == "example.com"
    assert len(target.entities(scan_id)) == want["entities"]
    assert target.get_user("alice").role is Role.ADMIN
    auth = AuthService(target, AuditLog(target, actor="setup"))
    assert auth.login("alice", PASSWORD)[0].username == "alice"  # the password hash survived the move

    # ids keep counting from where SQLite stopped, and the audit chain keeps growing
    from reconharness.sdk import Entity, Scope

    new, created = target.upsert_entity(Entity(scan_id=scan_id, type="subdomain", value="new.example.com",
                                               scope=Scope.IN), "test")
    assert created and int(new.id) > want["entities"]
    assert target.verify_audit().ok

    with pytest.raises(DbAdminError, match="already holds data"):
        migrate_sqlite(path, target, said.append)
    with pytest.raises(DbAdminError, match="not PostgreSQL"):
        migrate_sqlite(path, SQLiteStore(tmp_path / "other.db"), said.append)
