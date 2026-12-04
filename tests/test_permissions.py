"""ทดสอบระบบสิทธิ์ (owner/admin), การสร้างแอดมินคนแรก และ CLI create_admin"""

from dataclasses import replace
from pathlib import Path
import sqlite3

import pytest

from db.database import ROLE_ADMIN, ROLE_OWNER, Database
from tests.test_web import _get_csrf, _make_test_config
from web.app import create_app


def _register(client, csrf: str, username: str, **extra) -> object:
    payload = {
        "name": username.title(),
        "username": username,
        "password": "Password123",
        "confirm_password": "Password123",
    }
    payload.update(extra)
    return client.post("/api/auth/register", headers={"X-CSRF-Token": csrf}, json=payload)


def _login(client, csrf: str, username: str) -> str:
    res = client.post(
        "/api/auth/login",
        headers={"X-CSRF-Token": csrf},
        json={"username": username, "password": "Password123"},
    )
    assert res.status_code == 200
    return res.get_json()["csrf_token"]


def _logout(client, csrf: str) -> str:
    return client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).get_json()["csrf_token"]


# ---------------------------------------------------------------- DB layer
def test_first_admin_is_owner_and_rest_are_admin(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "ndcs.db")
    first = db.create_admin("owner1", "Password123", "Owner")
    second = db.create_admin("staff1", "Password123", "Staff")
    assert db.get_admin(first)["role"] == ROLE_OWNER
    assert db.get_admin(second)["role"] == ROLE_ADMIN
    assert db.login("staff1", "Password123")["role"] == ROLE_ADMIN


def test_cannot_delete_owner_and_delete_keeps_logs(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "ndcs.db")
    owner = db.create_admin("owner1", "Password123", "Owner")
    staff = db.create_admin("staff1", "Password123", "Staff")
    db.add_log(staff, None, db.template_id("Set Hostname"), "Success", "hostname R1")

    with pytest.raises(ValueError):
        db.delete_admin(owner)
    assert db.delete_admin(staff) is True
    assert db.get_admin(staff) is None
    assert len(db.get_logs()) == 1
    assert db.delete_admin(9999) is False


def test_migration_adds_role_and_promotes_first_admin(tmp_path: Path) -> None:
    db_file = tmp_path / "old.db"
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "CREATE TABLE ADMIN(admin_id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "username VARCHAR(50) UNIQUE NOT NULL, password VARCHAR(255) NOT NULL, "
            "admin_name VARCHAR(100) NOT NULL)"
        )
        conn.execute("INSERT INTO ADMIN(username, password, admin_name) VALUES ('a1', 'x', 'A1')")
        conn.execute("INSERT INTO ADMIN(username, password, admin_name) VALUES ('a2', 'x', 'A2')")
    db = Database(db_path=db_file)
    roles = {a["username"]: a["role"] for a in db.list_admins()}
    assert roles == {"a1": ROLE_OWNER, "a2": ROLE_ADMIN}


# ---------------------------------------------------------------- First admin gating
def test_first_admin_requires_setup_token_when_configured(tmp_path: Path) -> None:
    cfg = replace(_make_test_config(tmp_path), setup_token="s3cret-setup")
    client = create_app(cfg=cfg).test_client()
    csrf = _get_csrf(client)
    assert client.get("/api/auth/status").get_json()["setup_token_required"] is True

    assert _register(client, csrf, "owner1").status_code == 403
    assert _register(client, csrf, "owner1", setup_token="wrong").status_code == 403
    ok = _register(client, csrf, "owner1", setup_token="s3cret-setup")
    assert ok.status_code == 201
    assert ok.get_json()["admin"]["role"] == ROLE_OWNER


def test_first_admin_blocked_in_production_without_token(tmp_path: Path) -> None:
    cfg = replace(_make_test_config(tmp_path), env="production")
    client = create_app(cfg=cfg).test_client()
    csrf = _get_csrf(client)
    res = _register(client, csrf, "owner1")
    assert res.status_code == 403
    assert "create_admin.py" in res.get_json()["error"]


def test_first_admin_blocked_from_remote_ip_in_development(tmp_path: Path) -> None:
    client = create_app(cfg=_make_test_config(tmp_path)).test_client()
    csrf = _get_csrf(client)
    res = client.post(
        "/api/auth/register",
        headers={"X-CSRF-Token": csrf},
        environ_base={"REMOTE_ADDR": "203.0.113.5"},
        json={
            "name": "Remote",
            "username": "remote1",
            "password": "Password123",
            "confirm_password": "Password123",
        },
    )
    assert res.status_code == 403


# ---------------------------------------------------------------- Owner vs admin permissions
def test_only_owner_can_manage_admins_and_history_is_scoped(tmp_path: Path) -> None:
    app = create_app(cfg=_make_test_config(tmp_path))
    db: Database = app.extensions["ndcs_db"]
    client = app.test_client()
    csrf = _get_csrf(client)

    csrf = _register(client, csrf, "owner1").get_json()["csrf_token"]
    assert _register(client, csrf, "staff1").status_code == 201
    staff_id = next(a["admin_id"] for a in db.list_admins() if a["username"] == "staff1")
    owner_id = next(a["admin_id"] for a in db.list_admins() if a["username"] == "owner1")
    db.add_log(owner_id, None, None, "Success", "owner log")
    db.add_log(staff_id, None, None, "Success", "staff log")

    # Owner sees everything
    hist = client.get("/api/history").get_json()
    assert hist["scope"] == "all" and len(hist["logs"]) == 2
    assert len(client.get("/api/admins").get_json()["admins"]) == 2

    # Staff: no admin management, only own history
    csrf = _logout(client, csrf)
    csrf = _login(client, csrf, "staff1")
    assert client.get("/api/admins").status_code == 403
    assert _register(client, csrf, "staff2").status_code == 403
    assert (
        client.delete(f"/api/admins/{owner_id}", headers={"X-CSRF-Token": csrf}).status_code
        == 403
    )
    hist = client.get("/api/history").get_json()
    assert hist["scope"] == "own"
    assert [log["cli_output"] for log in hist["logs"]] == ["staff log"]

    # Owner deletes staff -> staff's existing session is rejected immediately
    staff_client = client
    owner_client = app.test_client()
    ocsrf = _login(owner_client, _get_csrf(owner_client), "owner1")
    assert (
        owner_client.delete(f"/api/admins/{owner_id}", headers={"X-CSRF-Token": ocsrf}).status_code
        == 400
    )
    assert (
        owner_client.delete(f"/api/admins/{staff_id}", headers={"X-CSRF-Token": ocsrf}).status_code
        == 200
    )
    assert staff_client.get("/api/history").status_code == 401


# ---------------------------------------------------------------- CLI
def test_create_admin_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from scripts import create_admin

    db_file = tmp_path / "cli.db"
    monkeypatch.setenv("NDCS_ENV", "development")
    monkeypatch.setenv("NDCS_DB_PATH", str(db_file))
    monkeypatch.setenv("NDCS_KEY_PATH", str(tmp_path / "cli.key"))
    answers = iter(["Password123", "Password123", "Password123", "Mismatch999"])
    monkeypatch.setattr(create_admin, "getpass", lambda _prompt: next(answers))

    assert create_admin.main(["--username", "owner1", "--name", "Owner"]) == 0
    assert create_admin.main(["--username", "staff1", "--name", "Staff"]) == 1  # mismatch

    db = Database(db_path=db_file, key_path=tmp_path / "cli.key")
    assert [(a["username"], a["role"]) for a in db.list_admins()] == [("owner1", ROLE_OWNER)]
