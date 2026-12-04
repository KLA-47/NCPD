"""ทดสอบโมดูล db.database (SQLite, bcrypt, Fernet, CONFIG_LOG)"""

import hashlib
from pathlib import Path
import secrets
import sqlite3

from cryptography.fernet import Fernet
import pytest

from db.database import TEMPLATE_SYNTAX, Database, check_password


def test_schema_and_template_seeding(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "ndcs.db")
    assert db.has_admin() is False
    for name in TEMPLATE_SYNTAX:
        assert db.template_id(name) is not None


def test_admin_create_login_and_validation(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "ndcs.db")
    admin_id = db.create_admin("netadmin", "StrongPass123", "Network Admin")
    assert admin_id > 0
    assert db.has_admin() is True

    logged_in = db.login("netadmin", "StrongPass123")
    assert logged_in == {
        "admin_id": admin_id,
        "name": "Network Admin",
        "username": "netadmin",
        "role": "owner",
    }
    assert db.login("netadmin", "WrongPass") is None
    assert db.login("unknown", "StrongPass123") is None

    with pytest.raises(ValueError, match="ถูกใช้แล้ว"):
        db.create_admin("netadmin", "AnotherPass1", "Dup")
    with pytest.raises(ValueError):
        db.create_admin("ab", "StrongPass123", "Short User")
    with pytest.raises(ValueError):
        db.create_admin("validuser", "123", "Short Pass")


def test_legacy_pbkdf2_password_compatibility() -> None:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", b"LegacyPass1", salt, 200_000)
    legacy_hash = f"{salt.hex()}${dk.hex()}"
    assert check_password("LegacyPass1", legacy_hash) is True
    assert check_password("WrongPass", legacy_hash) is False


def test_upsert_device_encrypts_ssh_password(tmp_path: Path) -> None:
    key = Fernet.generate_key().decode("utf-8")
    db_file = tmp_path / "ndcs.db"
    db = Database(db_path=db_file, fernet_key=key)

    dev_id_1 = db.upsert_device("SW1", "192.168.1.10", "Cisco IOS", "TopSecretSSH!")
    dev_id_2 = db.upsert_device("SW1-NEW", "192.168.1.10", "Cisco IOS-XE", "NewSecretSSH!")
    assert dev_id_1 == dev_id_2

    with sqlite3.connect(db_file) as conn:
        row = conn.execute(
            "SELECT hostname, device_type, ssh_password FROM DEVICE WHERE device_id = ?",
            (dev_id_1,),
        ).fetchone()
    assert row[0] == "SW1-NEW"
    assert row[1] == "Cisco IOS-XE"
    assert row[2] != "NewSecretSSH!"
    assert Fernet(key.encode("utf-8")).decrypt(row[2].encode("utf-8")).decode("utf-8") == "NewSecretSSH!"


def test_config_log_add_and_get(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "ndcs.db")
    admin_id = db.create_admin("admin1", "Password123", "Admin One")
    dev_id = db.upsert_device("CORE-SW", "10.0.0.1", "Cisco IOS", "sshpass")
    tpl_id = db.template_id("Create VLAN")

    db.add_log(admin_id, dev_id, tpl_id, "Success", "vlan 10\nname STAFF")
    db.add_log(admin_id, dev_id, tpl_id, "Fail", "% Invalid input")

    logs = db.get_logs(limit=10)
    assert len(logs) == 2
    assert logs[0]["status"] == "Fail"
    assert logs[1]["status"] == "Success"
    assert logs[0]["admin_name"] == "Admin One"
    assert logs[0]["hostname"] == "CORE-SW"
    assert logs[0]["ip_address"] == "10.0.0.1"
    assert logs[0]["template_name"] == "Create VLAN"


def test_device_identity_is_host_and_port_and_password_not_stored(tmp_path: Path) -> None:
    db_file = tmp_path / "ndcs.db"
    db = Database(db_path=db_file)
    a = db.upsert_device("R1", "192.168.56.10", "Cisco IOS", port=5001)
    b = db.upsert_device("R2", "192.168.56.10", "Cisco IOS", port=5002)
    assert a != b  # GNS3: same host, different console/SSH ports
    assert db.upsert_device("R1-renamed", "192.168.56.10", "Cisco IOS", port=5001) == a
    assert db.upsert_device("fqdn", "core-sw1.lab.example.local", "Cisco IOS") > 0

    with sqlite3.connect(db_file) as conn:
        rows = conn.execute("SELECT ssh_password FROM DEVICE").fetchall()
    assert all(r[0] is None for r in rows)


def test_migration_adds_device_port(tmp_path: Path) -> None:
    db_file = tmp_path / "old.db"
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "CREATE TABLE DEVICE(device_id INTEGER PRIMARY KEY AUTOINCREMENT, hostname VARCHAR(100), "
            "ip_address VARCHAR(15), device_type VARCHAR(50), ssh_password VARCHAR(255))"
        )
        conn.execute("INSERT INTO DEVICE(hostname, ip_address) VALUES ('SW', '10.0.0.1')")
    db = Database(db_path=db_file)
    assert db.upsert_device("SW", "10.0.0.1", "Cisco IOS") == 1
