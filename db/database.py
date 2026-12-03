"""
โมดูลจัดการฐานข้อมูล SQLite สำหรับระบบ NDCS (ADMIN / DEVICE / COMMAND_TEMPLATE / CONFIG_LOG)
รองรับการแฮชรหัสผ่านด้วย bcrypt (และรองรับ PBKDF2 เดิม) และเข้ารหัส ssh_password ด้วย Fernet
"""

from __future__ import annotations

from datetime import datetime
import hashlib
import hmac
import os
from pathlib import Path
import re
import sqlite3
from typing import Any

import bcrypt
from cryptography.fernet import Fernet

USERNAME_RE = re.compile(r"\A[A-Za-z0-9_.\-]{3,50}\Z")

TEMPLATE_SYNTAX: dict[str, tuple[str, str]] = {
    "Create VLAN": ("vlan {vlan_id}\nname {vlan_name}", "Cisco"),
    "Delete VLAN": ("no vlan {vlan_id}", "Cisco"),
    "Assign Access Port to VLAN": (
        "interface {interface}\nswitchport mode access\nswitchport access vlan {vlan_id}",
        "Cisco",
    ),
    "Configure Interface IP": ("interface {interface}\nip address {ip} {mask}", "Cisco, MikroTik"),
    "Shutdown / No Shutdown": ("interface {interface}\n{state}", "Cisco, MikroTik"),
    "Set Hostname": ("hostname {hostname}", "Cisco, MikroTik"),
    "Set Interface Description": ("interface {interface}\ndescription {description}", "Cisco, MikroTik"),
    "Static Route": ("ip route {network} {mask} {next_hop}", "Cisco, MikroTik"),
    "Show Command": ("{command}", "Cisco, MikroTik"),
}


def hash_password(password: str) -> str:
    """แฮชรหัสผ่านด้วย bcrypt"""
    if not isinstance(password, str) or len(password) < 6:
        raise ValueError("Password ต้องมีอย่างน้อย 6 ตัวอักษร")
    encoded = password.encode("utf-8")
    if len(encoded) > 72:
        raise ValueError("Password ยาวเกิน 72 bytes")
    return bcrypt.hashpw(encoded, bcrypt.gensalt()).decode("utf-8")


def check_password(password: str, stored: str) -> bool:
    """ตรวจสอบรหัสผ่าน รองรับทั้ง bcrypt และรูปแบบ PBKDF2 เดิมจาก ndcs.py"""
    if not isinstance(password, str) or not isinstance(stored, str) or not stored:
        return False
    if stored.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            return bcrypt.checkpw(password.encode("utf-8"), stored.encode("utf-8"))
        except ValueError:
            return False
    if "$" in stored:
        try:
            salt_hex, _ = stored.split("$", 1)
            dk = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000
            )
            candidate = f"{salt_hex}${dk.hex()}"
            return hmac.compare_digest(candidate, stored)
        except ValueError:
            return False
    return False


class _Conn:
    """Context manager สำหรับเปิด/commit/ปิด SQLite connection อย่างปลอดภัยต่อหลาย thread"""

    def __init__(self, path: Path) -> None:
        self.conn = sqlite3.connect(path, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")

    def __enter__(self) -> sqlite3.Connection:
        return self.conn

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is None:
            self.conn.commit()
        else:
            self.conn.rollback()
        self.conn.close()


def _init_fernet(fernet_key: str, key_path: Path) -> Fernet:
    """สร้างอินสแตนซ์ Fernet จาก env key หรือไฟล์กุญแจ"""
    if fernet_key.strip():
        try:
            return Fernet(fernet_key.strip().encode("utf-8"))
        except Exception as exc:
            raise ValueError("NDCS_FERNET_KEY ไม่ถูกต้อง (ต้องเป็น 32-byte url-safe base64)") from exc

    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        raw_key = key_path.read_bytes().strip()
    else:
        raw_key = Fernet.generate_key()
        key_path.write_bytes(raw_key)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
    return Fernet(raw_key)


class Database:
    """ชั้นจัดการฐานข้อมูล SQLite ของระบบ NDCS"""

    def __init__(
        self,
        db_path: Path | str,
        fernet_key: str = "",
        key_path: Path | str | None = None,
    ) -> None:
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        resolved_key_path = Path(key_path) if key_path is not None else (self.path.parent / "ndcs.key")
        self.fernet = _init_fernet(fernet_key, resolved_key_path)
        self._init_schema()

    def _conn(self) -> _Conn:
        return _Conn(self.path)

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS ADMIN(
                    admin_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username VARCHAR(50) UNIQUE NOT NULL,
                    password VARCHAR(255) NOT NULL,
                    admin_name VARCHAR(100) NOT NULL
                );
                CREATE TABLE IF NOT EXISTS DEVICE(
                    device_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hostname VARCHAR(100),
                    ip_address VARCHAR(15),
                    device_type VARCHAR(50),
                    ssh_password VARCHAR(255)
                );
                CREATE TABLE IF NOT EXISTS COMMAND_TEMPLATE(
                    template_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    template_name VARCHAR(100) UNIQUE,
                    command_syntax TEXT,
                    device_type VARCHAR(50)
                );
                CREATE TABLE IF NOT EXISTS CONFIG_LOG(
                    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    admin_id INT REFERENCES ADMIN(admin_id),
                    device_id INT REFERENCES DEVICE(device_id),
                    template_id INT REFERENCES COMMAND_TEMPLATE(template_id),
                    action_time DATETIME,
                    status VARCHAR(20),
                    cli_output TEXT
                );
                """
            )
            for name, (syntax, dtype) in TEMPLATE_SYNTAX.items():
                conn.execute(
                    "INSERT OR IGNORE INTO COMMAND_TEMPLATE(template_name, command_syntax, device_type) "
                    "VALUES (?, ?, ?)",
                    (name, syntax, dtype),
                )

    # ---- ADMIN
    def has_admin(self) -> bool:
        with self._conn() as conn:
            row = conn.execute("SELECT COUNT(*) FROM ADMIN").fetchone()
            return bool(row and row[0] > 0)

    def create_admin(self, username: str, password: str, admin_name: str) -> int:
        clean_user = username.strip() if isinstance(username, str) else ""
        clean_name = admin_name.strip() if isinstance(admin_name, str) else ""
        if not clean_name or len(clean_name) > 100:
            raise ValueError("กรุณากรอกชื่อผู้ดูแลระบบ (ไม่เกิน 100 ตัวอักษร)")
        if not USERNAME_RE.match(clean_user):
            raise ValueError("Username ต้องเป็น A-Z a-z 0-9 _ . - ความยาว 3-50 ตัวอักษร")
        pwd_hash = hash_password(password)
        with self._conn() as conn:
            try:
                cur = conn.execute(
                    "INSERT INTO ADMIN(username, password, admin_name) VALUES (?, ?, ?)",
                    (clean_user, pwd_hash, clean_name),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("Username นี้ถูกใช้แล้ว") from exc
            return int(cur.lastrowid)

    def login(self, username: str, password: str) -> dict[str, Any] | None:
        if not isinstance(username, str) or not isinstance(password, str):
            return None
        clean_user = username.strip()
        if not clean_user:
            return None
        with self._conn() as conn:
            row = conn.execute(
                "SELECT admin_id, password, admin_name, username FROM ADMIN WHERE username = ?",
                (clean_user,),
            ).fetchone()
        if row and check_password(password, row["password"]):
            return {
                "admin_id": row["admin_id"],
                "name": row["admin_name"],
                "username": row["username"],
            }
        return None

    # ---- DEVICE (ssh_password เข้ารหัสด้วย Fernet)
    def upsert_device(
        self, hostname: str, ip_address: str, device_type: str, ssh_password: str
    ) -> int:
        enc_pwd = self.fernet.encrypt(ssh_password.encode("utf-8")).decode("utf-8")
        with self._conn() as conn:
            row = conn.execute(
                "SELECT device_id FROM DEVICE WHERE ip_address = ?", (ip_address,)
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE DEVICE SET hostname = ?, device_type = ?, ssh_password = ? "
                    "WHERE device_id = ?",
                    (hostname, device_type, enc_pwd, row["device_id"]),
                )
                return int(row["device_id"])
            cur = conn.execute(
                "INSERT INTO DEVICE(hostname, ip_address, device_type, ssh_password) "
                "VALUES (?, ?, ?, ?)",
                (hostname, ip_address, device_type, enc_pwd),
            )
            return int(cur.lastrowid)

    # ---- COMMAND_TEMPLATE / CONFIG_LOG
    def template_id(self, name: str) -> int | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT template_id FROM COMMAND_TEMPLATE WHERE template_name = ?",
                (name,),
            ).fetchone()
        return int(row["template_id"]) if row else None

    def add_log(
        self,
        admin_id: int | None,
        device_id: int | None,
        template_id: int | None,
        status: str,
        cli_output: str,
    ) -> int:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._conn() as conn:
            cur = conn.execute(
                "INSERT INTO CONFIG_LOG(admin_id, device_id, template_id, action_time, status, cli_output) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (admin_id, device_id, template_id, timestamp, status, cli_output),
            )
            return int(cur.lastrowid)

    def get_logs(self, limit: int = 300) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT l.log_id, l.action_time, a.admin_name, d.hostname, d.ip_address,
                       t.template_name, l.status, l.cli_output
                FROM CONFIG_LOG l
                LEFT JOIN ADMIN a ON a.admin_id = l.admin_id
                LEFT JOIN DEVICE d ON d.device_id = l.device_id
                LEFT JOIN COMMAND_TEMPLATE t ON t.template_id = l.template_id
                ORDER BY l.log_id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [
            {
                "log_id": r["log_id"],
                "action_time": r["action_time"],
                "admin_name": r["admin_name"] or "-",
                "hostname": r["hostname"] or "",
                "ip_address": r["ip_address"] or "-",
                "template_name": r["template_name"] or "-",
                "status": r["status"],
                "cli_output": r["cli_output"] or "",
            }
            for r in rows
        ]
