"""
โมดูลจัดการค่าตั้งค่าของระบบ NDCS (รองรับทั้ง Windows และ Linux)
อ่านค่าจาก Environment Variables และไฟล์ .env โดยใช้ pathlib
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

# โฟลเดอร์รากของโปรเจกต์ (ใช้ pathlib เพื่อให้ทำงานได้เหมือนกันทั้ง Windows/Linux)
BASE_DIR: Path = Path(__file__).resolve().parent
DEV_INSECURE_SECRET_KEY = "dev-insecure-secret-key-change-me"


def _parse_bool(value: str | None, default: bool = False) -> bool:
    """แปลงข้อความจาก env เป็น boolean อย่างปลอดภัย"""
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int) -> int:
    """แปลงข้อความจาก env เป็น int พร้อม fallback เมื่อค่าว่างหรือไม่ถูกต้อง"""
    if value is None or not value.strip():
        return default
    try:
        return int(value.strip())
    except ValueError as exc:
        raise ValueError(f"ค่าตัวเลขไม่ถูกต้องในการตั้งค่า: {value!r}") from exc


def _resolve_path(raw_path: str | None, default_parts: tuple[str, ...], base_dir: Path = BASE_DIR) -> Path:
    """แปลงพาธจาก env ให้เป็น Path แบบ absolute"""
    if raw_path is None or not raw_path.strip():
        return base_dir.joinpath(*default_parts).resolve()
    candidate = Path(raw_path.strip())
    if candidate.is_absolute():
        return candidate
    return (base_dir / candidate).resolve()


def resolve_db_path(raw_path: str | None, base_dir: Path = BASE_DIR) -> Path:
    """แปลงพาธฐานข้อมูลจาก env ให้เป็น Path แบบ absolute"""
    return _resolve_path(raw_path, ("data", "ndcs.db"), base_dir=base_dir)


def resolve_key_path(raw_path: str | None, base_dir: Path = BASE_DIR) -> Path:
    """แปลงพาธไฟล์กุญแจ Fernet จาก env ให้เป็น Path แบบ absolute"""
    return _resolve_path(raw_path, ("data", "ndcs.key"), base_dir=base_dir)


@dataclass(frozen=True)
class AppConfig:
    """โครงสร้างเก็บค่าตั้งค่าทั้งหมดของแอปพลิเคชัน"""

    base_dir: Path
    env: str
    host: str
    port: int
    debug: bool
    db_path: Path
    key_path: Path
    secret_key: str
    fernet_key: str
    session_cookie_secure: bool
    session_cookie_httponly: bool
    session_cookie_samesite: str
    session_lifetime_minutes: int
    ssh_timeout: int
    ssh_idle_timeout_minutes: int
    login_max_attempts: int = 5
    login_lockout_seconds: int = 300
    # Token สำหรับสร้างแอดมินคนแรกผ่านหน้าเว็บ (ว่าง = สร้างผ่านเว็บได้เฉพาะ development จาก localhost)
    setup_token: str = ""
    # เชื่อถือ X-Forwarded-* เฉพาะเมื่อรันหลัง Reverse Proxy (Nginx/IIS) จริงเท่านั้น
    trust_proxy: bool = False
    # ตรวจสอบ SSH Host Key ของอุปกรณ์ (Trust On First Use + known_hosts)
    ssh_strict_host_key: bool = True
    known_hosts_path: Path | None = None

    @property
    def effective_known_hosts_path(self) -> Path:
        """พาธไฟล์ known_hosts (ค่าเริ่มต้นอยู่โฟลเดอร์เดียวกับฐานข้อมูล)"""
        return self.known_hosts_path or (self.db_path.parent / "known_hosts")


def load_config(env_file: Path | None = None) -> AppConfig:
    """โหลดค่าตั้งค่าจาก .env (ถ้ามี) และ Environment Variables"""
    target_env = env_file if env_file is not None else (BASE_DIR / ".env")
    if target_env.exists():
        # ไม่ทับค่า env ที่มีอยู่แล้วในระบบปฏิบัติการ
        load_dotenv(dotenv_path=target_env, override=False)

    debug = _parse_bool(os.getenv("NDCS_DEBUG"), default=False)
    raw_env = os.getenv("NDCS_ENV", "").strip().lower()
    if raw_env in {"dev", "development"}:
        env = "development"
    elif raw_env in {"prod", "production"}:
        env = "production"
    elif raw_env:
        raise ValueError(f"ค่า NDCS_ENV ไม่ถูกต้อง: {raw_env!r} (ใช้ development หรือ production)")
    else:
        env = "development" if debug else "production"

    db_path = resolve_db_path(os.getenv("NDCS_DB_PATH"), BASE_DIR)
    key_path = resolve_key_path(os.getenv("NDCS_KEY_PATH"), BASE_DIR)

    # สร้างโฟลเดอร์เก็บฐานข้อมูลและกุญแจอัตโนมัติหากยังไม่มี
    db_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    secret_key = os.getenv("NDCS_SECRET_KEY", "").strip()
    if not secret_key:
        if env == "production":
            raise ValueError("ต้องกำหนด NDCS_SECRET_KEY เมื่อทำงานในโหมด production")
        secret_key = DEV_INSECURE_SECRET_KEY

    # ใน production ค่าเริ่มต้น Secure Cookie เป็น True; ใน development เป็น False (HTTP localhost)
    cookie_secure = _parse_bool(
        os.getenv("NDCS_SESSION_COOKIE_SECURE"),
        default=(env == "production"),
    )

    return AppConfig(
        base_dir=BASE_DIR,
        env=env,
        host=os.getenv("NDCS_HOST", "127.0.0.1").strip() or "127.0.0.1",
        port=_parse_int(os.getenv("NDCS_PORT"), 5000),
        debug=debug,
        db_path=db_path,
        key_path=key_path,
        secret_key=secret_key,
        fernet_key=os.getenv("NDCS_FERNET_KEY", "").strip(),
        session_cookie_secure=cookie_secure,
        session_cookie_httponly=True,  # บังคับ HttpOnly เสมอเพื่อความปลอดภัย
        session_cookie_samesite="Lax",
        session_lifetime_minutes=_parse_int(
            os.getenv("NDCS_SESSION_LIFETIME_MINUTES"), 60
        ),
        ssh_timeout=_parse_int(os.getenv("NDCS_SSH_TIMEOUT"), 15),
        ssh_idle_timeout_minutes=_parse_int(
            os.getenv("NDCS_SSH_IDLE_TIMEOUT_MINUTES"), 30
        ),
        login_max_attempts=_parse_int(os.getenv("NDCS_LOGIN_MAX_ATTEMPTS"), 5),
        login_lockout_seconds=_parse_int(os.getenv("NDCS_LOGIN_LOCKOUT_SECONDS"), 300),
        setup_token=os.getenv("NDCS_SETUP_TOKEN", "").strip(),
        trust_proxy=_parse_bool(os.getenv("NDCS_TRUST_PROXY"), default=False),
        ssh_strict_host_key=_parse_bool(os.getenv("NDCS_SSH_STRICT_HOST_KEY"), default=True),
        known_hosts_path=_resolve_path(
            os.getenv("NDCS_KNOWN_HOSTS_PATH"), ("data", "known_hosts"), base_dir=BASE_DIR
        ),
    )
