"""
สร้างบัญชีผู้ดูแลระบบ NDCS จากเครื่อง Server โดยตรง (ไม่ต้องเปิดหน้าเว็บ)
ใช้สำหรับสร้าง Owner คนแรกก่อนเปิดระบบให้เข้าถึงผ่านอินเทอร์เน็ต

ตัวอย่าง:
    python scripts/create_admin.py --username owner --name "Network Owner"
    python scripts/create_admin.py --username staff1 --name "Staff One" --role admin
"""

from __future__ import annotations

import argparse
from getpass import getpass
from pathlib import Path
import sys

# ให้ import โมดูลของโปรเจกต์ได้เมื่อรันจากโฟลเดอร์ใดก็ได้
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import load_config  # noqa: E402
from db.database import ROLE_ADMIN, ROLE_OWNER, Database  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="สร้างบัญชีผู้ดูแลระบบ NDCS")
    parser.add_argument("--username", required=True, help="ชื่อผู้ใช้ (3-50 ตัวอักษร)")
    parser.add_argument("--name", required=True, help="ชื่อ-นามสกุล")
    parser.add_argument(
        "--role",
        choices=[ROLE_OWNER, ROLE_ADMIN],
        default=ROLE_ADMIN,
        help="สิทธิ์ของบัญชี (บัญชีแรกของระบบจะเป็น owner เสมอ)",
    )
    args = parser.parse_args(argv)

    password = getpass("Password: ")
    confirm = getpass("Confirm Password: ")
    if password != confirm:
        print("Error: Password และ Confirm ไม่ตรงกัน", file=sys.stderr)
        return 1

    cfg = load_config()
    db = Database(db_path=cfg.db_path, fernet_key=cfg.fernet_key, key_path=cfg.key_path)
    try:
        admin_id = db.create_admin(args.username, password, args.name, role=args.role)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    created = db.get_admin(admin_id) or {}
    print(f"สร้างบัญชีสำเร็จ: {created.get('username')} (role={created.get('role')}, id={admin_id})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
