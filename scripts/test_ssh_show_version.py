"""
สคริปต์ทดสอบเชื่อมต่อ SSH ด้วย Netmiko และสั่ง show version (หรือเทียบเท่า)
ใช้งานสำหรับทดสอบการเชื่อมต่อก่อนใช้งานระบบ NDCS เต็มรูปแบบ
"""

from __future__ import annotations

import argparse
from getpass import getpass
import sys

from netmiko import (
    ConnectHandler,
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)

# แมปชื่อย่อให้ตรงกับ device_type ของ Netmiko
SUPPORTED_DEVICE_TYPES = {
    "cisco_ios": "cisco_ios",
    "cisco_xe": "cisco_xe",
    "mikrotik_routeros": "mikrotik_routeros",
}

# คำสั่งตรวจสอบเวอร์ชันแยกตามยี่ห้อ (Allowlist)
VERSION_COMMAND = {
    "cisco_ios": "show version",
    "cisco_xe": "show version",
    "mikrotik_routeros": "/system resource print",
}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="ทดสอบ SSH เข้าอุปกรณ์เครือข่ายด้วย Netmiko แล้วรัน show version"
    )
    parser.add_argument("--host", required=True, help="IP Address ของอุปกรณ์ (เช่น 192.168.1.1)")
    parser.add_argument("--port", type=int, default=22, help="พอร์ต SSH (ค่าเริ่มต้น: 22)")
    parser.add_argument("--user", required=True, help="ชื่อผู้ใช้ SSH")
    parser.add_argument(
        "--type",
        dest="device_type",
        choices=sorted(SUPPORTED_DEVICE_TYPES.keys()),
        default="cisco_ios",
        help="ชนิดอุปกรณ์ (ค่าเริ่มต้น: cisco_ios)",
    )
    parser.add_argument("--secret", action="store_true", help="ถาม enable secret เพิ่ม (สำหรับ Cisco)")
    args = parser.parse_args()

    # รับรหัสผ่านแบบซ่อนตัวอักษร ไม่ hardcode ในโค้ด
    password = getpass(f"SSH Password สำหรับ {args.user}@{args.host}: ")
    enable_secret = getpass("Enable Secret (ปล่อยว่างได้): ") if args.secret else ""

    device_params = {
        "device_type": SUPPORTED_DEVICE_TYPES[args.device_type],
        "host": args.host,
        "port": args.port,
        "username": args.user,
        "password": password,
        "timeout": 15,
    }
    if enable_secret:
        device_params["secret"] = enable_secret

    cmd = VERSION_COMMAND[args.device_type]
    print(f"\n[INFO] กำลังเชื่อมต่อ {args.host}:{args.port} ({args.device_type})...")

    try:
        with ConnectHandler(**device_params) as conn:
            if enable_secret and args.device_type in {"cisco_ios", "cisco_xe"}:
                conn.enable()
            print("[INFO] เชื่อมต่อสำเร็จ กำลังส่งคำสั่ง:", cmd)
            output = conn.send_command(cmd)
            print("\n" + "=" * 60)
            print(output)
            print("=" * 60)
        print("[INFO] ปิดการเชื่อมต่อเรียบร้อย")
        return 0

    except NetmikoAuthenticationException:
        print("[ERROR] Authentication Failed: ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง")
        return 1
    except NetmikoTimeoutException:
        print(
            "[ERROR] Connection Timeout: ไม่สามารถเข้าถึงอุปกรณ์ได้ "
            "(ตรวจสอบ IP, Port 22, Routing/Firewall หรือบริการ SSH บนอุปกรณ์)"
        )
        return 2
    except Exception as exc:
        # แสดงเฉพาะประเภทข้อผิดพลาดเพื่อไม่ให้ข้อมูลลับหลุด
        print(f"[ERROR] เกิดข้อผิดพลาดระหว่างเชื่อมต่อ ({type(exc).__name__}): {exc}")
        return 3


if __name__ == "__main__":
    sys.exit(main())
