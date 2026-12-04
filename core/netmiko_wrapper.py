"""
โมดูลครอบการทำงานของ Netmiko (Netmiko Wrapper) สำหรับระบบ NDCS
จัดการการเชื่อมต่อ SSH, การรันคำสั่ง Show/Config และตรวจจับ Error จากอุปกรณ์
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import re
from typing import Any

from netmiko import ConnectHandler
from paramiko.ssh_exception import BadHostKeyException
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)

from core.builders import DEVICE_TYPES, build_action_commands, is_save_action
from core.validation import v_host, v_port, v_vendor

# ข้อความ error จากอุปกรณ์ (อ้างอิงจาก legacy/ndcs_tkinter.py)
CISCO_ERR_RE = re.compile(r"^\s*%\s.*$|Command rejected.*", re.MULTILINE)
MIKROTIK_ERR_RE = re.compile(
    r"^.*(failure:|bad command name|syntax error|expected end of command|no such item|invalid value).*$",
    re.MULTILINE | re.IGNORECASE,
)

# แมปย้อนกลับจาก netmiko device_type -> (device_type, vendor)
_DEVICE_TYPE_BY_CODE: dict[str, tuple[str, str]] = {
    code: (code, vendor) for code, vendor in DEVICE_TYPES.values()
}


class NetmikoWrapperError(Exception):
    """ข้อผิดพลาดพื้นฐานของ Netmiko Wrapper"""


class DeviceAuthError(NetmikoWrapperError):
    """ยืนยันตัวตนผ่าน SSH ไม่สำเร็จ"""


class DeviceTimeoutError(NetmikoWrapperError):
    """เชื่อมต่ออุปกรณ์เกินเวลาที่กำหนด"""


class DeviceConnectionError(NetmikoWrapperError, ConnectionError):
    """ยังไม่ได้เชื่อมต่อ หรือ Session SSH หลุด"""


@dataclass(frozen=True)
class ExecutionResult:
    """ผลลัพธ์จากการส่งคำสั่งไปยังอุปกรณ์เครือข่าย"""

    success: bool
    status: str
    commands: list[str]
    output: str
    errors: list[str] = field(default_factory=list)
    is_show: bool = False


def resolve_device_type(device_type_or_label: str) -> tuple[str, str]:
    """แปลงชื่อรุ่นใน UI หรือรหัส Netmiko ให้เป็น (netmiko_device_type, vendor)"""
    if not isinstance(device_type_or_label, str) or not device_type_or_label.strip():
        raise ValueError("กรุณาระบุชนิดอุปกรณ์")
    key = device_type_or_label.strip()
    if key in DEVICE_TYPES:
        return DEVICE_TYPES[key]
    if key in _DEVICE_TYPE_BY_CODE:
        return _DEVICE_TYPE_BY_CODE[key]
    raise ValueError(f"ไม่รองรับชนิดอุปกรณ์: '{device_type_or_label}'")


def detect_cli_errors(output: str, vendor: str) -> list[str]:
    """ตรวจหาข้อความปฏิเสธคำสั่งหรือ syntax error จากผลลัพธ์ของอุปกรณ์"""
    checked_vendor = v_vendor(vendor)
    if not output:
        return []
    err_re = CISCO_ERR_RE if checked_vendor == "cisco" else MIKROTIK_ERR_RE
    return [m.group(0).strip() for m in err_re.finditer(output) if m.group(0).strip()]


class NetmikoClient:
    """ตัวจัดการ Session SSH สำหรับอุปกรณ์เครือข่าย 1 เครื่อง"""

    def __init__(self, timeout: int = 15) -> None:
        self.default_timeout = timeout
        self.conn: Any = None
        self.host: str = ""
        self.port: int = 22
        self.device_type: str = ""
        self.vendor: str = ""

    def connect(
        self,
        host: str,
        port: int | str,
        username: str,
        password: str,
        device_type: str,
        secret: str | None = None,
        timeout: int | None = None,
        known_hosts_file: str | None = None,
    ) -> str:
        """
        เชื่อมต่อ SSH ไปยังอุปกรณ์และคืนค่า Hostname จาก prompt
        known_hosts_file: ถ้าระบุ จะตรวจ Host Key แบบ strict (ปฏิเสธ Key ที่ไม่อยู่ในไฟล์)
        """
        clean_host = v_host(host)
        clean_port = v_port(port)
        if not isinstance(username, str) or not username.strip():
            raise ValueError("กรุณากรอก User")
        if not isinstance(password, str) or not password:
            raise ValueError("กรุณากรอก Password")

        netmiko_type, vendor = resolve_device_type(device_type)
        effective_timeout = timeout if timeout is not None else self.default_timeout
        effective_secret = password if secret is None else secret

        params: dict[str, Any] = {
            "device_type": netmiko_type,
            "host": clean_host,
            "port": clean_port,
            "username": username.strip(),
            "password": password,
            "secret": effective_secret,
            "conn_timeout": min(10, effective_timeout),
            "auth_timeout": effective_timeout,
            "banner_timeout": effective_timeout,
            "timeout": max(30, effective_timeout),
        }
        if known_hosts_file:
            params.update(
                {
                    "ssh_strict": True,
                    "system_host_keys": False,
                    "alt_host_keys": True,
                    "alt_key_file": known_hosts_file,
                }
            )

        try:
            conn = ConnectHandler(**params)
            if vendor == "cisco" and not conn.check_enable_mode():
                conn.enable()
            prompt = conn.find_prompt() or ""
            hostname = prompt.strip("#>[] \t\r\n") or clean_host
        except NetmikoTimeoutException as exc:
            raise DeviceTimeoutError(
                f"Timeout - ไม่สามารถเชื่อมต่อ {clean_host}:{clean_port} ได้"
            ) from exc
        except NetmikoAuthenticationException as exc:
            raise DeviceAuthError(
                "Authentication Failed - User/Password ไม่ถูกต้อง"
            ) from exc
        except NetmikoWrapperError:
            raise
        except BadHostKeyException as exc:
            raise DeviceConnectionError(
                f"Host Key ของ {clean_host}:{clean_port} ไม่ตรงกับที่บันทึกไว้ - ยกเลิกการเชื่อมต่อ"
            ) from exc
        except Exception as exc:
            msg = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
            raise DeviceConnectionError(msg) from exc

        self.conn = conn
        self.host = clean_host
        self.port = clean_port
        self.device_type = netmiko_type
        self.vendor = vendor
        return hostname

    def is_connected(self) -> bool:
        """ตรวจสอบว่า Session SSH ยังเปิดใช้งานอยู่หรือไม่"""
        if self.conn is None:
            return False
        try:
            return bool(self.conn.is_alive())
        except Exception:
            return False

    def disconnect(self) -> None:
        """ปิดการเชื่อมต่อ SSH อย่างปลอดภัย"""
        conn, self.conn = self.conn, None
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:
                pass

    def execute_action(
        self,
        action_name: str,
        values: Mapping[str, Any],
        read_timeout: int = 60,
    ) -> ExecutionResult:
        """ตรวจสอบข้อมูล สร้างคำสั่ง และส่งไปยังอุปกรณ์ผ่าน Netmiko"""
        if not self.vendor:
            raise DeviceConnectionError("ยังไม่ได้เชื่อมต่ออุปกรณ์ กรุณา Connect ก่อน")

        cmds, is_show = build_action_commands(action_name, values, self.vendor)

        if self.conn is None:
            raise DeviceConnectionError("ยังไม่ได้เชื่อมต่ออุปกรณ์ กรุณา Connect ก่อน")
        if not self.is_connected():
            self.disconnect()
            raise DeviceConnectionError("Session หลุด กรุณา Connect ใหม่")

        if is_show:
            out = self.conn.send_command(cmds[0], read_timeout=read_timeout)
            return ExecutionResult(
                success=True,
                status="Success",
                commands=cmds,
                output=out,
                errors=[],
                is_show=True,
            )

        if is_save_action(action_name):
            out = self.conn.save_config()
        else:
            out = self.conn.send_config_set(cmds, cmd_verify=False, read_timeout=read_timeout)
        errors = detect_cli_errors(out, self.vendor)
        return ExecutionResult(
            success=not errors,
            status="Success" if not errors else "Fail",
            commands=cmds,
            output=out,
            errors=errors,
            is_show=False,
        )

    def __enter__(self) -> NetmikoClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.disconnect()
