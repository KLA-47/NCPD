"""
โมดูลตรวจสอบความถูกต้องของข้อมูล (Input Validation) สำหรับระบบ NDCS
ป้องกันทั้งข้อมูลผิดรูปแบบและการแทรกคำสั่ง (Command / Newline Injection)
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

# ใช้ \Z แทน $ เพื่อไม่ให้ Python regex ยอมรับ \n ต่อท้ายสตริง
HOST_RE = re.compile(
    r"\A(?=.{1,253}\Z)"
    r"([A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)"
    r"(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\Z"
)
# ใช้ช่องว่าง ASCII เดียว ( ?) แทน \s? เพื่อป้องกัน \n, \r, \t แทรกกลางชื่อ Interface
IFACE_RE = re.compile(r"\A[A-Za-z][A-Za-z\-]* ?\d+(/\d+)*(\.\d+)?\Z")
VLAN_NAME_RE = re.compile(r"\A[A-Za-z0-9_\-]{1,32}\Z")
HOSTNAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9\-]{0,62}\Z")

# อักขระควบคุม (CR, LF, NUL, Tab ฯลฯ) และอักขระที่เสี่ยงต่อการแทรกคำสั่ง CLI
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_DANGEROUS_DESC_CHARS_RE = re.compile(r'[;|`$\[\]{}<>\\"?]')

SUPPORTED_VENDORS = frozenset({"cisco", "mikrotik"})
VALID_SHUTDOWN_STATES = frozenset({"shutdown", "no shutdown"})


def _require_clean_str(value: Any, label: str) -> str:
    """ตรวจสอบว่าเป็นสตริงและไม่มีอักขระควบคุม (ป้องกัน Newline/Control Injection)"""
    if not isinstance(value, str):
        raise ValueError(f"{label} ต้องเป็นข้อความ")
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError(f"{label} มีอักขระควบคุมที่ไม่ได้รับอนุญาต")
    return value.strip()


def v_vendor(vendor: Any) -> str:
    """ตรวจสอบ vendor ให้อยู่ในรายการที่รองรับ"""
    cleaned = _require_clean_str(vendor, "Vendor").lower()
    if cleaned not in SUPPORTED_VENDORS:
        raise ValueError(f"ไม่รองรับ Vendor: '{vendor}'")
    return cleaned


def v_host(value: Any, label: str = "IP / Hostname") -> str:
    """ตรวจสอบ IPv4 Address หรือ Hostname/FQDN สำหรับการเชื่อมต่อ SSH"""
    raw = _require_clean_str(value, label)
    if not raw or not HOST_RE.match(raw):
        raise ValueError(f"{label} ไม่ถูกต้อง: '{value}'")
    return raw


def v_port(value: Any, label: str = "Port") -> int:
    """ตรวจสอบพอร์ต SSH (1 - 65535)"""
    if isinstance(value, bool):
        raise ValueError(f"{label} ต้องเป็นตัวเลข 1 - 65535")
    if isinstance(value, int):
        port = value
    else:
        raw = _require_clean_str(value, label)
        if not raw.isascii() or not raw.isdigit():
            raise ValueError(f"{label} ต้องเป็นตัวเลข 1 - 65535")
        port = int(raw)
    if not 1 <= port <= 65535:
        raise ValueError(f"{label} ต้องเป็นตัวเลข 1 - 65535")
    return port


def v_ip(value: Any, label: str = "IP Address") -> str:
    """ตรวจสอบรูปแบบ IPv4 Address"""
    raw = _require_clean_str(value, label)
    try:
        return str(ipaddress.IPv4Address(raw))
    except ValueError as exc:
        raise ValueError(f"{label} ไม่ถูกต้อง: '{value}'") from exc


def v_mask(value: Any) -> tuple[str, int]:
    """รับ 255.255.255.0 หรือ /24 หรือ 24 แล้วคืนค่า (dotted_mask, prefixlen)"""
    raw = _require_clean_str(value, "Subnet Mask").lstrip("/")
    if not raw:
        raise ValueError(f"Subnet Mask ไม่ถูกต้อง: '{value}'")
    try:
        net = ipaddress.IPv4Network(f"0.0.0.0/{raw}")
    except ValueError as exc:
        raise ValueError(f"Subnet Mask ไม่ถูกต้อง: '{value}'") from exc
    return str(net.netmask), net.prefixlen


def v_network_pair(network: Any, mask: Any) -> tuple[str, str, int]:
    """ตรวจสอบความสอดคล้องระหว่าง Network Address กับ Subnet Mask"""
    net_ip = v_ip(network, "Network")
    dotted_mask, prefix = v_mask(mask)
    try:
        ipaddress.IPv4Network(f"{net_ip}/{prefix}", strict=True)
    except ValueError as exc:
        raise ValueError(f"Network {net_ip} ไม่ตรงกับ Subnet Mask {dotted_mask}") from exc
    return net_ip, dotted_mask, prefix


def v_vlan_id(value: Any) -> int:
    """ตรวจสอบ VLAN ID (1 - 4094)"""
    if isinstance(value, bool):
        raise ValueError("VLAN ID ต้องเป็นตัวเลข 1 - 4094")
    if isinstance(value, int):
        vid = value
    else:
        raw = _require_clean_str(value, "VLAN ID")
        if not raw.isascii() or not raw.isdigit():
            raise ValueError("VLAN ID ต้องเป็นตัวเลข 1 - 4094")
        vid = int(raw)
    if not 1 <= vid <= 4094:
        raise ValueError("VLAN ID ต้องเป็นตัวเลข 1 - 4094")
    return vid


def v_vlan_name(value: Any) -> str:
    """ตรวจสอบชื่อ VLAN (A-Z, a-z, 0-9, _, - ความยาว 1-32 ตัวอักษร)"""
    name = _require_clean_str(value, "VLAN Name")
    if not VLAN_NAME_RE.match(name):
        raise ValueError(
            "VLAN Name ใช้ได้เฉพาะ A-Z a-z 0-9 _ - (ไม่เกิน 32 ตัวอักษร ห้ามเว้นวรรค)"
        )
    return name


def v_interfaces(value: Any) -> list[str]:
    """ตรวจสอบชื่อ Interface รองรับหลายพอร์ตคั่นด้วยเครื่องหมายจุลภาค (,)"""
    raw = _require_clean_str(value, "Interface")
    items = [item.strip() for item in raw.split(",") if item.strip()]
    if not items:
        raise ValueError("กรุณาระบุ Interface")
    for item in items:
        if not IFACE_RE.match(item):
            raise ValueError(f"ชื่อ Interface ไม่ถูกต้อง: '{item}'")
    return items


def v_hostname(value: Any) -> str:
    """ตรวจสอบ Hostname (A-Z, a-z, 0-9, - ความยาว 1-63 ตัวอักษร)"""
    name = _require_clean_str(value, "Hostname")
    if not HOSTNAME_RE.match(name):
        raise ValueError("Hostname ใช้ได้เฉพาะ A-Z a-z 0-9 - (ห้ามเว้นวรรค)")
    return name


def v_description(value: Any) -> str:
    """ตรวจสอบคำอธิบาย Interface (ไม่ว่าง, ไม่เกิน 200 ตัวอักษร, ไร้อักขระอันตราย)"""
    desc = _require_clean_str(value, "Description")
    if not desc or len(desc) > 200:
        raise ValueError("Description ต้องไม่ว่าง และไม่เกิน 200 ตัวอักษร")
    if _DANGEROUS_DESC_CHARS_RE.search(desc):
        raise ValueError("Description มีอักขระที่ไม่ได้รับอนุญาต")
    return desc


def v_state(value: Any) -> str:
    """ตรวจสอบสถานะพอร์ตให้อยู่ใน allowlist (shutdown / no shutdown)"""
    state = _require_clean_str(value, "State").lower()
    if state not in VALID_SHUTDOWN_STATES:
        raise ValueError("State ต้องเป็น 'shutdown' หรือ 'no shutdown'")
    return state
