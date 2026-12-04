"""
โมดูลสร้างชุดคำสั่ง CLI (Command Builders) สำหรับอุปกรณ์ Cisco IOS/IOS-XE และ MikroTik RouterOS
แยกออกจาก GUI เพื่อให้นำไปใช้ซ้ำในเว็บแอปพลิเคชันและทดสอบด้วย Unit Test ได้โดยตรง
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from core.validation import (
    v_description,
    v_hostname,
    v_interfaces,
    v_ip,
    v_mask,
    v_network_pair,
    v_state,
    v_vendor,
    v_vlan_id,
    v_vlan_name,
)

# ชื่ออุปกรณ์ที่แสดง -> (netmiko device_type, vendor)
DEVICE_TYPES: dict[str, tuple[str, str]] = {
    "Cisco IOS": ("cisco_ios", "cisco"),
    "Cisco IOS-XE": ("cisco_xe", "cisco"),
    "MikroTik RouterOS": ("mikrotik_routeros", "mikrotik"),
}

# รายการคำสั่ง Show แบบ Allowlist แยกตามยี่ห้อ
SHOW_COMMANDS: dict[str, dict[str, str]] = {
    "show version": {"cisco": "show version", "mikrotik": "/system resource print"},
    "show interfaces": {"cisco": "show interfaces", "mikrotik": "/interface print detail"},
    "show ip interface brief": {"cisco": "show ip interface brief", "mikrotik": "/ip address print"},
    "show ip route": {"cisco": "show ip route", "mikrotik": "/ip route print"},
    "show vlan brief": {"cisco": "show vlan brief", "mikrotik": "/interface vlan print"},
    "show running-config": {"cisco": "show running-config", "mikrotik": "/export"},
}


def _require_field(values: Mapping[str, Any], key: str, label: str) -> Any:
    """ดึงค่าฟิลด์จาก dict พร้อมตรวจสอบว่ามีอยู่จริง"""
    if not isinstance(values, Mapping) or key not in values:
        raise ValueError(f"กรุณาระบุ {label}")
    return values[key]


def _no_mikrotik(vendor: str) -> None:
    """ปฏิเสธ Action ที่ยังไม่รองรับบน MikroTik RouterOS"""
    if vendor == "mikrotik":
        raise ValueError("Action นี้ยังไม่รองรับกับ MikroTik RouterOS")


def build_create_vlan(values: Mapping[str, Any], vendor: str) -> list[str]:
    """สร้างคำสั่งสร้าง VLAN (รองรับเฉพาะ Cisco)"""
    checked_vendor = v_vendor(vendor)
    _no_mikrotik(checked_vendor)
    vid = v_vlan_id(_require_field(values, "vlan_id", "VLAN ID"))
    name = v_vlan_name(_require_field(values, "vlan_name", "VLAN Name"))
    return [f"vlan {vid}", f"name {name}"]


def build_delete_vlan(values: Mapping[str, Any], vendor: str) -> list[str]:
    """สร้างคำสั่งลบ VLAN (รองรับเฉพาะ Cisco)"""
    checked_vendor = v_vendor(vendor)
    _no_mikrotik(checked_vendor)
    vid = v_vlan_id(_require_field(values, "vlan_id", "VLAN ID"))
    return [f"no vlan {vid}"]


def build_access_port(values: Mapping[str, Any], vendor: str) -> list[str]:
    """สร้างคำสั่งกำหนด Access Port เข้า VLAN (รองรับเฉพาะ Cisco)"""
    checked_vendor = v_vendor(vendor)
    _no_mikrotik(checked_vendor)
    vid = v_vlan_id(_require_field(values, "vlan_id", "VLAN ID"))
    ifaces = v_interfaces(_require_field(values, "interface", "Interface"))
    cmds: list[str] = []
    for iface in ifaces:
        cmds.extend([f"interface {iface}", "switchport mode access", f"switchport access vlan {vid}"])
    return cmds


def build_interface_ip(values: Mapping[str, Any], vendor: str) -> list[str]:
    """สร้างคำสั่งตั้งค่า IP Address ให้ Interface (ครั้งละ 1 พอร์ต)"""
    checked_vendor = v_vendor(vendor)
    ip = v_ip(_require_field(values, "ip", "IP Address"))
    mask, prefix = v_mask(_require_field(values, "mask", "Subnet Mask"))
    ifaces = v_interfaces(_require_field(values, "interface", "Interface"))
    if len(ifaces) != 1:
        raise ValueError("การตั้งค่า IP ทำได้ครั้งละ 1 Interface")
    if checked_vendor == "mikrotik":
        return [f"/ip address add address={ip}/{prefix} interface={ifaces[0]}"]
    return [f"interface {ifaces[0]}", f"ip address {ip} {mask}"]


def build_shutdown(values: Mapping[str, Any], vendor: str) -> list[str]:
    """สร้างคำสั่งปิด/เปิดใช้งาน Interface"""
    checked_vendor = v_vendor(vendor)
    ifaces = v_interfaces(_require_field(values, "interface", "Interface"))
    state = v_state(_require_field(values, "state", "State"))
    down = state == "shutdown"
    cmds: list[str] = []
    for iface in ifaces:
        if checked_vendor == "mikrotik":
            cmds.append(f"/interface {'disable' if down else 'enable'} {iface}")
        else:
            cmds.extend([f"interface {iface}", "shutdown" if down else "no shutdown"])
    return cmds


def build_hostname(values: Mapping[str, Any], vendor: str) -> list[str]:
    """สร้างคำสั่งเปลี่ยนชื่ออุปกรณ์ (Hostname)"""
    checked_vendor = v_vendor(vendor)
    name = v_hostname(_require_field(values, "hostname", "Hostname"))
    if checked_vendor == "mikrotik":
        return [f"/system identity set name={name}"]
    return [f"hostname {name}"]


def build_description(values: Mapping[str, Any], vendor: str) -> list[str]:
    """สร้างคำสั่งตั้งค่าคำอธิบาย Interface"""
    checked_vendor = v_vendor(vendor)
    desc = v_description(_require_field(values, "description", "Description"))
    ifaces = v_interfaces(_require_field(values, "interface", "Interface"))
    cmds: list[str] = []
    for iface in ifaces:
        if checked_vendor == "mikrotik":
            cmds.append(f'/interface set {iface} comment="{desc}"')
        else:
            cmds.extend([f"interface {iface}", f"description {desc}"])
    return cmds


def build_static_route(values: Mapping[str, Any], vendor: str) -> list[str]:
    """สร้างคำสั่งเพิ่ม Static Route พร้อมตรวจสอบความสอดคล้องของ Network/Mask"""
    checked_vendor = v_vendor(vendor)
    net, mask, prefix = v_network_pair(
        _require_field(values, "network", "Network"),
        _require_field(values, "mask", "Subnet Mask"),
    )
    nh = v_ip(_require_field(values, "next_hop", "Next Hop"), "Next Hop")
    if checked_vendor == "mikrotik":
        return [f"/ip route add dst-address={net}/{prefix} gateway={nh}"]
    return [f"ip route {net} {mask} {nh}"]


def build_show(values: Mapping[str, Any], vendor: str) -> list[str]:
    """สร้างคำสั่ง Show จาก Allowlist เท่านั้น"""
    checked_vendor = v_vendor(vendor)
    raw_cmd = _require_field(values, "command", "Command")
    if not isinstance(raw_cmd, str):
        raise ValueError("Command ต้องเป็นข้อความ")
    cmd_key = raw_cmd.strip()
    if cmd_key not in SHOW_COMMANDS:
        raise ValueError(f"ไม่รองรับคำสั่ง Show: '{raw_cmd}'")
    return [SHOW_COMMANDS[cmd_key][checked_vendor]]


def build_save_config(values: Mapping[str, Any], vendor: str) -> list[str]:
    """บันทึก running-config ลง startup-config (Cisco) - MikroTik บันทึกอัตโนมัติอยู่แล้ว"""
    checked_vendor = v_vendor(vendor)
    if checked_vendor == "mikrotik":
        raise ValueError("MikroTik RouterOS บันทึกค่าอัตโนมัติ ไม่ต้องสั่ง Save Config")
    return ["write memory"]


IFACE_HINT = "เช่น Gi0/1, Gi0/2"

# โครงสร้าง Action ทั้งหมด (key "save" = ใช้ save_config ของ Netmiko แทน send_config_set)
ACTIONS: dict[str, dict[str, Any]] = {
    "Create VLAN": {
        "fields": [
            ("vlan_id", "VLAN ID", "entry", "", ""),
            ("vlan_name", "VLAN Name", "entry", "", ""),
        ],
        "build": build_create_vlan,
        "show": False,
    },
    "Delete VLAN": {
        "fields": [("vlan_id", "VLAN ID", "entry", "", "")],
        "build": build_delete_vlan,
        "show": False,
    },
    "Assign Access Port to VLAN": {
        "fields": [
            ("interface", "Interface", "entry", "", IFACE_HINT),
            ("vlan_id", "VLAN ID", "entry", "", ""),
        ],
        "build": build_access_port,
        "show": False,
    },
    "Configure Interface IP": {
        "fields": [
            ("interface", "Interface", "entry", "", "เช่น Gi0/0"),
            ("ip", "IP Address", "entry", "", ""),
            ("mask", "Subnet Mask", "entry", "255.255.255.0", ""),
        ],
        "build": build_interface_ip,
        "show": False,
    },
    "Shutdown / No Shutdown": {
        "fields": [
            ("interface", "Interface", "entry", "", IFACE_HINT),
            ("state", "State", "combo", ["shutdown", "no shutdown"], ""),
        ],
        "build": build_shutdown,
        "show": False,
    },
    "Set Hostname": {
        "fields": [("hostname", "Hostname", "entry", "", "")],
        "build": build_hostname,
        "show": False,
    },
    "Set Interface Description": {
        "fields": [
            ("interface", "Interface", "entry", "", IFACE_HINT),
            ("description", "Description", "entry", "", ""),
        ],
        "build": build_description,
        "show": False,
    },
    "Static Route": {
        "fields": [
            ("network", "Network", "entry", "", ""),
            ("mask", "Subnet Mask", "entry", "255.255.255.0", ""),
            ("next_hop", "Next Hop", "entry", "", ""),
        ],
        "build": build_static_route,
        "show": False,
    },
    "Show Command": {
        "fields": [("command", "Command", "combo", list(SHOW_COMMANDS), "")],
        "build": build_show,
        "show": True,
    },
    "Save Config": {
        "fields": [],
        "build": build_save_config,
        "show": False,
        "save": True,
    },
}


def is_save_action(action_name: str) -> bool:
    """Action นี้เป็นการบันทึก config ถาวร (write memory) หรือไม่"""
    return bool(ACTIONS.get(action_name, {}).get("save"))


def build_action_commands(
    action_name: str,
    values: Mapping[str, Any],
    vendor: str,
) -> tuple[list[str], bool]:
    """ตรวจสอบ Action และคืนค่า (รายการคำสั่ง CLI, เป็นคำสั่ง show หรือไม่)"""
    if action_name not in ACTIONS:
        raise ValueError(f"ไม่พบ Action: '{action_name}'")
    spec = ACTIONS[action_name]
    cmds = spec["build"](values, vendor)
    return cmds, bool(spec["show"])
