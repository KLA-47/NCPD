"""
ตัวจัดการ SSH Session แบบ Stateful (Option 1: Keep session open per Connect)
- แยก session ตาม (admin_id, tab_id) เพื่อรองรับการเปิดหลายแท็บพร้อมกัน
- ใช้ per-device Lock (host:port) ป้องกันคำสั่งชนกันบนอุปกรณ์เดียวกัน
- มี Background Timer คอยเรียก cleanup_expired() และปิดตัวลงอย่างสะอาดเมื่อ shutdown
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import re
import secrets
import threading
import time
from typing import Any

from core.netmiko_wrapper import (
    DeviceConnectionError,
    ExecutionResult,
    NetmikoClient,
)
from core.host_keys import HostKeyStore
from core.validation import v_host, v_port

TAB_ID_RE = re.compile(r"\A[A-Za-z0-9_\-]{1,64}\Z")


def validate_tab_id(raw_tab_id: Any) -> str:
    """ตรวจสอบและคืนค่า tab_id (ค่าเริ่มต้นคือ 'default')"""
    if raw_tab_id is None:
        return "default"
    if not isinstance(raw_tab_id, str):
        raise ValueError("tab_id ไม่ถูกต้อง")
    cleaned = raw_tab_id.strip()
    if not cleaned:
        return "default"
    if not TAB_ID_RE.match(cleaned):
        raise ValueError("tab_id ใช้ได้เฉพาะ A-Z a-z 0-9 _ - (ไม่เกิน 64 ตัวอักษร)")
    return cleaned


@dataclass
class ManagedSession:
    """ข้อมูล SSH Session ที่เปิดใช้งานอยู่ต่อ 1 แท็บ"""

    session_id: str
    admin_id: int
    tab_id: str
    client: NetmikoClient
    device_id: int | None
    hostname: str
    host: str
    port: int
    device_label: str
    device_key: str
    last_used_at: float = field(default_factory=time.monotonic)


class SSHSessionManager:
    """
    จัดการ SSH Session Pool ในหน่วยความจำ:
    - คีย์ด้วย (admin_id, tab_id) เพื่อให้ 1 admin เชื่อมต่อหลายอุปกรณ์ข้ามแท็บได้
    - ใช้ per-device Lock (host:port) เพื่อ serialize คำสั่งที่ส่งไปยังอุปกรณ์เดียวกัน
    - มี background cleanup timer ปิด session ที่หมด idle timeout
    """

    def __init__(
        self,
        ssh_timeout: int = 15,
        idle_timeout_minutes: int = 30,
        cleanup_interval_seconds: float = 30.0,
        client_factory: Callable[[int], NetmikoClient] | None = None,
        host_key_store: HostKeyStore | None = None,
    ) -> None:
        self.ssh_timeout = ssh_timeout
        self.host_key_store = host_key_store
        self.idle_timeout_seconds = max(1.0, float(idle_timeout_minutes) * 60.0)
        self._cleanup_interval = float(cleanup_interval_seconds)
        self._client_factory = client_factory or (lambda t: NetmikoClient(timeout=t))
        self._registry_lock = threading.Lock()
        self._sessions: dict[tuple[int, str], ManagedSession] = {}
        self._device_locks: dict[str, threading.Lock] = {}
        self._stop_event = threading.Event()
        self._cleanup_thread: threading.Thread | None = None
        if self._cleanup_interval > 0:
            self._cleanup_thread = threading.Thread(
                target=self._cleanup_loop,
                name="ndcs-ssh-cleanup",
                daemon=True,
            )
            self._cleanup_thread.start()

    def _cleanup_loop(self) -> None:
        while not self._stop_event.wait(self._cleanup_interval):
            self.cleanup_expired()

    def _get_device_lock(self, device_key: str) -> threading.Lock:
        with self._registry_lock:
            lock = self._device_locks.get(device_key)
            if lock is None:
                lock = threading.Lock()
                self._device_locks[device_key] = lock
            return lock

    def cleanup_expired(self) -> int:
        """ปิดและลบ session ที่ไม่มีการใช้งานเกิน idle timeout"""
        now = time.monotonic()
        expired: list[ManagedSession] = []
        with self._registry_lock:
            for key, entry in list(self._sessions.items()):
                if now - entry.last_used_at > self.idle_timeout_seconds:
                    expired.append(self._sessions.pop(key))
        for entry in expired:
            entry.client.disconnect()
        return len(expired)

    def connect(
        self,
        admin_id: int,
        host: str,
        port: int | str,
        username: str,
        password: str,
        device_label: str,
        tab_id: str = "default",
        secret: str | None = None,
        trust_fingerprint: str | None = None,
        allow_replace_host_key: bool = False,
    ) -> ManagedSession:
        """
        เปิด SSH Session ใหม่สำหรับ (admin_id, tab_id) ภายใต้ per-device lock
        ถ้ามี host_key_store จะตรวจ Host Key ก่อนส่งรหัสผ่านไปยังอุปกรณ์
        """
        clean_tab = validate_tab_id(tab_id)
        self.cleanup_expired()
        clean_host = v_host(host)
        clean_port = v_port(port)
        device_key = f"{clean_host}:{clean_port}"
        dev_lock = self._get_device_lock(device_key)

        # ปิด session เดิมในแท็บเดียวกัน (ถ้ามี) ก่อนเชื่อมต่อใหม่
        self.disconnect(admin_id=admin_id, tab_id=clean_tab)

        with dev_lock:
            known_hosts_file: str | None = None
            if self.host_key_store is not None:
                self.host_key_store.verify(
                    clean_host,
                    clean_port,
                    self.ssh_timeout,
                    trust_fingerprint=trust_fingerprint,
                    allow_replace=allow_replace_host_key,
                )
                known_hosts_file = str(self.host_key_store.path)
            client = self._client_factory(self.ssh_timeout)
            hostname = client.connect(
                host=clean_host,
                port=clean_port,
                username=username,
                password=password,
                device_type=device_label,
                secret=secret,
                timeout=self.ssh_timeout,
                known_hosts_file=known_hosts_file,
            )
            sid = secrets.token_urlsafe(24)
            entry = ManagedSession(
                session_id=sid,
                admin_id=admin_id,
                tab_id=clean_tab,
                client=client,
                device_id=None,
                hostname=hostname,
                host=clean_host,
                port=clean_port,
                device_label=device_label,
                device_key=device_key,
            )
            with self._registry_lock:
                self._sessions[(admin_id, clean_tab)] = entry
            return entry

    def set_device_id(self, admin_id: int, tab_id: str, device_id: int | None) -> None:
        clean_tab = validate_tab_id(tab_id)
        with self._registry_lock:
            entry = self._sessions.get((admin_id, clean_tab))
            if entry is not None:
                entry.device_id = device_id

    def get_session(self, admin_id: int, tab_id: str = "default") -> ManagedSession:
        clean_tab = validate_tab_id(tab_id)
        with self._registry_lock:
            entry = self._sessions.get((admin_id, clean_tab))
        if entry is None:
            raise DeviceConnectionError("ยังไม่ได้เชื่อมต่ออุปกรณ์ กรุณากด Connect ก่อน")
        return entry

    def execute(
        self,
        admin_id: int,
        tab_id: str,
        action_name: str,
        values: Mapping[str, Any],
        read_timeout: int = 60,
    ) -> tuple[ManagedSession, ExecutionResult]:
        """รันคำสั่งบน session ของ (admin_id, tab_id) ภายใต้ per-device lock"""
        clean_tab = validate_tab_id(tab_id)
        self.cleanup_expired()
        entry = self.get_session(admin_id, clean_tab)
        dev_lock = self._get_device_lock(entry.device_key)

        with dev_lock:
            entry = self.get_session(admin_id, clean_tab)
            try:
                result = entry.client.execute_action(
                    action_name=action_name,
                    values=values,
                    read_timeout=read_timeout,
                )
            except DeviceConnectionError:
                with self._registry_lock:
                    self._sessions.pop((admin_id, clean_tab), None)
                raise
            entry.last_used_at = time.monotonic()
            return entry, result

    def disconnect(self, admin_id: int, tab_id: str = "default") -> bool:
        """ปิด SSH Session ของ (admin_id, tab_id) และลบออกจาก pool"""
        clean_tab = validate_tab_id(tab_id)
        with self._registry_lock:
            entry = self._sessions.pop((admin_id, clean_tab), None)
        if entry is None:
            return False

        dev_lock = self._get_device_lock(entry.device_key)
        with dev_lock:
            entry.client.disconnect()
        return True

    def disconnect_admin_sessions(self, admin_id: int) -> int:
        """ปิด SSH Session ทั้งหมดของผู้ดูแลระบบรายนี้ (ทุกแท็บ)"""
        removed: list[ManagedSession] = []
        with self._registry_lock:
            for key, entry in list(self._sessions.items()):
                if key[0] == admin_id:
                    removed.append(self._sessions.pop(key))
        for entry in removed:
            dev_lock = self._get_device_lock(entry.device_key)
            with dev_lock:
                entry.client.disconnect()
        return len(removed)

    def get_status(self, admin_id: int, tab_id: str = "default") -> dict[str, Any]:
        """คืนสถานะการเชื่อมต่อปัจจุบันของแท็บ"""
        clean_tab = validate_tab_id(tab_id)
        self.cleanup_expired()
        with self._registry_lock:
            entry = self._sessions.get((admin_id, clean_tab))
        if entry is None:
            return {"connected": False, "tab_id": clean_tab}
        if not entry.client.is_connected():
            self.disconnect(admin_id=admin_id, tab_id=clean_tab)
            return {"connected": False, "tab_id": clean_tab}
        return {
            "connected": True,
            "tab_id": clean_tab,
            "hostname": entry.hostname,
            "host": entry.host,
            "port": entry.port,
            "device_type": entry.device_label,
            "vendor": entry.client.vendor,
        }

    def list_sessions(self, admin_id: int) -> list[dict[str, Any]]:
        """รายการ SSH Session ที่เปิดอยู่ทั้งหมดของผู้ดูแลรายนี้ (ทุกแท็บ) สำหรับส่งคำสั่งหลายอุปกรณ์"""
        self.cleanup_expired()
        with self._registry_lock:
            entries = [e for (aid, _tab), e in self._sessions.items() if aid == admin_id]
        return [
            {
                "tab_id": e.tab_id,
                "hostname": e.hostname,
                "host": e.host,
                "port": e.port,
                "device_type": e.device_label,
                "vendor": e.client.vendor,
            }
            for e in sorted(entries, key=lambda x: (x.hostname, x.host, x.port))
        ]

    def close_all(self) -> None:
        """หยุด background timer และปิดทุก SSH Session เมื่อปิดเซิร์ฟเวอร์"""
        self._stop_event.set()
        if self._cleanup_thread is not None and self._cleanup_thread.is_alive():
            self._cleanup_thread.join(timeout=2.0)
        with self._registry_lock:
            entries = list(self._sessions.values())
            self._sessions.clear()
        for entry in entries:
            entry.client.disconnect()
