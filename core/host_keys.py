"""
ตรวจสอบ SSH Host Key ของอุปกรณ์เครือข่ายแบบ Trust On First Use (TOFU)

ขั้นตอน:
1. ก่อน Login ด้วยรหัสผ่าน จะเปิด SSH Handshake (ยังไม่ส่ง username/password) เพื่ออ่าน Host Key ของอุปกรณ์
2. ถ้าไม่เคยรู้จักอุปกรณ์นี้ -> แจ้ง fingerprint ให้ผู้ใช้ยืนยันก่อน (HostKeyUnknownError)
3. ถ้าเคยรู้จักแต่ Key เปลี่ยน -> ปฏิเสธการเชื่อมต่อ (HostKeyMismatchError) ป้องกัน Man-in-the-Middle
4. Key ที่ยืนยันแล้วถูกเก็บในไฟล์ known_hosts (รูปแบบ OpenSSH) และส่งให้ Netmiko ตรวจซ้ำแบบ strict
"""

from __future__ import annotations

import base64
from collections.abc import Callable
import hashlib
import os
from pathlib import Path
import socket
import threading

import paramiko

from core.netmiko_wrapper import (
    DeviceConnectionError,
    DeviceTimeoutError,
    NetmikoWrapperError,
)

KeyFetcher = Callable[[str, int, int, "str | None"], paramiko.PKey]


class HostKeyError(NetmikoWrapperError):
    """ข้อผิดพลาดเกี่ยวกับ SSH Host Key"""

    def __init__(self, message: str, host: str, port: int, fingerprint: str, key_type: str) -> None:
        super().__init__(message)
        self.host = host
        self.port = port
        self.fingerprint = fingerprint
        self.key_type = key_type


class HostKeyUnknownError(HostKeyError):
    """อุปกรณ์ยังไม่เคยถูกยืนยัน Host Key (ต้องให้ผู้ใช้ยืนยัน fingerprint ก่อน)"""


class HostKeyMismatchError(HostKeyError):
    """Host Key ของอุปกรณ์ไม่ตรงกับที่เคยบันทึกไว้ (อาจถูกดักกลางทาง หรืออุปกรณ์ถูกติดตั้งใหม่)"""

    def __init__(
        self,
        message: str,
        host: str,
        port: int,
        fingerprint: str,
        key_type: str,
        known_fingerprints: list[str],
    ) -> None:
        super().__init__(message, host, port, fingerprint, key_type)
        self.known_fingerprints = known_fingerprints


def fingerprint(key: paramiko.PKey) -> str:
    """คืนค่า fingerprint แบบเดียวกับ OpenSSH: SHA256:<base64 ไม่มี padding>"""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def fetch_remote_key(
    host: str,
    port: int,
    timeout: int,
    preferred_type: str | None = None,
) -> paramiko.PKey:
    """ทำ SSH Handshake เพื่ออ่าน Host Key โดยยังไม่ยืนยันตัวตน (ไม่ส่งรหัสผ่าน)"""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except socket.timeout as exc:
        raise DeviceTimeoutError(f"Timeout - ไม่สามารถเชื่อมต่อ {host}:{port} ได้") from exc
    except OSError as exc:
        raise DeviceConnectionError(f"ไม่สามารถเชื่อมต่อ {host}:{port} ได้: {exc}") from exc

    transport = paramiko.Transport(sock)
    try:
        transport.banner_timeout = timeout
        if preferred_type:
            opts = transport.get_security_options()
            types = list(opts.key_types)
            if preferred_type in types:
                opts.key_types = [preferred_type] + [t for t in types if t != preferred_type]
        transport.start_client(timeout=timeout)
        return transport.get_remote_server_key()
    except paramiko.SSHException as exc:
        raise DeviceConnectionError(f"SSH Handshake กับ {host}:{port} ไม่สำเร็จ: {exc}") from exc
    finally:
        transport.close()


class HostKeyStore:
    """จัดเก็บและตรวจสอบ Host Key ในไฟล์ known_hosts (ปลอดภัยต่อหลาย thread)"""

    def __init__(self, path: Path | str, fetcher: KeyFetcher | None = None) -> None:
        self.path = Path(path)
        self._fetch: KeyFetcher = fetcher or fetch_remote_key
        self._lock = threading.Lock()

    @staticmethod
    def entry_name(host: str, port: int) -> str:
        """ชื่อรายการใน known_hosts ตามรูปแบบที่ paramiko ใช้ค้นหา"""
        return host if port == 22 else f"[{host}]:{port}"

    def _load(self) -> paramiko.HostKeys:
        keys = paramiko.HostKeys()
        if self.path.exists():
            keys.load(str(self.path))
        return keys

    def _save(self, keys: paramiko.HostKeys) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        keys.save(str(self.path))
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def known_fingerprints(self, host: str, port: int) -> dict[str, str]:
        with self._lock:
            stored = self._load().lookup(self.entry_name(host, port))
        if not stored:
            return {}
        return {ktype: fingerprint(key) for ktype, key in stored.items()}

    def verify(
        self,
        host: str,
        port: int,
        timeout: int,
        trust_fingerprint: str | None = None,
        allow_replace: bool = False,
    ) -> str:
        """
        ตรวจ Host Key ของอุปกรณ์ คืนค่า fingerprint เมื่อผ่าน
        - trust_fingerprint: fingerprint ที่ผู้ใช้ยืนยันแล้ว (ใช้บันทึกอุปกรณ์ใหม่)
        - allow_replace: อนุญาตให้แทนที่ Key เดิมที่ไม่ตรง (เฉพาะ Owner)
        """
        entry = self.entry_name(host, port)
        with self._lock:
            stored = self._load().lookup(entry)
        preferred = next(iter(stored.keys()), None) if stored else None

        key = self._fetch(host, port, timeout, preferred)
        fp = fingerprint(key)
        key_type = key.get_name()
        trusted = bool(trust_fingerprint) and trust_fingerprint == fp

        with self._lock:
            keys = self._load()
            stored = keys.lookup(entry)
            if stored:
                existing = stored.get(key_type)
                if existing is not None and existing.asbytes() == key.asbytes():
                    return fp
                if trusted and allow_replace:
                    while keys.lookup(entry):
                        del keys[entry]
                    keys.add(entry, key_type, key)
                    self._save(keys)
                    return fp
                raise HostKeyMismatchError(
                    f"คำเตือน: Host Key ของ {host}:{port} เปลี่ยนไปจากที่เคยบันทึกไว้ "
                    "(อาจถูกดักกลางทาง หรืออุปกรณ์ถูกติดตั้งใหม่) ระบบจึงยกเลิกการเชื่อมต่อ",
                    host,
                    port,
                    fp,
                    key_type,
                    [fingerprint(k) for k in stored.values()],
                )
            if trusted:
                keys.add(entry, key_type, key)
                self._save(keys)
                return fp
        raise HostKeyUnknownError(
            f"ยังไม่เคยเชื่อมต่อ {host}:{port} กรุณาตรวจสอบและยืนยัน Host Key fingerprint ก่อน",
            host,
            port,
            fp,
            key_type,
        )
