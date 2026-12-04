"""ทดสอบการตรวจสอบ SSH Host Key แบบ Trust On First Use (core.host_keys + /api/connect)"""

from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock

import paramiko
import pytest

from core.host_keys import (
    HostKeyMismatchError,
    HostKeyStore,
    HostKeyUnknownError,
    fingerprint,
)
from tests.test_permissions import _login, _logout, _register
from tests.test_web import _get_csrf, _make_test_config
from web.app import create_app
from web.session_manager import SSHSessionManager

KEY_A = paramiko.RSAKey.generate(1024)
KEY_B = paramiko.RSAKey.generate(1024)


class FakeFetcher:
    """จำลองอุปกรณ์ที่ส่ง Host Key กลับมา (เปลี่ยน key ได้ระหว่างทดสอบ)"""

    def __init__(self, key: paramiko.PKey) -> None:
        self.key = key
        self.calls = 0

    def __call__(self, host, port, timeout, preferred_type=None):
        self.calls += 1
        return self.key


def test_fingerprint_format() -> None:
    fp = fingerprint(KEY_A)
    assert fp.startswith("SHA256:")
    assert "=" not in fp


def test_unknown_then_trust_then_known(tmp_path: Path) -> None:
    fetch = FakeFetcher(KEY_A)
    store = HostKeyStore(tmp_path / "known_hosts", fetcher=fetch)

    with pytest.raises(HostKeyUnknownError) as info:
        store.verify("10.0.0.1", 22, 5)
    assert info.value.fingerprint == fingerprint(KEY_A)
    assert not (tmp_path / "known_hosts").exists()

    # Wrong fingerprint confirmation is not accepted
    with pytest.raises(HostKeyUnknownError):
        store.verify("10.0.0.1", 22, 5, trust_fingerprint="SHA256:wrong")

    assert store.verify("10.0.0.1", 22, 5, trust_fingerprint=fingerprint(KEY_A)) == fingerprint(KEY_A)
    # Second time: no confirmation needed
    assert store.verify("10.0.0.1", 22, 5) == fingerprint(KEY_A)
    # File is valid OpenSSH known_hosts that paramiko/netmiko can load
    loaded = paramiko.HostKeys(str(tmp_path / "known_hosts"))
    assert loaded.lookup("10.0.0.1") is not None


def test_non_default_port_uses_bracket_entry(tmp_path: Path) -> None:
    store = HostKeyStore(tmp_path / "kh", fetcher=FakeFetcher(KEY_A))
    store.verify("10.0.0.1", 2222, 5, trust_fingerprint=fingerprint(KEY_A))
    loaded = paramiko.HostKeys(str(tmp_path / "kh"))
    assert loaded.lookup("[10.0.0.1]:2222") is not None
    assert loaded.lookup("10.0.0.1") is None
    # Same IP on a different port is a different device
    with pytest.raises(HostKeyUnknownError):
        store.verify("10.0.0.1", 22, 5)


def test_mismatch_blocked_unless_replace_allowed(tmp_path: Path) -> None:
    fetch = FakeFetcher(KEY_A)
    store = HostKeyStore(tmp_path / "known_hosts", fetcher=fetch)
    store.verify("10.0.0.1", 22, 5, trust_fingerprint=fingerprint(KEY_A))

    fetch.key = KEY_B  # device (or attacker) now presents a different key
    with pytest.raises(HostKeyMismatchError) as info:
        store.verify("10.0.0.1", 22, 5)
    assert info.value.known_fingerprints == [fingerprint(KEY_A)]

    # Confirming new fingerprint without replace permission still fails
    with pytest.raises(HostKeyMismatchError):
        store.verify("10.0.0.1", 22, 5, trust_fingerprint=fingerprint(KEY_B))

    # Owner replaces
    assert (
        store.verify("10.0.0.1", 22, 5, trust_fingerprint=fingerprint(KEY_B), allow_replace=True)
        == fingerprint(KEY_B)
    )
    assert store.known_fingerprints("10.0.0.1", 22) == {"ssh-rsa": fingerprint(KEY_B)}


def test_session_manager_verifies_before_sending_password(tmp_path: Path) -> None:
    fake_client = MagicMock()
    fake_client.connect.return_value = "SW1"
    store = HostKeyStore(tmp_path / "kh", fetcher=FakeFetcher(KEY_A))
    manager = SSHSessionManager(
        cleanup_interval_seconds=0,
        client_factory=lambda _t: fake_client,
        host_key_store=store,
    )
    with pytest.raises(HostKeyUnknownError):
        manager.connect(1, "10.0.0.1", 22, "u", "p", "Cisco IOS", tab_id="t1")
    fake_client.connect.assert_not_called()  # password never sent to unverified host

    manager.connect(
        1, "10.0.0.1", 22, "u", "p", "Cisco IOS", tab_id="t1",
        trust_fingerprint=fingerprint(KEY_A),
    )
    kwargs = fake_client.connect.call_args.kwargs
    assert kwargs["known_hosts_file"] == str(tmp_path / "kh")


def test_netmiko_client_strict_params(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.netmiko_wrapper import NetmikoClient

    fake_conn = MagicMock()
    fake_conn.check_enable_mode.return_value = True
    fake_conn.find_prompt.return_value = "R1#"
    handler = MagicMock(return_value=fake_conn)
    monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", handler)

    NetmikoClient().connect("10.0.0.1", 22, "u", "p", "Cisco IOS", known_hosts_file="/x/kh")
    params = handler.call_args.kwargs
    assert params["ssh_strict"] is True
    assert params["alt_host_keys"] is True
    assert params["alt_key_file"] == "/x/kh"
    assert params["system_host_keys"] is False


def test_api_connect_host_key_flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fetch = FakeFetcher(KEY_A)
    monkeypatch.setattr("core.host_keys.fetch_remote_key", fetch)
    fake_conn = MagicMock()
    fake_conn.check_enable_mode.return_value = True
    fake_conn.find_prompt.return_value = "R1#"
    fake_conn.is_alive.return_value = True
    monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", MagicMock(return_value=fake_conn))

    cfg = replace(_make_test_config(tmp_path), ssh_strict_host_key=True)
    app = create_app(cfg=cfg)
    # store created at app start captured the original fetcher; point it at the fake
    app.extensions["ndcs_ssh"].host_key_store._fetch = fetch
    client = app.test_client()
    csrf = _register(client, _get_csrf(client), "owner1").get_json()["csrf_token"]
    _register(client, csrf, "staff1")

    body = {
        "host": "10.0.0.1",
        "port": 22,
        "username": "u",
        "password": "p",
        "device_type": "Cisco IOS",
    }
    hdr = {"X-CSRF-Token": csrf, "X-Tab-Id": "t1"}

    first = client.post("/api/connect", headers=hdr, json=body)
    assert first.status_code == 428
    data = first.get_json()
    assert data["hostkey"] == "unknown"
    assert data["fingerprint"] == fingerprint(KEY_A)

    ok = client.post("/api/connect", headers=hdr, json={**body, "trust_fingerprint": data["fingerprint"]})
    assert ok.status_code == 200

    # Key changes -> staff gets 409 and cannot replace
    fetch.key = KEY_B
    csrf = _logout(client, csrf)
    csrf = _login(client, csrf, "staff1")
    hdr = {"X-CSRF-Token": csrf, "X-Tab-Id": "t1"}
    mm = client.post("/api/connect", headers=hdr, json=body)
    assert mm.status_code == 409
    assert mm.get_json()["can_replace"] is False
    still = client.post(
        "/api/connect", headers=hdr, json={**body, "trust_fingerprint": fingerprint(KEY_B)}
    )
    assert still.status_code == 409

    # Owner can replace after confirming
    csrf = _logout(client, csrf)
    csrf = _login(client, csrf, "owner1")
    hdr = {"X-CSRF-Token": csrf, "X-Tab-Id": "t1"}
    mm = client.post("/api/connect", headers=hdr, json=body)
    assert mm.get_json()["can_replace"] is True
    replaced = client.post(
        "/api/connect", headers=hdr, json={**body, "trust_fingerprint": fingerprint(KEY_B)}
    )
    assert replaced.status_code == 200
