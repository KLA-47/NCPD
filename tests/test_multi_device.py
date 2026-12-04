"""ทดสอบการส่งคำสั่งไปหลายอุปกรณ์พร้อมกัน (/api/sessions และ /api/execute-multi)"""

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from tests.test_permissions import _register
from tests.test_web import _get_csrf, _make_test_config, _poll_until_done
from web.app import create_app


def _fake_conn(prompt: str) -> MagicMock:
    conn = MagicMock()
    conn.check_enable_mode.return_value = True
    conn.find_prompt.return_value = prompt
    conn.is_alive.return_value = True
    conn.send_config_set.return_value = f"{prompt}conf t\n{prompt}vlan 20"
    return conn


def _connect(client, csrf: str, tab: str, host: str, device_type: str = "Cisco IOS") -> None:
    res = client.post(
        "/api/connect",
        headers={"X-CSRF-Token": csrf, "X-Tab-Id": tab},
        json={"host": host, "port": 22, "username": "u", "password": "p", "device_type": device_type},
    )
    assert res.status_code == 200


def test_execute_multi_runs_on_each_selected_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conns = [_fake_conn("SW1#"), _fake_conn("SW2#"), _fake_conn("MT1>")]
    monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", MagicMock(side_effect=conns))

    app = create_app(cfg=_make_test_config(tmp_path))
    client = app.test_client()
    csrf = _register(client, _get_csrf(client), "owner1").get_json()["csrf_token"]
    _connect(client, csrf, "tab-1", "10.0.0.1")
    _connect(client, csrf, "tab-2", "10.0.0.2")
    _connect(client, csrf, "tab-3", "10.0.0.3", "MikroTik RouterOS")

    sessions = client.get("/api/sessions").get_json()["sessions"]
    assert {s["tab_id"] for s in sessions} == {"tab-1", "tab-2", "tab-3"}

    res = client.post(
        "/api/execute-multi",
        headers={"X-CSRF-Token": csrf},
        json={
            "action": "Create VLAN",
            "values": {"vlan_id": "20", "vlan_name": "GUEST"},
            "tab_ids": ["tab-1", "tab-2", "tab-3", "tab-missing"],
        },
    )
    assert res.status_code == 202
    body = res.get_json()
    assert body["started"] == 2
    by_tab = {r["tab_id"]: r for r in body["results"]}
    assert "MikroTik" in by_tab["tab-3"]["error"]  # VLAN not supported on MikroTik
    assert "Connect" in by_tab["tab-missing"]["error"]

    for tab in ("tab-1", "tab-2"):
        _lines, final = _poll_until_done(client, by_tab[tab]["job_id"])
        assert final["status"] == "Success"
    conns[0].send_config_set.assert_called_once()
    conns[1].send_config_set.assert_called_once()
    conns[2].send_config_set.assert_not_called()
    assert len(client.get("/api/history").get_json()["logs"]) == 2


def test_execute_multi_validation_and_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "core.netmiko_wrapper.ConnectHandler", MagicMock(side_effect=[_fake_conn("SW1#")])
    )
    app = create_app(cfg=_make_test_config(tmp_path))
    client = app.test_client()
    csrf = _register(client, _get_csrf(client), "owner1").get_json()["csrf_token"]
    _register(client, csrf, "staff1")
    _connect(client, csrf, "tab-1", "10.0.0.1")
    hdr = {"X-CSRF-Token": csrf}

    assert client.post("/api/execute-multi", headers=hdr, json={"action": "Save Config", "values": {}, "tab_ids": []}).status_code == 400
    assert client.post("/api/execute-multi", headers=hdr, json={"action": "Save Config", "values": {}, "tab_ids": ["bad tab!"]}).status_code == 400
    assert client.post("/api/execute-multi", headers=hdr, json={"action": "Save Config", "values": {}, "tab_ids": [f"t{i}" for i in range(51)]}).status_code == 400
    # Injection still blocked per target -> nothing started
    inj = client.post(
        "/api/execute-multi",
        headers=hdr,
        json={"action": "Set Hostname", "values": {"hostname": "R1\nreload"}, "tab_ids": ["tab-1"]},
    )
    assert inj.status_code == 400 and inj.get_json()["started"] == 0

    # Another admin cannot see or target owner's sessions
    other = app.test_client()
    ocsrf = other.post(
        "/api/auth/login",
        headers={"X-CSRF-Token": _get_csrf(other)},
        json={"username": "staff1", "password": "Password123"},
    ).get_json()["csrf_token"]
    assert other.get("/api/sessions").get_json()["sessions"] == []
    res = other.post(
        "/api/execute-multi",
        headers={"X-CSRF-Token": ocsrf},
        json={"action": "Save Config", "values": {}, "tab_ids": ["tab-1"]},
    )
    assert res.status_code == 400
    assert res.get_json()["started"] == 0
