"""ทดสอบโมดูล core.netmiko_wrapper ด้วยการ Mock Netmiko ConnectHandler"""

from unittest.mock import MagicMock
import pytest
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from core.netmiko_wrapper import (
    DeviceAuthError,
    DeviceConnectionError,
    DeviceTimeoutError,
    NetmikoClient,
    detect_cli_errors,
    resolve_device_type,
)


class TestDeviceTypeAndErrorDetection:
    def test_resolve_device_type(self) -> None:
        assert resolve_device_type("Cisco IOS") == ("cisco_ios", "cisco")
        assert resolve_device_type("Cisco IOS-XE") == ("cisco_xe", "cisco")
        assert resolve_device_type("MikroTik RouterOS") == ("mikrotik_routeros", "mikrotik")
        assert resolve_device_type("cisco_ios") == ("cisco_ios", "cisco")

        with pytest.raises(ValueError):
            resolve_device_type("Unknown OS")
        with pytest.raises(ValueError):
            resolve_device_type("")

    def test_detect_cli_errors_cisco(self) -> None:
        ok_out = "Router(config)#hostname SW1\n"
        assert detect_cli_errors(ok_out, "cisco") == []

        err_out = (
            "Router(config)#vlan 9999\n"
            "% Invalid input detected at '^' marker.\n"
            "Command rejected: Bad VLAN\n"
        )
        errors = detect_cli_errors(err_out, "cisco")
        assert len(errors) == 2
        assert "% Invalid input detected at '^' marker." in errors

    def test_detect_cli_errors_mikrotik(self) -> None:
        assert detect_cli_errors("", "mikrotik") == []
        err_out = "failure: already have such address\nsyntax error (line 1 column 5)\n"
        errors = detect_cli_errors(err_out, "mikrotik")
        assert len(errors) == 2


class TestNetmikoClient:
    def test_connect_cisco_enters_enable_and_reads_prompt(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_conn = MagicMock()
        fake_conn.check_enable_mode.return_value = False
        fake_conn.find_prompt.return_value = "CORE-SW1#"
        fake_conn.is_alive.return_value = True

        mock_handler = MagicMock(return_value=fake_conn)
        monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", mock_handler)

        client = NetmikoClient()
        hostname = client.connect("192.168.1.1", 22, "admin", "secret123", "Cisco IOS")

        assert hostname == "CORE-SW1"
        assert client.is_connected() is True
        fake_conn.enable.assert_called_once()
        mock_handler.assert_called_once()
        client.disconnect()
        fake_conn.disconnect.assert_called_once()
        assert client.is_connected() is False

    def test_connect_mikrotik_skips_enable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake_conn = MagicMock()
        fake_conn.find_prompt.return_value = "[admin@MikroTik] >"
        fake_conn.is_alive.return_value = True
        monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", MagicMock(return_value=fake_conn))

        with NetmikoClient() as client:
            hostname = client.connect("10.0.0.1", "22", "admin", "pass", "MikroTik RouterOS")
            assert hostname == "admin@MikroTik"
            fake_conn.enable.assert_not_called()

        fake_conn.disconnect.assert_called_once()

    def test_connect_timeout_and_auth_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "core.netmiko_wrapper.ConnectHandler",
            MagicMock(side_effect=NetmikoTimeoutException("timed out")),
        )
        client = NetmikoClient()
        with pytest.raises(DeviceTimeoutError, match="Timeout"):
            client.connect("192.168.1.1", 22, "admin", "pass", "Cisco IOS")

        monkeypatch.setattr(
            "core.netmiko_wrapper.ConnectHandler",
            MagicMock(side_effect=NetmikoAuthenticationException("auth failed")),
        )
        with pytest.raises(DeviceAuthError, match="Authentication Failed"):
            client.connect("192.168.1.1", 22, "admin", "wrong-secret", "Cisco IOS")

    def test_connect_rejects_bad_input_before_ssh(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mock_handler = MagicMock()
        monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", mock_handler)
        client = NetmikoClient()

        with pytest.raises(ValueError):
            client.connect("192.168.1.1;id", 22, "admin", "pass", "Cisco IOS")
        with pytest.raises(ValueError):
            client.connect("192.168.1.1", 99999, "admin", "pass", "Cisco IOS")
        with pytest.raises(ValueError):
            client.connect("192.168.1.1", 22, "", "pass", "Cisco IOS")
        with pytest.raises(ValueError):
            client.connect("192.168.1.1", 22, "admin", "", "Cisco IOS")
        mock_handler.assert_not_called()

    def test_execute_show_and_config_actions(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake_conn = MagicMock()
        fake_conn.check_enable_mode.return_value = True
        fake_conn.find_prompt.return_value = "SW1#"
        fake_conn.is_alive.return_value = True
        fake_conn.send_command.return_value = "Cisco IOS Software, Version 15.2"
        fake_conn.send_config_set.return_value = "SW1(config)#vlan 10\nSW1(config-vlan)#name STAFF"
        monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", MagicMock(return_value=fake_conn))

        client = NetmikoClient()
        client.connect("192.168.1.1", 22, "admin", "pass", "Cisco IOS")

        show_res = client.execute_action("Show Command", {"command": "show version"})
        assert show_res.success is True
        assert show_res.status == "Success"
        assert show_res.is_show is True
        assert show_res.commands == ["show version"]
        fake_conn.send_command.assert_called_once_with("show version", read_timeout=60)

        cfg_res = client.execute_action("Create VLAN", {"vlan_id": "10", "vlan_name": "STAFF"})
        assert cfg_res.success is True
        assert cfg_res.status == "Success"
        assert cfg_res.is_show is False
        assert cfg_res.commands == ["vlan 10", "name STAFF"]
        fake_conn.send_config_set.assert_called_once_with(
            ["vlan 10", "name STAFF"], cmd_verify=False, read_timeout=60
        )

    def test_execute_config_failure_and_dropped_session(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_conn = MagicMock()
        fake_conn.check_enable_mode.return_value = True
        fake_conn.find_prompt.return_value = "SW1#"
        fake_conn.is_alive.return_value = True
        fake_conn.send_config_set.return_value = "% Invalid input detected at '^' marker."
        monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", MagicMock(return_value=fake_conn))

        client = NetmikoClient()
        client.connect("192.168.1.1", 22, "admin", "pass", "Cisco IOS")

        res = client.execute_action("Set Hostname", {"hostname": "SW1"})
        assert res.success is False
        assert res.status == "Fail"
        assert res.errors == ["% Invalid input detected at '^' marker."]

        # Injection attempt must fail validation BEFORE sending to Netmiko
        fake_conn.send_config_set.reset_mock()
        with pytest.raises(ValueError):
            client.execute_action("Set Hostname", {"hostname": "SW1\nreload"})
        fake_conn.send_config_set.assert_not_called()

        # Dropped session
        fake_conn.is_alive.return_value = False
        with pytest.raises(DeviceConnectionError, match="Session หลุด"):
            client.execute_action("Set Hostname", {"hostname": "SW1"})
        assert client.conn is None

    def test_execute_without_connect_raises(self) -> None:
        client = NetmikoClient()
        with pytest.raises(DeviceConnectionError):
            client.execute_action("Show Command", {"command": "show version"})


def test_save_config_uses_netmiko_save_config(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.builders import build_action_commands

    fake_conn = MagicMock()
    fake_conn.check_enable_mode.return_value = True
    fake_conn.find_prompt.return_value = "R1#"
    fake_conn.is_alive.return_value = True
    fake_conn.save_config.return_value = "Building configuration...\n[OK]"
    monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", MagicMock(return_value=fake_conn))

    client = NetmikoClient()
    client.connect("10.0.0.1", 22, "u", "p", "Cisco IOS")
    res = client.execute_action("Save Config", {})
    assert res.success is True
    assert res.commands == ["write memory"]
    fake_conn.save_config.assert_called_once()
    fake_conn.send_config_set.assert_not_called()

    with pytest.raises(ValueError, match="MikroTik"):
        build_action_commands("Save Config", {}, "mikrotik")
