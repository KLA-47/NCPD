"""ทดสอบโมดูล core.builders ให้ครอบคลุมทั้ง 9 Action ทั้ง Cisco และ MikroTik"""

import pytest

from core.builders import ACTIONS, SHOW_COMMANDS, build_action_commands


class TestAllActionsSuccess:
    def test_create_vlan_cisco(self) -> None:
        cmds, is_show = build_action_commands(
            "Create VLAN",
            {"vlan_id": "10", "vlan_name": "STAFF"},
            "cisco",
        )
        assert is_show is False
        assert cmds == ["vlan 10", "name STAFF"]

    def test_delete_vlan_cisco(self) -> None:
        cmds, is_show = build_action_commands(
            "Delete VLAN",
            {"vlan_id": "10"},
            "cisco",
        )
        assert is_show is False
        assert cmds == ["no vlan 10"]

    def test_assign_access_port_cisco_multi(self) -> None:
        cmds, is_show = build_action_commands(
            "Assign Access Port to VLAN",
            {"interface": "Gi0/1, Gi0/2", "vlan_id": "20"},
            "cisco",
        )
        assert is_show is False
        assert cmds == [
            "interface Gi0/1",
            "switchport mode access",
            "switchport access vlan 20",
            "interface Gi0/2",
            "switchport mode access",
            "switchport access vlan 20",
        ]

    @pytest.mark.parametrize(
        ("vendor", "expected"),
        [
            ("cisco", ["interface Gi0/0", "ip address 192.168.10.1 255.255.255.0"]),
            ("mikrotik", ["/ip address add address=192.168.10.1/24 interface=Gi0/0"]),
        ],
    )
    def test_configure_interface_ip(self, vendor: str, expected: list[str]) -> None:
        cmds, is_show = build_action_commands(
            "Configure Interface IP",
            {"interface": "Gi0/0", "ip": "192.168.10.1", "mask": "/24"},
            vendor,
        )
        assert is_show is False
        assert cmds == expected

    @pytest.mark.parametrize(
        ("vendor", "state", "expected"),
        [
            (
                "cisco",
                "shutdown",
                ["interface Gi0/1", "shutdown", "interface Gi0/2", "shutdown"],
            ),
            (
                "cisco",
                "no shutdown",
                ["interface Gi0/1", "no shutdown", "interface Gi0/2", "no shutdown"],
            ),
            (
                "mikrotik",
                "shutdown",
                ["/interface disable Gi0/1", "/interface disable Gi0/2"],
            ),
            (
                "mikrotik",
                "no shutdown",
                ["/interface enable Gi0/1", "/interface enable Gi0/2"],
            ),
        ],
    )
    def test_shutdown_no_shutdown(
        self, vendor: str, state: str, expected: list[str]
    ) -> None:
        cmds, is_show = build_action_commands(
            "Shutdown / No Shutdown",
            {"interface": "Gi0/1, Gi0/2", "state": state},
            vendor,
        )
        assert is_show is False
        assert cmds == expected

    @pytest.mark.parametrize(
        ("vendor", "expected"),
        [
            ("cisco", ["hostname CORE-SW1"]),
            ("mikrotik", ["/system identity set name=CORE-SW1"]),
        ],
    )
    def test_set_hostname(self, vendor: str, expected: list[str]) -> None:
        cmds, is_show = build_action_commands(
            "Set Hostname",
            {"hostname": "CORE-SW1"},
            vendor,
        )
        assert is_show is False
        assert cmds == expected

    @pytest.mark.parametrize(
        ("vendor", "expected"),
        [
            (
                "cisco",
                [
                    "interface Gi0/1",
                    "description Uplink to Core",
                    "interface Gi0/2",
                    "description Uplink to Core",
                ],
            ),
            (
                "mikrotik",
                [
                    '/interface set Gi0/1 comment="Uplink to Core"',
                    '/interface set Gi0/2 comment="Uplink to Core"',
                ],
            ),
        ],
    )
    def test_set_interface_description(self, vendor: str, expected: list[str]) -> None:
        cmds, is_show = build_action_commands(
            "Set Interface Description",
            {"interface": "Gi0/1, Gi0/2", "description": "Uplink to Core"},
            vendor,
        )
        assert is_show is False
        assert cmds == expected

    @pytest.mark.parametrize(
        ("vendor", "expected"),
        [
            ("cisco", ["ip route 10.20.0.0 255.255.0.0 192.168.1.254"]),
            ("mikrotik", ["/ip route add dst-address=10.20.0.0/16 gateway=192.168.1.254"]),
        ],
    )
    def test_static_route(self, vendor: str, expected: list[str]) -> None:
        cmds, is_show = build_action_commands(
            "Static Route",
            {"network": "10.20.0.0", "mask": "255.255.0.0", "next_hop": "192.168.1.254"},
            vendor,
        )
        assert is_show is False
        assert cmds == expected

    @pytest.mark.parametrize("cmd_key", list(SHOW_COMMANDS.keys()))
    @pytest.mark.parametrize("vendor", ["cisco", "mikrotik"])
    def test_show_command_all_allowlist(self, cmd_key: str, vendor: str) -> None:
        cmds, is_show = build_action_commands("Show Command", {"command": cmd_key}, vendor)
        assert is_show is True
        assert cmds == [SHOW_COMMANDS[cmd_key][vendor]]


class TestActionsErrorsAndInjections:
    def test_all_actions_registered(self) -> None:
        assert len(ACTIONS) == 10
        assert "Save Config" in ACTIONS

    @pytest.mark.parametrize(
        ("action", "values"),
        [
            ("Create VLAN", {"vlan_id": "10", "vlan_name": "STAFF"}),
            ("Delete VLAN", {"vlan_id": "10"}),
            ("Assign Access Port to VLAN", {"interface": "Gi0/1", "vlan_id": "10"}),
        ],
    )
    def test_cisco_only_actions_reject_mikrotik(
        self, action: str, values: dict[str, str]
    ) -> None:
        with pytest.raises(ValueError, match="MikroTik"):
            build_action_commands(action, values, "mikrotik")

    def test_configure_interface_ip_rejects_multiple_interfaces(self) -> None:
        with pytest.raises(ValueError, match="ครั้งละ 1 Interface"):
            build_action_commands(
                "Configure Interface IP",
                {"interface": "Gi0/1, Gi0/2", "ip": "10.0.0.1", "mask": "255.255.255.0"},
                "cisco",
            )

    def test_unknown_action_and_missing_fields(self) -> None:
        with pytest.raises(ValueError, match="ไม่พบ Action"):
            build_action_commands("Reboot Device", {}, "cisco")

        with pytest.raises(ValueError):
            build_action_commands("Create VLAN", {"vlan_id": "10"}, "cisco")

    @pytest.mark.parametrize(
        ("action", "values"),
        [
            ("Create VLAN", {"vlan_id": "10\nreload", "vlan_name": "STAFF"}),
            ("Create VLAN", {"vlan_id": "10", "vlan_name": "STAFF\nno vlan 1"}),
            ("Delete VLAN", {"vlan_id": "10;reload"}),
            ("Assign Access Port to VLAN", {"interface": "Gi0/1\nreload", "vlan_id": "10"}),
            (
                "Configure Interface IP",
                {"interface": "Gi0/0", "ip": "10.0.0.1\nreload", "mask": "24"},
            ),
            (
                "Shutdown / No Shutdown",
                {"interface": "Gi0/1", "state": "shutdown\nreload"},
            ),
            ("Set Hostname", {"hostname": "SW1\nusername evil secret 123"}),
            (
                "Set Interface Description",
                {"interface": "ether1", "description": "uplink [/system reboot]"},
            ),
            (
                "Set Interface Description",
                {"interface": "Gi0/1", "description": "uplink\r\nno shutdown"},
            ),
            (
                "Static Route",
                {"network": "10.0.0.0", "mask": "24", "next_hop": "10.0.0.1;id"},
            ),
            ("Show Command", {"command": "show version; reload"}),
            ("Show Command", {"command": "configure terminal"}),
        ],
    )
    def test_command_injection_rejected_across_all_actions(
        self, action: str, values: dict[str, str]
    ) -> None:
        with pytest.raises(ValueError):
            build_action_commands(action, values, "cisco")
