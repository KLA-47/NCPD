"""ทดสอบโมดูล core.validation รวมถึงกรณีข้อมูลผิดและ input ที่พยายามแทรกคำสั่ง"""

import pytest

from core.validation import (
    v_description,
    v_host,
    v_hostname,
    v_interfaces,
    v_ip,
    v_mask,
    v_network_pair,
    v_port,
    v_state,
    v_vendor,
    v_vlan_id,
    v_vlan_name,
)


class TestIpAndMask:
    def test_v_ip_valid(self) -> None:
        assert v_ip(" 192.168.10.1 ") == "192.168.10.1"
        assert v_ip("0.0.0.0") == "0.0.0.0"

    @pytest.mark.parametrize(
        "bad_ip",
        [
            "",
            "   ",
            "256.1.1.1",
            "192.168.1",
            "192.168.1.1/24",
            "192.168.1.1\nreload",
            "192.168.1.1\r\n",
            "192.168.1.1;reboot",
            "192.168.1.1\x00",
            None,
            12345,
        ],
    )
    def test_v_ip_invalid_and_injection(self, bad_ip: object) -> None:
        with pytest.raises(ValueError):
            v_ip(bad_ip)

    def test_v_mask_valid_formats(self) -> None:
        assert v_mask("255.255.255.0") == ("255.255.255.0", 24)
        assert v_mask("/24") == ("255.255.255.0", 24)
        assert v_mask("24") == ("255.255.255.0", 24)
        assert v_mask("0") == ("0.0.0.0", 0)
        assert v_mask("/32") == ("255.255.255.255", 32)

    @pytest.mark.parametrize(
        "bad_mask",
        [
            "",
            "/",
            "/33",
            "-1",
            "255.255.0.255",
            "255.255.255.0\n",
            "24;reload",
            "24\x00",
            None,
        ],
    )
    def test_v_mask_invalid(self, bad_mask: object) -> None:
        with pytest.raises(ValueError):
            v_mask(bad_mask)

    def test_v_network_pair(self) -> None:
        assert v_network_pair("10.0.0.0", "255.255.255.0") == ("10.0.0.0", "255.255.255.0", 24)
        assert v_network_pair("0.0.0.0", "/0") == ("0.0.0.0", "0.0.0.0", 0)
        with pytest.raises(ValueError, match="ไม่ตรงกับ Subnet Mask"):
            v_network_pair("10.0.0.5", "255.255.255.0")


class TestVlanAndHostname:
    def test_v_vlan_id_valid(self) -> None:
        assert v_vlan_id("1") == 1
        assert v_vlan_id(" 4094 ") == 4094
        assert v_vlan_id(100) == 100

    @pytest.mark.parametrize(
        "bad_vid",
        ["0", "4095", "-10", "abc", "10\nreload", "10;exit", "²", True, None, ""],
    )
    def test_v_vlan_id_invalid(self, bad_vid: object) -> None:
        with pytest.raises(ValueError):
            v_vlan_id(bad_vid)

    def test_v_vlan_name_valid(self) -> None:
        assert v_vlan_name("IT_Dept-01") == "IT_Dept-01"
        assert v_vlan_name("A" * 32) == "A" * 32

    @pytest.mark.parametrize(
        "bad_name",
        [
            "",
            "VLAN 10",
            "A" * 33,
            "STAFF\n",
            "STAFF\nreload",
            "STAFF;no vlan 1",
            "STAFF|inc",
            None,
        ],
    )
    def test_v_vlan_name_invalid(self, bad_name: object) -> None:
        with pytest.raises(ValueError):
            v_vlan_name(bad_name)

    def test_v_hostname_valid(self) -> None:
        assert v_hostname("SW-CORE-01") == "SW-CORE-01"

    @pytest.mark.parametrize(
        "bad_hostname",
        [
            "",
            "-SW1",
            "SW 1",
            "A" * 64,
            "SW1\n",
            "SW1\nusername hacker privilege 15 secret 123",
            "SW1;reload",
            "SW1`id`",
            None,
        ],
    )
    def test_v_hostname_invalid(self, bad_hostname: object) -> None:
        with pytest.raises(ValueError):
            v_hostname(bad_hostname)


class TestInterfacesAndDescription:
    def test_v_interfaces_valid(self) -> None:
        assert v_interfaces("Gi0/1") == ["Gi0/1"]
        assert v_interfaces("Gi0/1, Gi0/2.10, ether1") == ["Gi0/1", "Gi0/2.10", "ether1"]
        assert v_interfaces("GigabitEthernet 0/1") == ["GigabitEthernet 0/1"]

    @pytest.mark.parametrize(
        "bad_iface",
        [
            "",
            " , ",
            "0/1",
            "Gi0/1\n",
            "Gi\n0/1",
            "Gi0/1\r\nno shutdown",
            "Gi0/1;reload",
            "Gi0/1 && id",
            "Gi0/1\x00",
            None,
        ],
    )
    def test_v_interfaces_invalid_and_injection(self, bad_iface: object) -> None:
        with pytest.raises(ValueError):
            v_interfaces(bad_iface)

    def test_v_description_valid(self) -> None:
        assert v_description("Uplink to Core-SW1 (Port 1/1) - 10G") == (
            "Uplink to Core-SW1 (Port 1/1) - 10G"
        )

    @pytest.mark.parametrize(
        "bad_desc",
        [
            "",
            "   ",
            "A" * 201,
            "uplink\nno shutdown",
            "uplink\r\nreload",
            "uplink\tport",
            "uplink;reload",
            "uplink | include secret",
            "uplink `whoami`",
            "uplink $(reboot)",
            "uplink [/system reboot]",
            'uplink "injected"',
            "uplink?",
            "uplink\\n",
            None,
        ],
    )
    def test_v_description_invalid_and_injection(self, bad_desc: object) -> None:
        with pytest.raises(ValueError):
            v_description(bad_desc)


class TestConnectionAndMiscValidators:
    def test_v_host_and_port(self) -> None:
        assert v_host("192.168.1.1") == "192.168.1.1"
        assert v_host("sw-core.example.com") == "sw-core.example.com"
        assert v_port("22") == 22
        assert v_port(2222) == 2222

        for bad_host in ["", "bad host", "192.168.1.1\n", "host;id", None]:
            with pytest.raises(ValueError):
                v_host(bad_host)

        for bad_port in ["0", "65536", "-1", "ssh", "22\n", True, None]:
            with pytest.raises(ValueError):
                v_port(bad_port)

    def test_v_state_and_vendor(self) -> None:
        assert v_state("shutdown") == "shutdown"
        assert v_state("NO SHUTDOWN") == "no shutdown"
        with pytest.raises(ValueError):
            v_state("shutdown\nreload")
        with pytest.raises(ValueError):
            v_state("restart")

        assert v_vendor("Cisco") == "cisco"
        assert v_vendor("mikrotik") == "mikrotik"
        with pytest.raises(ValueError):
            v_vendor("juniper")
