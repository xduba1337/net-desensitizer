"""Unit tests for optional Cisco IOS / NX-OS rules."""

import unittest
from pathlib import Path

from core.audit import scan_suspects
from core.engine import mask_text, restore_text
from core.mapper import ProjectMapper
from core.models import ProjectConfig

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "cisco_ios_sample.txt"


class TestCiscoIos(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = FIXTURE.read_text(encoding="utf-8")

    def test_cisco_disabled_does_not_fire_cisco_rules(self) -> None:
        project = ProjectConfig(id="no_cisco", name="No Cisco", vendors=["huawei", "h3c"])
        mapper = ProjectMapper()
        res = mask_text(self.sample, project, mapper)
        out = res.masked_text

        # Cisco-exclusive directives must remain untouched when switch is off
        self.assertIn("hostname GZ-Edge-R01", out)
        self.assertIn("enable secret 5 $1$FakeEnable$SecretHashValue123", out)
        self.assertIn("username netadmin privilege 15 secret 9 $9$FakeUserSecretHash456", out)
        self.assertIn("snmp-server community FakeCiscoReadComm RO", out)

    def test_cisco_enabled_masks_all_credentials_and_dot_mac(self) -> None:
        project = ProjectConfig(id="with_cisco", name="With Cisco", vendors=["cisco"])
        mapper = ProjectMapper()
        res = mask_text(self.sample, project, mapper)
        out = res.masked_text

        for secret in [
            "GZ-Edge-R01",
            "FakeEnable",
            "netadmin",
            "FakeUserSecretHash456",
            "FakeCiscoReadComm",
            "FakeCiscoWriteComm",
            "FakeIsakmpKey99",
            "0822455D0A16",
            "FakeCiscoRadKey",
            "aabb.ccdd.eeff",
            "094F471A1A0A",
            "64512",
            "64513",
        ]:
            self.assertNotIn(secret, out, f"Expected {secret!r} to be masked")

        self.assertIn("hostname DEV_01", out)
        self.assertIn("mac-address 0000.5e00.0001", out)
        self.assertIn("router bgp 65001", out)
        self.assertIn("remote-as 65002", out)

    def test_cisco_ios_xe_extended_rules_and_audit_clean(self) -> None:
        cfg = (
            "service password-encryption\n"
            "password encryption aes\n"
            "hostname Core-SW01\n"
            "username opsuser privilege 15\n"
            "snmp-server community ViewComm99 view READONLY RO\n"
            "snmp-server host 10.20.30.40 version 2c TrapComm88\n"
            "snmp-server user snmpv3op GRP v3 auth sha AuthKey123 priv aes 128 PrivKey456\n"
            "tacacs server ISE-01\n"
            " key 7 01100F175804\n"
            "tacacs-server host 10.20.30.41 key HostTacKey77\n"
            "key chain OSPF-KEYS\n"
            " key 1\n"
            "  key-string 7 094F471A1A0A\n"
            "ntp authentication-key 1 md5 NtpSecret99\n"
            "crypto keyring KR1\n"
            " pre-shared-key address 198.51.100.2 key IkeKeySecret\n"
            "interface Vlan10\n"
            " standby 10 authentication md5 key-string 7 HsrpSecret1\n"
            " standby 20 authentication md5 key-chain MYCHAIN\n"
            "line vty 0 4\n"
            " password 7 0822455D0A16\n"
            "class-map match-any system-cpp-police-l2lvx-control\n"
        )
        project = ProjectConfig(id="cisco_ext", name="Cisco Ext", vendors=["cisco"])
        mapper = ProjectMapper()
        res = mask_text(cfg, project, mapper)
        out = res.masked_text

        for secret in [
            "Core-SW01",
            "opsuser",
            "ViewComm99",
            "TrapComm88",
            "snmpv3op",
            "AuthKey123",
            "PrivKey456",
            "01100F175804",
            "HostTacKey77",
            "094F471A1A0A",
            "NtpSecret99",
            "IkeKeySecret",
            "HsrpSecret1",
            "0822455D0A16",
        ]:
            self.assertNotIn(secret, out, f"Expected {secret!r} to be masked")

        # Safe keywords and key-chain index must remain intact
        self.assertIn("service password-encryption", out)
        self.assertIn("password encryption aes", out)
        self.assertIn("key 1\n", out)
        self.assertIn("standby 20 authentication md5 key-chain MYCHAIN", out)
        self.assertIn("class-map match-any system-cpp-police-l2lvx-control", out)

        # Audit should not raise false positives on service password-encryption or system-cpp-police
        suspect_values = {s.value for s in scan_suspects(out)}
        self.assertNotIn("password-encryption", suspect_values)
        self.assertNotIn("aes", suspect_values)
        self.assertNotIn("system-cpp-police-l2lvx-control", suspect_values)

        # Round-trip restore must recover exact original text
        restored = restore_text(out, mapper)
        self.assertEqual(restored.restored_text, cfg)

    def test_cisco_omit_cert_chain_with_short_comment_and_alignment(self) -> None:
        cfg = (
            "crypto pki trustpoint TP-self-signed-902306872\n"
            " enrollment selfsigned\n"
            "!\n"
            "crypto pki certificate chain TP-self-signed-902306872\n"
            " certificate self-signed 01\n"
            "  3082032E 30820216 A0030201 02020101\n"
            "  4A1B2C3D 5E6F7081\n"
            "  \tquit\n"
            " certificate ca 01\n"
            "  30820410 AABBCCDD\n"
            "  \tquit\n"
            "!\n"
            "interface GigabitEthernet0/0\n"
            " no ip address\n"
        )
        # Default omit_cert_chain=False keeps certificate chain intact
        proj_keep = ProjectConfig(id="keep_cert", name="Keep Cert", vendors=["cisco"], omit_cert_chain=False)
        res_keep = mask_text(cfg, proj_keep, ProjectMapper())
        self.assertIn("3082032E 30820216", res_keep.masked_text)
        self.assertNotIn("! [certificate omitted]", res_keep.masked_text)

        # Enabled omit_cert_chain=True replaces chain block with short comment (even if 902306872 is in dict)
        proj_omit = ProjectConfig(
            id="omit_cert",
            name="Omit Cert",
            vendors=["cisco"],
            omit_cert_chain=True,
            dictionary=[{"value": "902306872", "category": "ORG"}],
        )
        mapper = ProjectMapper()
        res_omit = mask_text(cfg, proj_omit, mapper)
        out = res_omit.masked_text

        self.assertIn("crypto pki trustpoint TP-self-signed-[ORG_01]", out)
        self.assertIn("! [certificate omitted]", out)
        self.assertNotIn("3082032E", out)
        self.assertNotIn("30820410", out)
        self.assertIn("!\ninterface GigabitEthernet0/0\n no ip address\n", out)

        # Must be one-way: mapping table must not store empty/comment entry, and restore must stay safe
        self.assertNotIn("! [certificate omitted]", mapper.entries_by_masked)
        restored = restore_text(out, mapper)
        self.assertIn("! [certificate omitted]", restored.restored_text)
        self.assertIn("TP-self-signed-902306872", restored.restored_text)


if __name__ == "__main__":
    unittest.main()
