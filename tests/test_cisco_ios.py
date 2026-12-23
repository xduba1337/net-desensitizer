"""Unit tests for optional Cisco IOS / NX-OS rules."""

import unittest
from pathlib import Path

from core.engine import mask_text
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


if __name__ == "__main__":
    unittest.main()
