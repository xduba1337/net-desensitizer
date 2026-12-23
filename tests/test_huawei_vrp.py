"""Unit tests for Huawei VRP desensitization rules."""

import unittest
from pathlib import Path

from core.engine import mask_text
from core.mapper import ProjectMapper
from core.models import ProjectConfig

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "huawei_vrp_sample.txt"


class TestHuaweiVrp(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = FIXTURE.read_text(encoding="utf-8")
        self.project = ProjectConfig(
            id="hw_test",
            name="Huawei Test",
            vendors=["huawei"],
            ip_mode="subnet_preserve",
            dictionary=[
                {"value": "XX银行", "category": "ORG"},
                {"value": "张三", "category": "PERSON"},
            ],
        )

    def test_huawei_vrp_full_sample(self) -> None:
        mapper = ProjectMapper()
        res = mask_text(self.sample, self.project, mapper)
        out = res.masked_text

        # Secrets, users, hostname, org, person, SN, circuit, PII must be removed
        for secret in [
            "BJ-Core-SW01",
            "FakeSuperCipher9999",
            "FakeIrreversibleHash12345",
            "FakeAdminCipher888",
            "FakeReadComm123",
            "FakeWriteComm456",
            "FakeAuthKey777",
            "FakePrivKey888",
            "FakeRadiusSecret01",
            "FakeTacacsSecret02",
            "FakeIpsecPsk2026",
            "FakePapSecret01",
            "FakeChapSecret02",
            "FakeOspfKey99",
            "netops",
            "ppp_user01",
            "chap_user01",
            "XX银行",
            "张三",
            "210235ABCD1234567890",
            "BJ-DX-2026001",
            "13800138000",
            "ops@demo-corp.local",
            "5489-98ab-12cd",
        ]:
            self.assertNotIn(secret, out, f"Expected {secret!r} to be masked")

        # Command keywords and whitelisted items preserved
        for kept in [
            "V200R022C00SPC500",
            "255.255.255.0",
            "255.255.255.252",
            "0.0.0.255",
            "0.0.0.3",
            "224.0.0.5",
            "224.0.0.18",
            "114.114.114.114",
            "223.5.5.5",
            "local-user admin password cipher",
            "snmp-agent community read cipher",
            "snmp-agent community write simple",
            "DEV_01",
            "[ORG_01]",
            "[PERSON_01]",
            "[SN_01]",
            "[CIRCUIT_01]",
            "0000-5e00-0001",
        ]:
            self.assertIn(kept, out, f"Expected {kept!r} to be preserved or mapped")

        # Hostname linkage in prompts and description
        self.assertIn("<DEV_01>", out)
        self.assertIn("[DEV_01]", out)
        self.assertIn("description To-[ORG_01]-DEV_01-Uplink", out)

        # Subnet consistency between interface IP and static route
        gw = mapper.entries_by_orig["10.88.12.1"]["masked"]
        net = mapper.entries_by_orig["10.88.12.0"]["masked"]
        self.assertEqual(gw.rsplit(".", 1)[0], net.rsplit(".", 1)[0])

    def test_mask_description_and_one_way_secrets(self) -> None:
        mapper = ProjectMapper()
        res = mask_text(
            self.sample,
            self.project,
            mapper,
            mask_description=True,
            one_way_secrets=True,
        )
        self.assertIn("description [DESC_01]", res.masked_text)
        self.assertIn("[SECRET_REDACTED]", res.masked_text)
        # No SECRET entries persisted into mapping table when one_way_secrets=True
        secret_entries = [e for e in mapper.list_entries() if e["category"] == "SECRET"]
        self.assertEqual(secret_entries, [])


if __name__ == "__main__":
    unittest.main()
