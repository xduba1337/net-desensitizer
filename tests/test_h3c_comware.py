"""Unit tests for H3C Comware desensitization rules."""

import unittest
from pathlib import Path

from core.engine import mask_text
from core.mapper import ProjectMapper
from core.models import ProjectConfig

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "h3c_comware_sample.txt"


class TestH3cComware(unittest.TestCase):
    def test_h3c_comware_full_sample(self) -> None:
        sample = FIXTURE.read_text(encoding="utf-8")
        project = ProjectConfig(id="h3c_test", name="H3C Test", vendors=["h3c"])
        mapper = ProjectMapper()
        res = mask_text(sample, project, mapper)
        out = res.masked_text

        for secret in [
            "SH-Agg-S6800",
            "FakeH3cSuperHash123",
            "ops_zhang",
            "FakeH3cUserHash456",
            "FakeH3cAdminCipher789",
            "FakeH3cReadComm",
            "FakeH3cWriteComm",
            "FakeH3cRadAuthKey",
            "FakeH3cRadAcctKey",
            "FakeH3cIkePsk",
            "h3c_pap_u",
            "FakeH3cPapPwd",
            "h3c_chap_u",
            "FakeH3cChapPwd",
            "FakeH3cOspfKey",
            "00e0-fc12-3456",
            "internal.demo.corp",
        ]:
            self.assertNotIn(secret, out, f"Expected {secret!r} to be masked")

        for kept in [
            "version 7.1.070",
            "R2612P01",
            "local-user admin class manage",
            "DEV_01",
            "[DEV_01]",
            "0000-5e00-0001",
            "key authentication cipher",
            "key accounting cipher",
            "host-01.example.internal",
        ]:
            self.assertIn(kept, out, f"Expected {kept!r} to remain/appear")


if __name__ == "__main__":
    unittest.main()
