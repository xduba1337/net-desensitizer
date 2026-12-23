"""Round-trip restoration, cross-document consistency, and Pass 1 dictionary tests."""

import unittest
from pathlib import Path

from core.engine import mask_text, restore_text
from core.mapper import ProjectMapper
from core.models import ProjectConfig

HW_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "huawei_vrp_sample.txt"


class TestRoundTrip(unittest.TestCase):
    def test_roundtrip_with_ai_edits_and_new_lines(self) -> None:
        sample = HW_FIXTURE.read_text(encoding="utf-8")
        project = ProjectConfig(
            id="rt_test",
            name="RoundTrip",
            vendors=["huawei", "h3c"],
            dictionary=[
                {"value": "XX银行北京数据中心", "category": "ORG"},
                {"value": "XX银行", "category": "ORG"},
                {"value": "张三", "category": "PERSON"},
            ],
        )
        mapper = ProjectMapper()
        masked = mask_text(sample, project, mapper)

        # Simulate external AI adding commentary and a new config line
        ai_output = (
            "# AI建议：优化OSPF认证与路由\n"
            + masked.masked_text
            + "\n# 新增检查命令\ndisplay ospf peer brief\n"
        )
        restored = restore_text(ai_output, mapper)

        expected = (
            "# AI建议：优化OSPF认证与路由\n"
            + sample
            + "\n# 新增检查命令\ndisplay ospf peer brief\n"
        )
        self.assertEqual(restored.restored_text, expected)
        self.assertGreater(restored.restored_count, 20)
        self.assertEqual(restored.unmatched_in_input, [])

    def test_dictionary_longest_match_and_cross_doc_consistency(self) -> None:
        project = ProjectConfig(
            id="cross_doc",
            name="Cross Doc",
            vendors=["huawei"],
            dictionary=[
                {"value": "XX银行", "category": "ORG"},
                {"value": "XX银行北京数据中心", "category": "ORG"},
            ],
        )
        mapper = ProjectMapper()

        doc1 = "机房: XX银行北京数据中心\nsysname BJ-Core-01\nip address 10.50.1.1 255.255.255.0\n"
        doc2 = "客户: XX银行，主备对接 BJ-Core-01 网关 10.50.1.1\n"

        res1 = mask_text(doc1, project, mapper)
        res2 = mask_text(doc2, project, mapper)

        # Longest dictionary match wins in doc1
        self.assertIn("[ORG_01]", res1.masked_text)
        self.assertIn("[ORG_02]", res2.masked_text)

        # Same IP and hostname map identically across both documents
        mapped_ip = mapper.entries_by_orig["10.50.1.1"]["masked"]
        mapped_dev = mapper.entries_by_orig["BJ-Core-01"]["masked"]
        self.assertIn(mapped_ip, res1.masked_text)
        self.assertIn(mapped_ip, res2.masked_text)
        self.assertIn(mapped_dev, res1.masked_text)
        self.assertIn(mapped_dev, res2.masked_text)

    def test_ipv6_idcard_pem_url_roundtrip(self) -> None:
        sample = (
            "ipv6 address 2400:da00:1234:5678::10\n"
            "idcard 110101199001011234\n"
            "db postgres://admin:SuperDbPass!@10.1.2.3/app\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "FAKEKEYDATA1234567890\n"
            "-----END PRIVATE KEY-----\n"
        )
        project = ProjectConfig(id="misc_rt", name="Misc RT", vendors=["huawei"])
        mapper = ProjectMapper()
        masked = mask_text(sample, project, mapper)
        self.assertNotIn("2400:da00:1234:5678::10", masked.masked_text)
        self.assertIn("2001:db8:", masked.masked_text)
        self.assertNotIn("110101199001011234", masked.masked_text)
        self.assertNotIn("SuperDbPass!", masked.masked_text)
        self.assertNotIn("FAKEKEYDATA1234567890", masked.masked_text)
        self.assertIn("[PEM_BLOCK_01]", masked.masked_text)

        restored = restore_text(masked.masked_text, mapper)
        self.assertEqual(restored.restored_text, sample)


if __name__ == "__main__":
    unittest.main()
