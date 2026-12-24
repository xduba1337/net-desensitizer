"""Unit tests for V2 two-tier reverse restore, residual warnings, and supernet alignment."""

import ipaddress
import unittest

from core.engine import mask_text, restore_text
from core.mapper import ProjectMapper
from core.models import ProjectConfig


class TestSupernetMapperAndRestore(unittest.TestCase):
    def test_two_tier_single_pass_restore_and_no_double_pollution(self) -> None:
        # Simulate a project where 10.88.5.0/24 was mapped to 10.200.5.0/24,
        # and 10.200.5.69 itself was originally 10.88.5.69.
        # Ensure single-pass restore handles derived .0/24, .1, .254, .x, .X, .*
        # without ever double-substituting if an original prefix overlapped.
        project = ProjectConfig(id="t_restore", name="Restore", vendors=["cisco"])
        mapper = ProjectMapper()
        src = (
            "interface Vlan10\n"
            " ip address 10.88.5.69 255.255.255.0\n"
            "interface Vlan20\n"
            " ip address 10.88.9.10 255.255.255.0\n"
        )
        res = mask_text(src, project, mapper)
        m_69 = mapper.entries_by_orig["10.88.5.69"]["masked"]
        prefix_5 = m_69.rsplit(".", 1)[0]
        m_10 = mapper.entries_by_orig["10.88.9.10"]["masked"]
        prefix_9 = m_10.rsplit(".", 1)[0]

        ai_summary = (
            f"Vlan10 network: {prefix_5}.0/24 ({prefix_5}.1 ~ {prefix_5}.254)\n"
            f"Exact host: {m_69}, wildcard: {prefix_5}.x, {prefix_5}.X, {prefix_5}.*\n"
            f"Vlan20 range: {prefix_9}.x\n"
            f"Invalid host should stay untouched: {prefix_5}.999 {prefix_5}.01\n"
        )
        restored = restore_text(ai_summary, mapper)
        self.assertIn("10.88.5.0/24 (10.88.5.1 ~ 10.88.5.254)", restored.restored_text)
        self.assertIn("Exact host: 10.88.5.69, wildcard: 10.88.5.x, 10.88.5.X, 10.88.5.*", restored.restored_text)
        self.assertIn("Vlan20 range: 10.88.9.x", restored.restored_text)
        self.assertIn(f"{prefix_5}.999 {prefix_5}.01", restored.restored_text)
        self.assertGreaterEqual(restored.bucket_restored_count, 6)
        self.assertEqual(restored.restored_count, 1 + restored.bucket_restored_count)
        self.assertIn("10.200.", res.masked_text)

    def test_residual_scanner_detects_abbreviations_and_placeholders(self) -> None:
        mapper = ProjectMapper(
            {
                "project_id": "t_res",
                "subnet_buckets": {"10.88.254": [10, 200, 6]},
                "original_prefixes": ["10.88.254"],
                "entries": [
                    {
                        "original": "10.88.254.69",
                        "masked": "10.200.6.69",
                        "category": "IPV4",
                        "count": 1,
                    },
                    {
                        "original": "aabb.ccdd.eeff",
                        "masked": "0000.5e00.0002",
                        "category": "MAC",
                        "count": 1,
                    },
                ],
            }
        )
        ai_text = (
            "ip helper-address 10.200.6.69 / 6.70\n"
            "static mac 0000.5e00.0002~0004\n"
            "description [DESC_99] and [SECRET_REDACTED]\n"
        )
        restored = mapper.restore_text(ai_text)
        # Original cell text must not be guessed for 6.70 or ~0004
        self.assertIn("10.88.254.69 / 6.70", restored.restored_text)
        self.assertIn("aabb.ccdd.eeff~0004", restored.restored_text)

        vals = {w.value for w in restored.residual_warnings}
        locs = {w.location for w in restored.residual_warnings}
        self.assertIn("6.70", vals)
        self.assertIn("~0004", vals)
        self.assertIn("[DESC_99]", vals)
        self.assertNotIn("[SECRET_REDACTED]", vals)
        self.assertEqual(locs, {"L1", "L2", "L3"})

        # Custom location_prefix for Excel cells
        cell_res = mapper.restore_text("ip helper 10.200.6.69 / 6.70", location_prefix="设备概览!D9")
        self.assertEqual(cell_res.residual_warnings[0].location, "设备概览!D9")

    def test_supernet_slash23_and_slash24_never_overlap(self) -> None:
        # Synthetic SW01-style config: Vlan500 (/24) and Vlan100 (/23) must not overlap after masking
        cfg = (
            "interface Vlan100\n"
            " ip address 10.88.68.4 255.255.254.0\n"
            " ip helper-address 10.88.5.69\n"
            "interface Vlan500\n"
            " ip address 10.88.71.4 255.255.255.0\n"
            "interface Vlan950\n"
            " ip address 192.168.88.253 255.255.255.0\n"
            "ip route 0.0.0.0 0.0.0.0 10.88.68.1\n"
        )
        project = ProjectConfig(id="sw_super", name="Supernet", vendors=["cisco"])
        mapper = ProjectMapper()
        res = mask_text(cfg, project, mapper)

        m_100 = mapper.entries_by_orig["10.88.68.4"]["masked"]
        m_500 = mapper.entries_by_orig["10.88.71.4"]["masked"]
        net_100 = ipaddress.IPv4Network(f"{m_100}/23", strict=False)
        net_500 = ipaddress.IPv4Network(f"{m_500}/24", strict=False)
        self.assertFalse(net_100.overlaps(net_500))
        self.assertEqual(int(net_100.network_address.packed[2]) % 2, 0)

        # AI-derived /23 summary & host bounds restore accurately
        ai_report = (
            f"Vlan100: {net_100.with_prefixlen} ({net_100.network_address + 1} ~ {net_100.broadcast_address - 1})\n"
            f"Vlan500: {net_500.with_prefixlen}\n"
        )
        restored = restore_text(ai_report, mapper)
        self.assertIn("10.88.68.0/23 (10.88.68.1 ~ 10.88.69.254)", restored.restored_text)
        self.assertIn("10.88.71.0/24", restored.restored_text)
        self.assertIn("10.200.", res.masked_text)

    def test_supernet_slash22_huawei_wildcard_and_legacy_compat(self) -> None:
        cfg = (
            "interface Vlanif20\n"
            " ip address 10.77.8.1 22\n"
            "acl number 2000\n"
            " rule 5 permit source 172.16.4.0 0.0.1.255\n"
        )
        mapper = ProjectMapper()
        mask_text(cfg, ProjectConfig(id="hw_super", name="HW", vendors=["huawei"]), mapper)
        m_22 = mapper.entries_by_orig["10.77.8.1"]["masked"]
        net_22 = ipaddress.IPv4Network(f"{m_22}/22", strict=False)
        self.assertEqual(int(net_22.network_address.packed[2]) % 4, 0)
        m_acl = mapper.entries_by_orig["172.16.4.0"]["masked"]
        net_acl = ipaddress.IPv4Network(f"{m_acl}/23", strict=False)
        self.assertEqual(int(net_acl.network_address.packed[2]) % 2, 0)

        # Legacy mapping compatibility: if 10.88.68 is already mapped, do not overwrite it
        legacy_mapper = ProjectMapper(
            {
                "project_id": "legacy",
                "subnet_buckets": {"10.88.68": [10, 200, 3]},
                "original_prefixes": ["10.88.68"],
                "entries": [],
            }
        )
        mask_text(
            "interface Vlan100\n ip address 10.88.68.4 255.255.254.0\n",
            ProjectConfig(id="legacy", name="Legacy", vendors=["cisco"]),
            legacy_mapper,
        )
        self.assertEqual(legacy_mapper.subnet_buckets["10.88.68"], [10, 200, 3])


if __name__ == "__main__":
    unittest.main()
