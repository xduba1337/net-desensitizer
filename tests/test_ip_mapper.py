"""Unit tests for IPv4 subnet-preserving mapping, collision avoidance, and whitelist."""

import unittest

from core.engine import mask_text
from core.mapper import ProjectMapper
from core.models import ProjectConfig


class TestIpMapperAndWhitelist(unittest.TestCase):
    def _make_project(self, ip_mode: str = "subnet_preserve") -> ProjectConfig:
        return ProjectConfig(id="test_ip", name="IP Test", vendors=["huawei", "h3c"], ip_mode=ip_mode)

    def test_subnet_preserve_consistency(self) -> None:
        text = (
            "interface Vlanif10\n"
            " ip address 10.88.12.1 255.255.255.0\n"
            "ip route-static 10.88.12.0 255.255.255.0 10.88.12.254\n"
            "interface GE0/0/2\n"
            " ip address 10.99.1.1 255.255.255.252\n"
            "ip route-static 0.0.0.0 0.0.0.0 10.99.1.2\n"
        )
        mapper = ProjectMapper()
        res = mask_text(text, self._make_project(), mapper)

        # Subnet masks and 0.0.0.0 must be preserved
        self.assertIn("255.255.255.0", res.masked_text)
        self.assertIn("255.255.255.252", res.masked_text)
        self.assertIn("0.0.0.0", res.masked_text)

        # Same /24 keeps same mapped prefix and host bits
        m_gw = mapper.entries_by_orig["10.88.12.1"]["masked"]
        m_net = mapper.entries_by_orig["10.88.12.0"]["masked"]
        m_nh = mapper.entries_by_orig["10.88.12.254"]["masked"]
        self.assertEqual(m_gw.rsplit(".", 1)[0], m_net.rsplit(".", 1)[0])
        self.assertEqual(m_gw.rsplit(".", 1)[0], m_nh.rsplit(".", 1)[0])
        self.assertTrue(m_gw.endswith(".1"))
        self.assertTrue(m_net.endswith(".0"))
        self.assertTrue(m_nh.endswith(".254"))

        # /30 endpoints share prefix with .1 and .2
        m_p1 = mapper.entries_by_orig["10.99.1.1"]["masked"]
        m_p2 = mapper.entries_by_orig["10.99.1.2"]["masked"]
        self.assertEqual(m_p1.rsplit(".", 1)[0], m_p2.rsplit(".", 1)[0])
        self.assertTrue(m_p1.endswith(".1"))
        self.assertTrue(m_p2.endswith(".2"))

    def test_collision_avoidance_with_10_200_1_0(self) -> None:
        text = (
            "ip route-static 10.88.12.0 255.255.255.0 10.88.12.1\n"
            "interface GE0/0/9\n"
            " ip address 10.200.1.1 255.255.255.0\n"
        )
        mapper = ProjectMapper()
        mask_text(text, self._make_project(), mapper)

        m_88 = mapper.entries_by_orig["10.88.12.1"]["masked"]
        m_200 = mapper.entries_by_orig["10.200.1.1"]["masked"]
        self.assertFalse(m_88.startswith("10.200.1."))
        self.assertFalse(m_200.startswith("10.200.1."))
        self.assertNotEqual(m_88.rsplit(".", 1)[0], m_200.rsplit(".", 1)[0])

    def test_all_classes_and_public_fallback(self) -> None:
        text = "\n".join(
            [
                "a 172.16.10.5",
                "b 192.168.200.8",
                "c 100.64.5.9",
                "p1 11.22.33.1",
                "p2 12.22.33.2",
                "p3 13.22.33.3",
                "p4 14.22.33.4",
            ]
        )
        mapper = ProjectMapper()
        mask_text(text, self._make_project(), mapper)

        self.assertTrue(mapper.entries_by_orig["172.16.10.5"]["masked"].startswith("172.31."))
        m_c = mapper.entries_by_orig["192.168.200.8"]["masked"]
        self.assertTrue(m_c.startswith("192.168."))
        self.assertFalse(m_c.startswith("192.168.200."))
        self.assertTrue(mapper.entries_by_orig["100.64.5.9"]["masked"].startswith("100.127."))

        # First 3 public /24s use RFC 5737, 4th falls back to 198.18.x.x
        self.assertEqual(mapper.entries_by_orig["11.22.33.1"]["masked"], "198.51.100.1")
        self.assertEqual(mapper.entries_by_orig["12.22.33.2"]["masked"], "203.0.113.2")
        self.assertEqual(mapper.entries_by_orig["13.22.33.3"]["masked"], "192.0.2.3")
        self.assertTrue(mapper.entries_by_orig["14.22.33.4"]["masked"].startswith("198.18."))

    def test_placeholder_mode(self) -> None:
        text = "priv 10.1.2.3\npub 202.96.128.1\n"
        mapper = ProjectMapper()
        res = mask_text(text, self._make_project(ip_mode="placeholder"), mapper)
        self.assertIn("[IP_PRIV_001]", res.masked_text)
        self.assertIn("[IP_PUB_001]", res.masked_text)

    def test_whitelist_protects_dns_multicast_wildcard_version_and_oid(self) -> None:
        text = (
            "Software Version V200R022C00SPC500\n"
            "Release R2612P01 Version 7.1.070 v1.15.2.3\n"
            "dns server 114.114.114.114 223.5.5.5 8.8.8.8 1.1.1.1\n"
            "multicast 224.0.0.5 224.0.0.6 224.0.0.18\n"
            "loopback 127.0.0.1 broadcast 255.255.255.255\n"
            "ospf 1\n"
            " network 10.10.10.0 0.0.0.255\n"
            "snmp-agent mib-view iso 1.3.6.1.2.1.1.1.0\n"
        )
        mapper = ProjectMapper()
        res = mask_text(text, self._make_project(), mapper)
        for kept in [
            "V200R022C00SPC500",
            "R2612P01",
            "Version 7.1.070",
            "v1.15.2.3",
            "114.114.114.114",
            "223.5.5.5",
            "8.8.8.8",
            "1.1.1.1",
            "224.0.0.5",
            "224.0.0.6",
            "224.0.0.18",
            "127.0.0.1",
            "255.255.255.255",
            "0.0.0.255",
            "1.3.6.1.2.1.1.1.0",
        ]:
            self.assertIn(kept, res.masked_text)
        self.assertNotIn("10.10.10.0", res.masked_text)


if __name__ == "__main__":
    unittest.main()
