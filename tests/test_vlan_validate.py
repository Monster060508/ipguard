import unittest

import support  # noqa: F401

from core import vlan


class ValidateTest(unittest.TestCase):
    def test_valid(self):
        net, ip = vlan.validate("192.168.1.0/29", "192.168.1.2")
        self.assertEqual(str(net), "192.168.1.0/29")
        self.assertEqual(str(ip), "192.168.1.2")

    def test_too_small_prefix(self):
        with self.assertRaises(ValueError):
            vlan.validate("192.168.1.0/30", "192.168.1.2")

    def test_probe_outside(self):
        with self.assertRaises(ValueError):
            vlan.validate("192.168.1.0/24", "192.168.2.2")

    def test_network_and_broadcast(self):
        with self.assertRaises(ValueError):
            vlan.validate("192.168.1.0/24", "192.168.1.0")
        with self.assertRaises(ValueError):
            vlan.validate("192.168.1.0/24", "192.168.1.255")

    def test_multicast_and_reserved(self):
        with self.assertRaises(ValueError):
            vlan.validate("224.0.0.0/24", "224.0.0.1")
        with self.assertRaises(ValueError):
            vlan.validate("0.0.0.0/24", "0.0.0.1")

    def test_ipv6(self):
        with self.assertRaises(ValueError):
            vlan.validate("2001:db8::/64", "2001:db8::2")

    def test_bad_literal(self):
        with self.assertRaises(ValueError):
            vlan.validate("not-a-subnet", "192.168.1.2")

    def test_create_checks_vid_and_parent(self):
        with self.assertRaises(ValueError):
            vlan.create(0, "eth1", "192.168.1.0/24", "192.168.1.2")
        with self.assertRaises(ValueError):
            vlan.create(4095, "eth1", "192.168.1.0/24", "192.168.1.2")
        with self.assertRaises(ValueError):
            vlan.create(10, "no-such-iface", "192.168.1.0/24", "192.168.1.2")


if __name__ == "__main__":
    unittest.main()
