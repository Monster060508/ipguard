import socket
import struct
import unittest

import support  # noqa: F401

from core import neighbor


def tlv(tlv_type, value=b""):
    return struct.pack("!H", (tlv_type << 9) | len(value)) + value


def cdp_tlv(tlv_type, value=b""):
    return struct.pack("!HH", tlv_type, len(value) + 4) + value


class LldpTest(unittest.TestCase):
    def test_full_pdu(self):
        payload = (
            tlv(neighbor.TLV_CHASSIS, b"\x04\xaa\xbb\xcc\xdd\xee\x01")
            + tlv(neighbor.TLV_PORT, b"\x05Gi1/0/1")
            + tlv(neighbor.TLV_SYSTEM_NAME, b"SW-CORE-01")
            + tlv(neighbor.TLV_MGMT_ADDR,
                  bytes([4, 1]) + socket.inet_aton("10.0.0.1") + b"\x00\x00\x00\x00")
            + tlv(neighbor.TLV_END)
        )
        info = neighbor.parse_lldp(payload)
        self.assertEqual(info["chassis_id"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(info["port_id"], "Gi1/0/1")
        self.assertEqual(info["system_name"], "SW-CORE-01")
        self.assertEqual(info["mgmt_ip"], "10.0.0.1")

    def test_truncated_value_stops(self):
        payload = struct.pack("!H", (neighbor.TLV_SYSTEM_NAME << 9) | 10) + b"abc"
        self.assertEqual(neighbor.parse_lldp(payload), {})

    def test_end_tlv_stops(self):
        payload = tlv(neighbor.TLV_SYSTEM_NAME, b"A") + tlv(neighbor.TLV_END) \
            + tlv(neighbor.TLV_SYSTEM_DESC, b"ignored")
        info = neighbor.parse_lldp(payload)
        self.assertEqual(info["system_name"], "A")
        self.assertNotIn("system_desc", info)


class CdpTest(unittest.TestCase):
    def test_basic(self):
        payload = b"\x00\x00\x00\x00" + (
            cdp_tlv(0x0001, b"SW-ACC-02")
            + cdp_tlv(0x0006, b"Cisco WS-C2960X")
            + cdp_tlv(0x000A, struct.pack("!H", 10) + b"\x00\x00")
        )
        info = neighbor.parse_cdp(payload)
        self.assertEqual(info["system_name"], "SW-ACC-02")
        self.assertEqual(info["platform"], "Cisco WS-C2960X")
        self.assertEqual(info["native_vlan"], 10)

    def test_address_tlv_truncated(self):
        payload = b"\x00\x00\x00\x00" + cdp_tlv(
            0x0002, struct.pack("!I", 1) + bytes([1, 8]) + b"\x0a\x00")   # plen=8 但只有 2 字节
        info = neighbor.parse_cdp(payload)
        self.assertNotIn("mgmt_ip", info)

    def test_short_payload(self):
        self.assertEqual(neighbor.parse_cdp(b"\x00\x01"), {})


class StripVlanTest(unittest.TestCase):
    def test_single_and_double(self):
        base = b"\x00" * 12 + b"\x08\x00" + b"\x00" * 4
        etype, off = neighbor._strip_vlan(base)
        self.assertEqual((etype, off), (0x0800, 14))

        one = base[:12] + b"\x81\x00\x00\x0a" + base[12:]
        self.assertEqual(neighbor._strip_vlan(one), (0x0800, 18))

        two = one[:12] + b"\x88\xa8\x00\x0a" + one[12:]
        self.assertEqual(neighbor._strip_vlan(two), (0x0800, 22))

    def test_short(self):
        self.assertEqual(neighbor._strip_vlan(b"\x00"), (None, None))


class ModelTest(unittest.TestCase):
    def test_h3c(self):
        text = ("H3C Comware Platform Software, Software Version 7.1.070\n"
                "H3C S5130S-28S-EI\nCopyright (c) 2004-2021 New H3C")
        self.assertEqual(neighbor.extract_model(text), "H3C S5130S-28S-EI")

    def test_cisco(self):
        text = ("Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3\n"
                "Cisco WS-C2960X-48FPS-L")
        self.assertEqual(neighbor.extract_model(text), "Cisco WS-C2960X-48FPS-L")

    def test_tidy_trailing_words(self):
        self.assertEqual(neighbor._tidy_model("HUAWEI S5720-28X-SI-AC Routing Switch"),
                         "HUAWEI S5720-28X-SI-AC")

    def test_noise_only(self):
        self.assertIsNone(neighbor.extract_model("Software Version 1.2.3"))


if __name__ == "__main__":
    unittest.main()
