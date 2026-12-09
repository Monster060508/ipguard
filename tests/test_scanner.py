import struct
import unittest

import support  # noqa: F401  必须在 core 之前导入

from core import scanner


def mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", ""))


def reply_frame(src_mac, src_ip, dst_mac, dst_ip, tags=0):
    eth = struct.pack("!6s6sH", mac_bytes(dst_mac), mac_bytes(src_mac), 0x0806)
    for _ in range(tags):
        eth = eth[:12] + b"\x81\x00\x00\x0a" + eth[12:]
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2,
                      mac_bytes(src_mac), socket_inet(src_ip),
                      mac_bytes(dst_mac), socket_inet(dst_ip))
    return eth + arp


def socket_inet(ip):
    import socket
    return socket.inet_aton(ip)


class BuildRequestTest(unittest.TestCase):
    def test_fields(self):
        frame = scanner._build_request("aa:bb:cc:dd:ee:01", "192.168.1.2", "192.168.1.9")
        self.assertEqual(frame[0:6], b"\xff" * 6)
        self.assertEqual(frame[6:12], mac_bytes("aa:bb:cc:dd:ee:01"))
        self.assertEqual(struct.unpack("!H", frame[12:14])[0], 0x0806)
        arp = frame[14:]
        self.assertEqual(struct.unpack("!H", arp[6:8])[0], 1)      # request
        self.assertEqual(arp[14:18], socket_inet("192.168.1.2"))
        self.assertEqual(arp[24:28], socket_inet("192.168.1.9"))


class ParseArpTest(unittest.TestCase):
    def test_request_roundtrip(self):
        frame = scanner._build_request("aa:bb:cc:dd:ee:01", "10.0.0.2", "10.0.0.9")
        self.assertEqual(scanner._parse_arp(frame),
                         ("10.0.0.2", "aa:bb:cc:dd:ee:01", 1))

    def test_single_and_double_vlan_tag(self):
        base = scanner._build_request("aa:bb:cc:dd:ee:01", "10.0.0.2", "10.0.0.9")
        for tags in (1, 2):
            frame = base
            for _ in range(tags):
                frame = frame[:12] + b"\x81\x00\x00\x0a" + frame[12:]
            self.assertEqual(scanner._parse_arp(frame)[0], "10.0.0.2")

    def test_truncated_and_non_arp(self):
        self.assertIsNone(scanner._parse_arp(b"\x00" * 20))
        frame = b"\x00" * 12 + b"\x08\x00" + b"\x00" * 40     # IPv4 而非 ARP
        self.assertIsNone(scanner._parse_arp(frame))

    def test_zero_sender_ip_ignored(self):
        frame = bytearray(scanner._build_request("aa:bb:cc:dd:ee:01", "10.0.0.2", "10.0.0.9"))
        frame[28:32] = b"\x00\x00\x00\x00"
        self.assertIsNone(scanner._parse_arp(bytes(frame)))


class ParseReplyTest(unittest.TestCase):
    def test_reply_only(self):
        reply = reply_frame("aa:bb:cc:dd:ee:02", "10.0.0.5", "aa:bb:cc:dd:ee:01", "10.0.0.2")
        self.assertEqual(scanner._parse_reply(reply), ("10.0.0.5", "aa:bb:cc:dd:ee:02"))
        request = scanner._build_request("aa:bb:cc:dd:ee:01", "10.0.0.2", "10.0.0.5")
        self.assertIsNone(scanner._parse_reply(request))

    def test_double_tag(self):
        reply = reply_frame("aa:bb:cc:dd:ee:02", "10.0.0.5",
                            "aa:bb:cc:dd:ee:01", "10.0.0.2", tags=2)
        self.assertEqual(scanner._parse_reply(reply)[0], "10.0.0.5")


class MergeTest(unittest.TestCase):
    def test_dedupe_and_vendor_kept(self):
        base = [{"ip": "10.0.0.2", "mac": "aa", "vendor": "Cisco"}]
        extra = [{"ip": "10.0.0.2", "mac": "aa", "vendor": "Unknown"},
                 {"ip": "10.0.0.2", "mac": "bb", "vendor": "H3C"}]
        merged = scanner._merge(base, extra)
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0]["vendor"], "Cisco")
        self.assertEqual([r["mac"] for r in merged], ["aa", "bb"])

    def test_ip_numeric_order(self):
        rows = [{"ip": ip, "mac": "aa", "vendor": "x"} for ip in ("10.0.0.10", "10.0.0.2")]
        self.assertEqual([r["ip"] for r in scanner._merge(rows, [])],
                         ["10.0.0.2", "10.0.0.10"])
        self.assertEqual(scanner._ip_key("192.168.1.1"), (192, 168, 1, 1))


if __name__ == "__main__":
    unittest.main()
