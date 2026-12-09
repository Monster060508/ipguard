import unittest

import support  # noqa: F401

from core import hostname


class EncodeTest(unittest.TestCase):
    def test_encode(self):
        self.assertEqual(hostname._encode_dns_name("a.b"), b"\x01a\x01b\x00")
        self.assertEqual(hostname._encode_dns_name(""), b"\x00")

    def test_label_too_long(self):
        with self.assertRaises(ValueError):
            hostname._encode_dns_name("a" * 64)

    def test_total_too_long(self):
        with self.assertRaises(ValueError):
            hostname._encode_dns_name(".".join(["a" * 60] * 5))


class DecodeTest(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(hostname._decode_dns_name(b"\x01a\x01b\x00", 0), ("a.b", 5))

    def test_pointer(self):
        buf = b"\x03abc\x00" + b"\xc0\x00"
        self.assertEqual(hostname._decode_dns_name(buf, 5), ("abc", 7))
        # 指针指回自身，靠跳数上限防环
        self.assertIsNone(hostname._decode_dns_name(b"\xc0\x00", 0)[0])

    def test_truncated(self):
        self.assertIsNone(hostname._decode_dns_name(b"\x05ab", 0)[0])


class CleanTest(unittest.TestCase):
    def test_strip_suffix(self):
        self.assertEqual(hostname._clean("printer-01.local"), "printer-01")

    def test_reject_numeric_and_empty(self):
        self.assertIsNone(hostname._clean("12345"))
        self.assertIsNone(hostname._clean(""))
        self.assertIsNone(hostname._clean("localhost"))

    def test_bytes(self):
        self.assertEqual(hostname._clean(b"pc-01"), "pc-01")


if __name__ == "__main__":
    unittest.main()
