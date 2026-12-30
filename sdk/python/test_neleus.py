"""Tests for the HTTP client that need no server.

Run:
    python3 -m pytest test_neleus.py     # or: python3 test_neleus.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

import neleus


class ConnStr(unittest.TestCase):
    def test_the_default_port_goes_on_the_host_not_after_a_path(self):
        parse = neleus._parse_conn_str
        self.assertEqual(
            parse("neleuss://tok@db.example/base"),
            ("https://db.example:7117/base", "tok"),
        )
        self.assertEqual(
            parse("neleus://db.example:9000/base/"),
            ("http://db.example:9000/base", None),
        )
        self.assertEqual(parse("neleus://db.example"), ("http://db.example:7117", None))

    def test_a_bare_ipv6_address_takes_the_default_port(self):
        parse = neleus._parse_conn_str
        self.assertEqual(parse("neleus://[::1]"), ("http://[::1]:7117", None))
        self.assertEqual(
            parse("neleuss://tok@[2001:db8::1]:9/base"),
            ("https://[2001:db8::1]:9/base", "tok"),
        )


class Headers(unittest.TestCase):
    def test_a_line_break_in_the_head_is_refused_unsent(self):
        # Nothing listens: a request that got as far as connecting fails otherwise.
        http = neleus.HttpTransport("http://127.0.0.1:1")
        with self.assertRaises(ValueError):
            http.blob_put(b"x", head="main\r\nx-neleus-head: other")


if __name__ == "__main__":
    unittest.main()
