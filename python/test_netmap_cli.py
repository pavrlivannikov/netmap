"""Smoke-тесты CLI netmap.py (argparse, version, scan/topology с экспортом)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import netmap  # noqa: E402


class TestCli(unittest.TestCase):

    def test_version(self):
        rc = netmap.main(["--version"])
        self.assertEqual(rc, 0)

    def test_no_args_shows_help(self):
        rc = netmap.main([])
        self.assertEqual(rc, 2)

    def test_scan_quick_loopback(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "r.json")
            rc = netmap.main(["scan", "127.0.0.0/30", "--mode", "quick",
                              "-o", out, "-f", "json"])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(out))
            with open(out, encoding="utf-8") as f:
                data = json.load(f)
            self.assertIn("devices", data)

    def test_topology_dot_export(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "topo.dot")
            rc = netmap.main(["topology", "127.0.0.0/30",
                              "-o", out, "-f", "dot"])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(out))
            with open(out, encoding="utf-8") as f:
                self.assertIn("digraph", f.read())

    def test_console_callbacks_full_interface(self):
        from netmap_device import ScanCallbacks
        cbs = netmap.ConsoleCallbacks()
        for name in ("on_progress", "on_error", "on_device_found", "on_complete"):
            self.assertTrue(callable(getattr(cbs, name)), name)
        base = ScanCallbacks()
        self.assertTrue(hasattr(base, "on_error"))


if __name__ == "__main__":
    unittest.main()
