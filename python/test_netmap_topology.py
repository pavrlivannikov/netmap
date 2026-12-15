"""Тесты netmap_topology (BFS LLDP-обход) — SNMP замокан."""
import sys
import types
import unittest
from unittest import mock


class _FakeSnmpClient:
    """Мок SnmpClient: две связки A<->B, у C нет SNMP."""

    def __init__(self, community="public", timeout=1.0):
        self.calls = []

    def probe(self, target):
        return target != "10.0.0.3"

    def _get_string(self, target, oid):
        return {"10.0.0.1": "SW-CORE", "10.0.0.2": "SW-ACCESS"}.get(target, "")

    def get_lldp_neighbors(self, target):
        if target == "10.0.0.1":
            return [(1, "SW-ACCESS", "Gi0/24")]
        if target == "10.0.0.2":
            return [(24, "SW-CORE", "Gi0/1")]
        return []

    def get_fdb(self, target):
        return [("1", "aa:bb:cc:dd:ee:ff", 5)] if target == "10.0.0.1" else []


def _install_fake_snmp():
    fake_mod = types.ModuleType("netmap_snmp")
    fake_mod.SnmpClient = _FakeSnmpClient
    return mock.patch.dict(sys.modules, {"netmap_snmp": fake_mod})


class TestTopology(unittest.TestCase):

    def test_bfs_discovers_neighbors(self):
        with _install_fake_snmp():
            from netmap_topology import build_topology
            g = build_topology(["10.0.0.1"], max_depth=3)
        # SW-ACCESS найден через name_to_ip только после его own visit?
        # На depth0 имя соседа ещё не в map — но BFS идёт по known roots.
        self.assertIn("10.0.0.1", g.nodes)
        self.assertTrue(g.nodes["10.0.0.1"].snmp)
        self.assertEqual(g.nodes["10.0.0.1"].name, "SW-CORE")
        self.assertGreaterEqual(len(g.edges), 1)

    def test_bfs_multiple_roots_resolves_names(self):
        with _install_fake_snmp():
            from netmap_topology import build_topology
            g = build_topology(["10.0.0.1", "10.0.0.2"])
            # После регистрации обоих имён рёбра должны ссылаться на IP
            targets = {e.target for e in g.edges}
            self.assertTrue(targets & {"10.0.0.1", "10.0.0.2"})
            self.assertNotIn("10.0.0.3", [n for n in g.nodes if g.nodes[n].snmp])

    def test_unreachable_no_snmp(self):
        with _install_fake_snmp():
            from netmap_topology import build_topology
            g = build_topology(["10.0.0.3"])
        self.assertIn("10.0.0.3", g.nodes)
        self.assertFalse(g.nodes["10.0.0.3"].snmp)
        self.assertEqual(g.edges, [])

    def test_resolve_neighbor_names(self):
        with _install_fake_snmp():
            from netmap_topology import build_topology, resolve_neighbor_names
            g = build_topology(["10.0.0.1"])
            fixed = resolve_neighbor_names(g, {"sw-access": "10.0.0.9"})
        self.assertGreaterEqual(fixed, 1)
        self.assertIn("10.0.0.9", g.nodes)
        self.assertNotIn("SW-ACCESS", g.unresolved)

    def test_max_nodes_limit(self):
        with _install_fake_snmp():
            from netmap_topology import build_topology
            ips = [f"10.0.0.{i}" for i in range(1, 30)]
            g = build_topology(ips, max_nodes=5)
        self.assertLessEqual(len(g.nodes), 6)

    def test_invalid_ip_skipped(self):
        with _install_fake_snmp():
            from netmap_topology import build_topology
            g = build_topology(["not-an-ip", "999.1.1.1", "10.0.0.1"])
        self.assertNotIn("not-an-ip", g.nodes)
        self.assertIn("10.0.0.1", g.nodes)

    def test_to_dot_output(self):
        with _install_fake_snmp():
            from netmap_topology import build_topology
            g = build_topology(["10.0.0.1", "10.0.0.2"])
        dot = g.to_dot()
        self.assertIn("graph NetMapTopo", dot)
        self.assertIn('"10.0.0.1"', dot)
        self.assertIn("lldp", dot)


if __name__ == "__main__":
    unittest.main()
