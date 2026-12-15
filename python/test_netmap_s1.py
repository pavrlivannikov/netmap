"""
Tests for Sprint S1 (v0.3.1):
  S1.1 — FDB cache in ScanDB + /api/fdb integration
  S1.2 — topology_diff + TOPOLOGY_CHANGE alerts with flapping filter
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

from netmap_device import Device, Edge, ScanResult
from netmap_db import ScanDB
from netmap_monitor import topology_diff
from netmap_alerts import AlertManager, AlertType


# ── helpers ──────────────────────────────────────────────────────

def _dev(ip, mac="aa:bb:cc:00:00:01", ports=None):
    from netmap_device import Port
    return Device(
        ip=ip, mac=mac, hostname="", vendor="", device_type="host",
        status="up", os="", first_seen="", last_seen="",
        ports=[Port(port=p, protocol="tcp") for p in (ports or [])],
    )


def _scan(edges, devices=None, network="192.168.1.0/24"):
    return ScanResult(
        scan_time="2026-12-15T00:00:00",
        network=network,
        devices=devices or [],
        edges=edges,
    )


# ════════════════════════════════════════════════════════════════
# S1.1 — FDB cache in SQLite
# ════════════════════════════════════════════════════════════════

class TestFdbCache:

    def test_table_created(self, tmp_path):
        db = ScanDB(str(tmp_path / "t.db"))
        try:
            row = db.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='fdb_entries'"
            ).fetchone()
            assert row is not None
        finally:
            db.close()

    def test_save_and_get(self, tmp_path):
        db = ScanDB(str(tmp_path / "t.db"))
        try:
            entries = [(10, "AA:BB:CC:DD:EE:01", 3),
                       (10, "aa:bb:cc:dd:ee:02", 4),
                       (20, "ff:ee:dd:cc:bb:aa", 1)]
            assert db.save_fdb("10.0.0.1", entries) == 3
            got = db.get_fdb("10.0.0.1")
            assert got is not None and len(got) == 3
            # MAC нормализован в lower
            macs = {m for _, m, _ in got}
            assert "aa:bb:cc:dd:ee:01" in macs
            assert all(m == m.lower() for m in macs)
        finally:
            db.close()

    def test_replace_on_resave(self, tmp_path):
        db = ScanDB(str(tmp_path / "t.db"))
        try:
            db.save_fdb("10.0.0.1", [(1, "aa:aa:aa:aa:aa:aa", 1)])
            db.save_fdb("10.0.0.1", [(1, "bb:bb:bb:bb:bb:bb", 2),
                                     (1, "cc:cc:cc:cc:cc:cc", 3)])
            got = db.get_fdb("10.0.0.1")
            assert len(got) == 2  # старые удалены
        finally:
            db.close()

    def test_ttl_expiry(self, tmp_path):
        db = ScanDB(str(tmp_path / "t.db"))
        try:
            db.save_fdb("10.0.0.1", [(1, "aa:aa:aa:aa:aa:aa", 1)])
            assert db.get_fdb("10.0.0.1", ttl=300) is not None
            assert db.get_fdb("10.0.0.1", ttl=-1) is None  # TTL истёк
        finally:
            db.close()

    def test_empty_cache_returns_none(self, tmp_path):
        db = ScanDB(str(tmp_path / "t.db"))
        try:
            assert db.get_fdb("10.9.9.9") is None
        finally:
            db.close()

    def test_bad_entries_skipped(self, tmp_path):
        db = ScanDB(str(tmp_path / "t.db"))
        try:
            n = db.save_fdb("10.0.0.1", [
                (1, "aa:bb:cc:dd:ee:ff", 2),
                ("x", "bad", "port"),   # невалидная — пропускается
            ])
            assert n == 1
        finally:
            db.close()

    def test_purge_fdb(self, tmp_path):
        db = ScanDB(str(tmp_path / "t.db"))
        try:
            db.save_fdb("10.0.0.1", [(1, "aa:aa:aa:aa:aa:aa", 1)])
            db.conn.execute(
                "UPDATE fdb_entries SET updated_at = ?", (time.time() - 7200,)
            )
            removed = db.purge_fdb(ttl=3600)
            assert removed == 1
            assert db.get_fdb("10.0.0.1") is None
        finally:
            db.close()


# ════════════════════════════════════════════════════════════════
# S1.2 — topology_diff
# ════════════════════════════════════════════════════════════════

class TestTopologyDiff:

    def test_no_changes(self):
        e = [Edge("10.0.0.1", "10.0.0.2", "lldp")]
        d = topology_diff(_scan(e), _scan(list(e)))
        assert not d["has_changes"]
        assert d["added"] == [] and d["removed"] == []
        assert d["unchanged_count"] == 1

    def test_added_link(self):
        prev = _scan([Edge("10.0.0.1", "10.0.0.2", "lldp")])
        curr = _scan([Edge("10.0.0.1", "10.0.0.2", "lldp"),
                      Edge("10.0.0.2", "10.0.0.3", "snmp")])
        d = topology_diff(prev, curr)
        assert d["has_changes"]
        assert len(d["added"]) == 1
        assert d["added"][0]["type"] == "snmp"
        assert d["removed"] == []

    def test_removed_link(self):
        prev = _scan([Edge("a", "b"), Edge("b", "c")])
        curr = _scan([Edge("a", "b")])
        d = topology_diff(prev, curr)
        assert len(d["removed"]) == 1
        assert d["removed"][0]["target"] == "c" or d["removed"][0]["source"] == "c"

    def test_direction_agnostic(self):
        """A->B и B->A — один и тот же неориентированный линк."""
        prev = _scan([Edge("10.0.0.1", "10.0.0.2", "lldp")])
        curr = _scan([Edge("10.0.0.2", "10.0.0.1", "lldp")])
        d = topology_diff(prev, curr)
        assert not d["has_changes"]

    def test_edge_type_matters(self):
        prev = _scan([Edge("a", "b", "lldp")])
        curr = _scan([Edge("a", "b", "snmp")])
        d = topology_diff(prev, curr)
        assert d["has_changes"]
        assert len(d["added"]) == 1 and len(d["removed"]) == 1


# ════════════════════════════════════════════════════════════════
# S1.2 — TOPOLOGY_CHANGE alerts + flapping filter
# ════════════════════════════════════════════════════════════════

class TestTopologyAlerts:

    def _mgr(self):
        return AlertManager({"topo_flap_window_seconds": 60})

    def test_topology_change_alert_generated(self):
        mgr = self._mgr()
        prev = _scan([Edge("10.0.0.1", "10.0.0.2", "lldp")])
        curr = _scan([Edge("10.0.0.1", "10.0.0.2", "lldp"),
                      Edge("10.0.0.2", "10.0.0.3", "lldp")])
        alerts = mgr.check_topology_changes(prev, curr)
        assert len(alerts) == 1
        a = alerts[0]
        assert a.type == AlertType.TOPOLOGY_CHANGE
        assert a.details["action"] == "added"
        assert a.details["target"] == "10.0.0.3"

    def test_no_alert_when_stable(self):
        mgr = self._mgr()
        e = [Edge("a", "b", "lldp")]
        assert mgr.check_topology_changes(_scan(e), _scan(list(e))) == []

    def test_flapping_suppressed(self):
        """Один и тот же линк туда-сюда в окне flapping -> только первый алерт."""
        mgr = self._mgr()
        s0 = _scan([])
        s1 = _scan([Edge("sw1", "sw2", "lldp")])          # added
        a1 = mgr.check_topology_changes(s0, s1)
        assert len(a1) == 1

        s2 = _scan([])                                      # removed (flap)
        a2 = mgr.check_topology_changes(s1, s2)
        assert a2 == []                                     # подавлен

        s3 = _scan([Edge("sw1", "sw2", "lldp")])           # added again (flap)
        a3 = mgr.check_topology_changes(s2, s3)
        assert a3 == []

    def test_flapping_window_expiry(self):
        """После выхода из окна flapping линк снова генерирует алерт."""
        mgr = self._mgr()
        mgr.topo_flap_window = 0.01
        s0 = _scan([])
        s1 = _scan([Edge("sw1", "sw2")])
        assert len(mgr.check_topology_changes(s0, s1)) == 1
        time.sleep(0.05)
        assert len(mgr.check_topology_changes(s1, s0)) == 1  # окно истекло

    def test_different_links_independent(self):
        mgr = self._mgr()
        s0 = _scan([])
        s1 = _scan([Edge("a", "b"), Edge("c", "d")])
        alerts = mgr.check_topology_changes(s0, s1)
        assert len(alerts) == 2  # разные пары — оба алерта проходят

    def test_alert_meta(self):
        mgr = self._mgr()
        alerts = mgr.check_topology_changes(
            _scan([]), _scan([Edge("x", "y", "snmp")]))
        assert alerts[0].importance.value == "warning"
        assert "тополог" in alerts[0].label.lower()
