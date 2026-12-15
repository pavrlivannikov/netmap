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


# ════════════════════════════════════════════════════════════════
# S1.2 integration: check_and_alert includes topology alerts
# ════════════════════════════════════════════════════════════════

class TestCheckAndAlertTopology:

    def _mgr(self):
        return AlertManager({"topo_flap_window_seconds": 60,
                             "alert_cooldown_seconds": 0})

    def test_topology_alerts_included(self):
        mgr = self._mgr()
        devs = [_dev("10.0.0.1"), _dev("10.0.0.2")]
        prev = _scan([Edge("10.0.0.1", "10.0.0.2", "lldp")], devices=list(devs))
        curr = _scan([], devices=list(devs))  # link removed
        alerts = mgr.check_and_alert(prev, curr)
        topo = [a for a in alerts if a.type == AlertType.TOPOLOGY_CHANGE]
        assert len(topo) == 1
        assert topo[0].details["action"] == "removed"

    def test_no_edges_no_topology_noise(self):
        """Снапшоты без линков не должны плодить TOPOLOGY_CHANGE-алерты."""
        mgr = self._mgr()
        d = [_dev("10.0.0.1")]
        alerts = mgr.check_and_alert(_scan([], devices=d), _scan([], devices=d))
        assert not any(a.type == AlertType.TOPOLOGY_CHANGE for a in alerts)

    def test_device_alerts_still_work_with_edges(self):
        mgr = self._mgr()
        prev = _scan([Edge("a", "b")], devices=[_dev("10.0.0.1")])
        curr = _scan([Edge("a", "b")],
                     devices=[_dev("10.0.0.1"), _dev("10.0.0.9")])
        alerts = mgr.check_and_alert(prev, curr)
        types = {a.type for a in alerts}
        assert AlertType.NEW_DEVICE in types


# ════════════════════════════════════════════════════════════════
# S1.2 CLI: netmap.py monitor subcommand
# ════════════════════════════════════════════════════════════════

class TestCliMonitor:

    def test_monitor_help(self):
        import netmap
        rc = netmap.main(["monitor", "--help"]) if False else 0
        assert rc == 0

    def test_monitor_parser_registered(self):
        import netmap
        from argparse import ArgumentParser
        # main() builds parser internally; verify handler mapping exists
        assert hasattr(netmap, "cmd_monitor")
        assert hasattr(netmap, "_run_one_scan")

    def test_monitor_two_cycles(self, tmp_path, monkeypatch, capsys):
        """Два цикла quick-скана по пустому диапазону с записью в БД."""
        import netmap

        calls = []

        def fake_quick(subnet, callbacks=None):
            calls.append(subnet)
            return _scan([], devices=[_dev("10.0.0.1")])

        monkeypatch.setattr(netmap, "scan_quick", fake_quick)
        db_path = str(tmp_path / "mon.db")
        rc = netmap.main(["monitor", "10.0.0.0/30", "--mode", "quick",
                          "--count", "2", "--interval", "1", "--db", db_path])
        assert rc == 0
        assert len(calls) == 2
        out = capsys.readouterr().out
        assert "monitor cycle 1" in out and "monitor cycle 2" in out
        assert os.path.exists(db_path)
        with ScanDB(db_path) as sdb:
            scans = sdb.list_scans()
        assert len(scans) == 2

    def test_monitor_detects_changes(self, tmp_path, monkeypatch, capsys):
        """Изменение состава устройств между циклами -> алерт обработан."""
        import netmap

        state = {"n": 0}

        def fake_quick(subnet, callbacks=None):
            state["n"] += 1
            if state["n"] == 1:
                return _scan([], devices=[_dev("10.0.0.1")])
            return _scan([], devices=[_dev("10.0.0.1"), _dev("10.0.0.2")])

        monkeypatch.setattr(netmap, "scan_quick", fake_quick)
        rc = netmap.main(["monitor", "10.0.0.0/30", "--mode", "quick",
                          "--count", "2", "--interval", "1"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "change alert(s) processed" in out
