#!/usr/bin/env python3
"""
NetMap CLI — точка входа командной строки (ROADMAP v0.3).

Примеры:
    python netmap.py scan 192.168.1.0/24 --mode quick
    python netmap.py scan 10.0.0.0/24 --mode deep -o report.json
    python netmap.py topology 192.168.1.0/24 --community public -o topo.dot
    python netmap.py changes --db netmap.db
"""
from __future__ import annotations

import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from netmap_scanner import scan_quick, scan_discover, scan_deep, scan_topology  # noqa: E402


def load_version() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "VERSION"), os.path.join(here, "..", "VERSION")):
        try:
            with open(p, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            continue
    return "unknown"


class ConsoleCallbacks:
    """Простые колбэки прогресса в консоль."""

    def on_progress(self, message: str, percent: int = -1) -> None:
        if percent >= 0:
            print(f"[{percent:3d}%] {message}", flush=True)
        else:
            print(f"       {message}", flush=True)

    def on_log(self, message: str) -> None:
        print(f"       {message}", flush=True)

    def on_error(self, message: str) -> None:
        print(f"   !  {message}", file=sys.stderr, flush=True)

    def on_device_found(self, device) -> None:
        pass

    def on_complete(self, result) -> None:
        pass


def _print_result(result) -> None:
    devices = getattr(result, "devices", []) or []
    changes = getattr(result, "changes", None)
    errors = getattr(result, "errors", []) or []
    print()
    print(f"Devices found: {len(devices)}")
    print("-" * 72)
    print(f"{'IP':<17} {'MAC':<20} {'Vendor':<24} {'Hostname'}")
    print("-" * 72)
    for d in devices:
        ip = getattr(d, "ip", "?")
        mac = getattr(d, "mac", "") or "-"
        vendor = (getattr(d, "vendor", "") or "")[:22]
        host = getattr(d, "hostname", "") or ""
        extra = []
        ports = getattr(d, "open_ports", None) or [
            p for p in (getattr(d, "ports", None) or [])
            if getattr(p, "protocol", "tcp") == "tcp"
        ]
        if ports:
            extra.append(f"{len(ports)} open ports")
        sysname = ""
        for p in getattr(d, "ports", None) or []:
            svc = getattr(p, "service", "") or ""
            if getattr(p, "protocol", "") == "snmp":
                sysname = svc
                break
        if sysname:
            extra.append(f"SNMP:{sysname}")
        line = f"{ip:<17} {mac:<20} {vendor:<24} {host}"
        if extra:
            line += "  [" + ", ".join(extra) + "]"
        print(line)
    print("-" * 72)
    if changes:
        added = getattr(changes, "added", []) or []
        removed = getattr(changes, "removed", []) or []
        changed = getattr(changes, "changed", []) or []
        print(f"Changes vs baseline: +{len(added)} new, -{len(removed)} gone, ~{len(changed)} changed")
    if errors:
        print(f"Errors: {len(errors)}")
        for e in errors[:5]:
            print(f"  ! {e}")


def cmd_scan(args: argparse.Namespace) -> int:
    cbs = ConsoleCallbacks()
    t0 = time.time()
    modes = {
        "quick": scan_quick,
        "discover": scan_discover,
        "deep": scan_deep,
    }
    fn = modes.get(args.mode)
    if fn is None:
        print(f"Unknown mode: {args.mode}", file=sys.stderr)
        return 2
    result = fn(args.subnet, callbacks=cbs)
    _print_result(result)
    print(f"Elapsed: {time.time() - t0:.1f}s")
    _export_if_requested(result, args)
    return 0


def cmd_topology(args: argparse.Namespace) -> int:
    cbs = ConsoleCallbacks()
    result = scan_topology(args.subnet, callbacks=cbs, community=args.community)
    _print_result(result)
    edges = getattr(result, "topology_edges", None) or []
    print(f"Topology edges: {len(edges)}")
    for e in edges[:50]:
        print(f"  {e}")
    _export_if_requested(result, args)
    return 0


def _export_if_requested(result, args) -> None:
    out = getattr(args, "output", None)
    if not out:
        return
    from netmap_export import export_json, export_csv, export_topology_dot, export_markdown
    fmt = args.format or os.path.splitext(out)[1].lstrip(".") or "json"
    exporters = {
        "json": export_json,
        "csv": export_csv,
        "md": export_markdown,
        "markdown": export_markdown,
        "dot": export_topology_dot,
    }
    fn = exporters.get(fmt)
    if fn is None:
        print(f"Unknown export format: {fmt}", file=sys.stderr)
        return
    path = fn(result, out)
    print(f"Exported: {path}")


def _run_one_scan(subnet: str, mode: str, community: str, cbs):
    if mode == "quick":
        return scan_quick(subnet, callbacks=cbs)
    if mode == "deep":
        return scan_deep(subnet, callbacks=cbs)
    if mode == "topology":
        return scan_topology(subnet, callbacks=cbs, community=community)
    return scan_discover(subnet, callbacks=cbs)


def cmd_monitor(args: argparse.Namespace) -> int:
    """Циклические сканы с алертами об изменениях устройств и линков (S1.2)."""
    from netmap_alerts import AlertManager

    cbs = ConsoleCallbacks()
    manager = AlertManager()
    previous = None
    db = None
    if args.db:
        from netmap_db import ScanDB
        db = ScanDB(args.db)

    cycle = 0
    while True:
        cycle += 1
        cbs.on_log(f"--- monitor cycle {cycle} ({args.mode}) ---")
        try:
            current = _run_one_scan(args.subnet, args.mode, args.community, cbs)
        except Exception as exc:
            cbs.on_error(f"scan failed: {exc}")
            current = None

        if current is not None:
            if db is not None:
                try:
                    db.save_scan(current, scan_type=f"monitor:{args.mode}")
                except Exception as exc:
                    cbs.on_error(f"db save failed: {exc}")
            if previous is not None:
                alerts = manager.check_and_alert(previous, current)
                if alerts:
                    cbs.on_log(f"{len(alerts)} change alert(s) processed")
                else:
                    cbs.on_log("no changes")
            previous = current

        if args.count and cycle >= args.count:
            break
        time.sleep(max(1.0, args.interval))

    if db is not None:
        db.close()
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="netmap", description="NetMap — network scanner & mapper")
    p.add_argument("--version", action="store_true", help="print version and exit")
    sub = p.add_subparsers(dest="command")

    ps = sub.add_parser("scan", help="scan a subnet")
    ps.add_argument("subnet")
    ps.add_argument("--mode", choices=["quick", "discover", "deep"], default="discover")
    ps.add_argument("-o", "--output", help="export file path")
    ps.add_argument("-f", "--format", choices=["json", "csv", "md", "dot"], help="export format")

    pt = sub.add_parser("topology", help="LLDP/SNMP BFS topology scan")
    pt.add_argument("subnet")
    pt.add_argument("--community", default="public")
    pt.add_argument("-o", "--output", help="export file path")
    pt.add_argument("-f", "--format", choices=["json", "csv", "md", "dot"], help="export format")

    pm = sub.add_parser("monitor", help="periodic scans with change/topology alerts")
    pm.add_argument("subnet")
    pm.add_argument("--interval", type=float, default=60.0, help="seconds between scans")
    pm.add_argument("--count", type=int, default=0, help="number of cycles (0 = infinite)")
    pm.add_argument("--mode", choices=["quick", "discover", "deep", "topology"],
                    default="discover")
    pm.add_argument("--community", default="public")
    pm.add_argument("--db", help="optional SQLite history path (netmap.db)")

    args = p.parse_args(argv)

    if args.version:
        print(load_version())
        return 0

    handlers = {"scan": cmd_scan, "topology": cmd_topology, "monitor": cmd_monitor}
    fn = handlers.get(args.command)
    if fn is None:
        p.print_help()
        return 2
    try:
        return fn(args)
    except KeyboardInterrupt:
        print("\nInterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
