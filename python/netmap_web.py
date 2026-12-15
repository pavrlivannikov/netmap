#!/usr/bin/env python3
"""
NetMap Web — FastAPI-интерфейс для сканирования сети.
Запуск: python netmap_web.py --port 8080
"""
import sys
import os
import json
import asyncio
import argparse
from datetime import datetime
from typing import Optional

# Switch to the script's directory so imports work regardless of cwd
os.chdir(os.path.dirname(os.path.abspath(__file__)))

from fastapi import FastAPI, Query, BackgroundTasks, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse, FileResponse
import uvicorn

from netmap_scanner import (
    scan_quick, scan_discover, scan_deep, scan_topology,
    ScanResult, Device, Edge, ScanCallbacks,
    discover_networks,
)
from netmap_snmp import SnmpClient
from netmap_config import config
from netmap_alerts import TelegramChannel
from netmap_export import export_json, export_csv, export_topology_dot, export_markdown
from netmap_tree import build_tree, get_stats, tree_to_dict
from netmap_multicast import (
    analyze_multicast, classify_device, get_network_fingerprint,
    is_multicast_ip, is_multicast_mac,
)

app = FastAPI(title="NetMap Web", version="1.0.0")

# Load config on startup
_config = config.load()

# ── CORS middleware ──────────────────────────────────────────────
from starlette.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Global scan state ────────────────────────────────────────────
_scan_state = {
    "running": False,
    "progress_msg": "",
    "progress_pct": 0,
    "last_result": None,  # ScanResult or None
    "last_scan_type": "",
    "last_scan_subnet": "",
}

# ── FDB cache DB (S1.1) — ленивая инициализация SQLite-кэша ──────
_fdb_db = None


def _get_fdb_db():
    """Возвращает ScanDB для кэша FDB (netmap.db рядом с конфигом)."""
    global _fdb_db
    if _fdb_db is None:
        try:
            from netmap_db import ScanDB
            db_path = os.path.join(
                os.environ.get("NETMAP_HOME", os.path.expanduser("~")), "netmap.db"
            )
            _fdb_db = ScanDB(db_path)
        except Exception:
            _fdb_db = None
    return _fdb_db


# ── Helpers ──────────────────────────────────────────────────────

def _serialize_scan_result(result: ScanResult) -> dict:
    """Convert ScanResult to JSON-serializable dict."""
    devices = []
    for d in result.devices:
        mc_info = classify_device(d.ip, d.mac)
        devices.append({
            "ip": d.ip,
            "mac": d.mac,
            "hostname": d.hostname,
            "vendor": d.vendor,
            "os": d.os,
            "device_type": d.device_type,
            "status": d.status,
            "first_seen": d.first_seen,
            "last_seen": d.last_seen,
            "is_multicast": mc_info["is_multicast"],
            "multicast_protocol": mc_info["protocol"],
            "multicast_description": mc_info["description"],
            "ports": [
                {
                    "port": p.port,
                    "protocol": p.protocol,
                    "service": p.service,
                    "state": p.state,
                }
                for p in (d.ports or [])
            ],
        })

    edges = []
    for e in result.edges:
        edges.append({
            "source": e.source,
            "target": e.target,
            "edge_type": e.edge_type,
            "latency_ms": e.latency_ms,
        })

    return {
        "scan_time": result.scan_time,
        "network": result.network,
        "devices": devices,
        "edges": edges,
    }


class _WebCallbacks(ScanCallbacks):
    """Callbacks that update global scan state."""
    def on_progress(self, msg: str, pct: int):
        _scan_state["progress_msg"] = msg
        _scan_state["progress_pct"] = pct

    def on_device_found(self, device: Device):
        pass  # devices accumulate in result

    def on_complete(self, result: ScanResult):
        pass

    def on_error(self, msg: str):
        _scan_state["progress_msg"] = f"Error: {msg}"


# ── API: Scan ────────────────────────────────────────────────────

@app.post("/api/scan")
async def api_scan(
    subnet: str = Query("192.168.1.0/24"),
    scan_type: str = Query("quick"),
    community: str = Query("public"),
    background_tasks: BackgroundTasks = None,
):
    """Запустить сканирование подсети."""
    global _scan_state

    if _scan_state["running"]:
        return {"ok": False, "error": "Scan already in progress"}

    valid_types = {"quick", "discover", "deep", "topology"}
    if scan_type not in valid_types:
        raise HTTPException(400, f"Invalid scan_type: {scan_type}. Use: {', '.join(sorted(valid_types))}")

    _scan_state["running"] = True
    _scan_state["progress_msg"] = "Starting..."
    _scan_state["progress_pct"] = 0
    _scan_state["last_scan_type"] = scan_type
    _scan_state["last_scan_subnet"] = subnet

    callbacks = _WebCallbacks()

    async def _run_scan():
        global _scan_state
        try:
            loop = asyncio.get_running_loop()

            if scan_type == "quick":
                result = await loop.run_in_executor(None, scan_quick, subnet, callbacks)
            elif scan_type == "discover":
                result = await loop.run_in_executor(None, scan_discover, subnet, callbacks)
            elif scan_type == "deep":
                result = await loop.run_in_executor(None, scan_deep, subnet, callbacks)
            elif scan_type == "topology":
                result = await loop.run_in_executor(None, scan_topology, subnet, callbacks, community)
            else:
                result = None

            _scan_state["last_result"] = result
            _scan_state["progress_msg"] = "Done"
            _scan_state["progress_pct"] = 100
        except Exception as e:
            _scan_state["progress_msg"] = f"Error: {e}"
            _scan_state["progress_pct"] = 0
        finally:
            _scan_state["running"] = False

    background_tasks.add_task(_run_scan)

    return {"ok": True, "scan_type": scan_type, "subnet": subnet}


@app.get("/api/scan/status")
async def api_scan_status():
    """Текущее состояние сканирования."""
    return {
        "running": _scan_state["running"],
        "progress_msg": _scan_state["progress_msg"],
        "progress_pct": _scan_state["progress_pct"],
        "last_scan_type": _scan_state["last_scan_type"],
        "last_scan_subnet": _scan_state["last_scan_subnet"],
    }


# ── API: Devices ─────────────────────────────────────────────────

@app.get("/api/devices")
async def api_devices():
    """Список устройств из последнего скана."""
    if _scan_state["last_result"] is None:
        return {"scan_time": "", "network": "", "devices": []}
    data = _serialize_scan_result(_scan_state["last_result"])
    return {
        "scan_time": data["scan_time"],
        "network": data["network"],
        "devices": data["devices"],
    }


# ── API: Multicast ────────────────────────────────────────────────

@app.get("/api/multicast")
async def api_multicast():
    """Multicast-анализ последнего скана."""
    if _scan_state["last_result"] is None:
        return {
            "total_multicast": 0,
            "unique_ips": 0,
            "detected_services": [],
            "entries": [],
            "fingerprint": "No scan data",
            "fingerprint_tags": [],
        }

    analysis = analyze_multicast(_scan_state["last_result"].devices)
    return {
        "total_multicast": analysis.total_multicast,
        "unique_ips": analysis.unique_ips,
        "detected_services": analysis.detected_services,
        "fingerprint": analysis.fingerprint,
        "fingerprint_tags": analysis.fingerprint_tags,
        "entries": [
            {
                "ip": e.ip,
                "protocol": e.protocol,
                "description": e.description,
                "mac": e.mac,
            }
            for e in analysis.entries
        ],
    }


# ── API: Topology ────────────────────────────────────────────────

@app.get("/api/topology")
async def api_topology():
    """Граф (устройства + связи)."""
    if _scan_state["last_result"] is None:
        return {"devices": [], "edges": []}
    data = _serialize_scan_result(_scan_state["last_result"])
    return {
        "devices": data["devices"],
        "edges": data["edges"],
        "scan_time": data["scan_time"],
        "network": data["network"],
    }


# ── API: Tree ────────────────────────────────────────────────────

@app.get("/api/tree")
async def api_tree():
    """Дерево устройств, сгруппированное по подсетям."""
    if _scan_state["last_result"] is None:
        return {"tree": None, "stats": None, "scan_time": "", "network": ""}

    data = _serialize_scan_result(_scan_state["last_result"])
    devices = data["devices"]
    subnet = data["network"] or _scan_state["last_scan_subnet"] or "0.0.0.0/0"

    root = build_tree(devices, subnet)
    tree = tree_to_dict(root)
    stats = get_stats(root)

    return {
        "tree": tree,
        "stats": stats,
        "scan_time": data["scan_time"],
        "network": data["network"],
    }


# ── API: Networks ────────────────────────────────────────────────

@app.get("/api/networks")
async def api_networks():
    """Список обнаруженных сетей."""
    try:
        loop = asyncio.get_running_loop()
        networks = await loop.run_in_executor(None, discover_networks)
        result = []
        for n in networks:
            result.append({
                "interface": n.interface,
                "ip": n.ip,
                "prefix": n.prefix,
                "gateway": n.gateway,
                "cidr": n.cidr,
                "description": n.description,
            })
        return {"networks": result}
    except Exception as e:
        return {"networks": [], "error": str(e)}


# ── API: FDB ─────────────────────────────────────────────────────

@app.get("/api/fdb")
async def api_fdb(
    device_ip: str = Query(""),
    community: str = Query("public"),
    use_cache: bool = Query(True),
    ttl: float = Query(300.0),
):
    """MAC-таблица (FDB) с конкретного устройства по SNMP (кэш SQLite, TTL)."""
    if not device_ip:
        return {"device_ip": "", "entries": [], "error": "device_ip required"}

    # 1. Пробуем кэш
    db = _get_fdb_db() if use_cache else None
    if db is not None:
        try:
            cached = db.get_fdb(device_ip, ttl=ttl)
        except Exception:
            cached = None
        if cached is not None:
            return {
                "device_ip": device_ip,
                "entries": [
                    {"vlan": vlan, "mac": mac, "port": port}
                    for vlan, mac, port in cached
                ],
                "total": len(cached),
                "cached": True,
            }

    # 2. Live-SNMP + сохранение в кэш
    try:
        loop = asyncio.get_running_loop()

        def _get_fdb():
            client = SnmpClient(community=community, timeout=2.0)
            if not client.probe(device_ip):
                return None, "SNMP not reachable"
            entries = client.get_fdb(device_ip)
            return entries, None

        entries, error = await loop.run_in_executor(None, _get_fdb)

        if error:
            return {"device_ip": device_ip, "entries": [], "error": error}

        if db is not None and entries:
            try:
                db.save_fdb(device_ip, entries)
            except Exception:
                pass

        return {
            "device_ip": device_ip,
            "entries": [
                {"vlan": vlan, "mac": mac, "port": port}
                for vlan, mac, port in entries
            ],
            "total": len(entries),
            "cached": False,
        }
    except Exception as e:
        return {"device_ip": device_ip, "entries": [], "error": str(e)}


# ── API: Export ─────────────────────────────────────────────────

def _last_result_or_404():
    """Return last scan result or raise 404."""
    result = _scan_state.get("last_result")
    if result is None:
        raise HTTPException(404, "No scan results yet. Run a scan first.")
    return result


@app.get("/api/export/json")
async def api_export_json():
    """Download last scan result as JSON."""
    import tempfile
    result = _last_result_or_404()
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as f:
        tmp_path = f.name
    try:
        out = export_json(result, tmp_path)
        return FileResponse(out, media_type="application/json",
                            filename="netmap_export.json")
    finally:
        os.unlink(tmp_path)


@app.get("/api/export/csv")
async def api_export_csv():
    """Download last scan result as CSV."""
    import tempfile
    result = _last_result_or_404()
    with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False, encoding="utf-8") as f:
        tmp_path = f.name
    try:
        out = export_csv(result, tmp_path)
        return FileResponse(out, media_type="text/csv",
                            filename="netmap_export.csv")
    finally:
        os.unlink(tmp_path)


@app.get("/api/export/dot")
async def api_export_dot():
    """Download topology as Graphviz DOT."""
    import tempfile
    result = _last_result_or_404()
    with tempfile.NamedTemporaryFile(mode="w", suffix=".dot", delete=False, encoding="utf-8") as f:
        tmp_path = f.name
    try:
        out = export_topology_dot(result, tmp_path)
        return FileResponse(out, media_type="text/vnd.graphviz",
                            filename="netmap_topology.dot")
    finally:
        os.unlink(tmp_path)


@app.get("/api/export/md")
async def api_export_md():
    """Download device list as Markdown."""
    import tempfile
    result = _last_result_or_404()
    with tempfile.NamedTemporaryFile(mode="w", suffix=".md", delete=False, encoding="utf-8") as f:
        tmp_path = f.name
    try:
        out = export_markdown(result, tmp_path)
        return FileResponse(out, media_type="text/markdown",
                            filename="netmap_report.md")
    finally:
        os.unlink(tmp_path)


# ── Token masking helper ────────────────────────────────────────

def _mask_token(token: str) -> str:
    """Mask token for display: show first 8 and last 4 chars."""
    if not token:
        return ""
    if len(token) <= 14:
        return token[:6] + "••••••"
    return token[:8] + "••••••" + token[-4:]


# ── API: Config ──────────────────────────────────────────────────

@app.get("/api/config")
async def api_config_get():
    """Return current config (token masked)."""
    cfg = config.to_dict()
    token = cfg.get("telegram_token", "")
    cfg["telegram_token"] = _mask_token(token)
    return {"config": cfg}


@app.post("/api/config")
async def api_config_save(payload: dict):
    """Save configuration. Accepts partial dict."""
    incoming = payload.get("config", payload)
    if not isinstance(incoming, dict):
        raise HTTPException(400, "Expected JSON object with 'config' key or flat dict")

    # Preserve existing token if placeholder sent
    token = incoming.get("telegram_token", "")
    if token and "••••" in token:
        incoming["telegram_token"] = config.get("telegram_token", "")

    config.update(incoming)
    config.save()
    return {"ok": True, "message": "Settings saved"}


@app.post("/api/config/test-telegram")
async def api_config_test_telegram():
    """Send a test message via configured Telegram bot."""
    token = config.get("telegram_token", "")
    chat_id = config.get("telegram_chat_id", "")

    if not token or not chat_id:
        return {"ok": False, "error": "Telegram token or chat_id not configured"}

    channel = TelegramChannel(token, str(chat_id), timeout=10.0)
    from netmap_alerts import Alert, AlertType
    test_alert = Alert(
        AlertType.NEW_DEVICE,
        "127.0.0.1",
        {
            "hostname": "netmap-test",
            "vendor": "NetMap Config Test",
            "mac": "00:00:00:00:00:00",
        },
    )
    ok = channel.send(test_alert)
    if ok:
        return {"ok": True, "message": "Test message sent to Telegram"}
    return {"ok": False, "error": "Failed to send Telegram message (check token & chat_id)"}


# ── Static files ─────────────────────────────────────────────────

static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
if os.path.isdir(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")


@app.get("/")
async def root():
    """Redirect to index.html."""
    return FileResponse(os.path.join(static_dir, "index.html"))


# ── Main ─────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="NetMap Web Server")
    parser.add_argument("--port", type=int, default=8080, help="HTTP port (default: 8080)")
    parser.add_argument("--host", type=str, default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    args = parser.parse_args()

    print(f"NetMap Web → http://{args.host}:{args.port}")
    print(f"Config: {config._path}")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
