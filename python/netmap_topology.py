"""
NetMap Topology — BFS-обход LLDP/FDB-соседей (ROADMAP v0.3).

Строит граф связей L2-сети: начиная со стартовых устройств (шлюз,
SNMP-доступные свитчи), рекурсивно опрашивает LLDP-соседей и FDB,
пока не достигнет max_depth или не обойдёт все доступные узлы.

Использует netmap_snmp.SnmpClient (pysnmp) и возвращает плоский
список рёбер + словарь узлов, совместимый с export_topology_dot().
"""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Optional

# OID sysName для проверки SNMP-доступности нового соседа
_SYSNAME_OID = "1.3.6.1.2.1.1.5.0"


@dataclass
class TopoNode:
    ip: str
    name: str = ""
    depth: int = 0
    snmp: bool = False
    lldp_neighbors: int = 0
    fdb_entries: int = 0


@dataclass
class TopoEdge:
    source: str          # ip
    target: str          # ip or имя соседа
    edge_type: str       # "lldp" | "fdb"
    local_port: Optional[int] = None
    remote_name: str = ""
    remote_port: str = ""


@dataclass
class TopologyGraph:
    roots: list = field(default_factory=list)
    nodes: dict = field(default_factory=dict)     # ip -> TopoNode
    edges: list = field(default_factory=list)     # TopoEdge
    unresolved: list = field(default_factory=list)  # имена без IP

    def to_dot(self) -> str:
        """Graphviz DOT представление графа топологии."""
        lines = [
            "// NetMap BFS Topology",
            "graph NetMapTopo {",
            '  node [fontname="Helvetica", fontsize=10];',
            '  edge [fontname="Helvetica", fontsize=8];',
        ]
        for ip, n in self.nodes.items():
            shape = "box" if n.snmp else "ellipse"
            color = "#d4e6ff" if n.snmp else "#e6ffe6"
            label = f"{ip}\\n{n.name}" if n.name else ip
            lines.append(f'  "{ip}" [shape={shape}, style=filled, '
                         f'fillcolor="{color}", label="{label}"];')
        for e in self.edges:
            tag = e.edge_type
            if e.local_port is not None:
                tag += f" p{e.local_port}"
            lines.append(f'  "{e.source}" -- "{e.target}" [label="{tag}"];')
        lines.append("}")
        return "\n".join(lines)


def _looks_like_ip(s: str) -> bool:
    m = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", s or "")
    return bool(m) and all(0 <= int(g) <= 255 for g in m.groups())


def build_topology(
    start_ips: list,
    community: str = "public",
    timeout: float = 1.0,
    max_depth: int = 3,
    max_nodes: int = 50,
    on_progress: Optional[Callable[[str, int], None]] = None,
) -> TopologyGraph:
    """BFS-обход сети по LLDP-соседям и FDB через SNMP.

    Args:
        start_ips:   корневые адреса (обычно шлюз / known switches).
        community:   SNMP v2c community.
        timeout:     таймаут одного SNMP-запроса, сек.
        max_depth:   максимальная глубина обхода от каждого корня.
        max_nodes:   предельное число опрашиваемых узлов.
        on_progress: callback(message, percent).

    Returns:
        TopologyGraph с nodes/edges; unresolved содержит имена LLDP-соседей,
        для которых не удалось определить IP (нужен ARP/DNS lookup).
    """
    from netmap_snmp import SnmpClient

    client = SnmpClient(community=community, timeout=timeout)
    graph = TopologyGraph(roots=list(start_ips))
    visited: set = set()
    queue = deque((ip, 0) for ip in start_ips)
    name_to_ip: dict = {}

    processed = 0
    while queue and len(visited) < max_nodes:
        ip, depth = queue.popleft()
        if ip in visited or not _looks_like_ip(ip):
            continue
        visited.add(ip)
        processed += 1

        if on_progress:
            on_progress(f"Topology BFS: {ip} (depth {depth})",
                        min(95, processed * 100 // max(max_nodes, 1)))

        node = TopoNode(ip=ip, depth=depth)
        graph.nodes[ip] = node

        # Доступен ли SNMP?
        if not client.probe(ip):
            continue
        node.snmp = True
        node.name = client._get_string(ip, _SYSNAME_OID) or ""
        if node.name:
            name_to_ip.setdefault(node.name.lower(), ip)

        # LLDP-соседи
        try:
            lldp = client.get_lldp_neighbors(ip)
        except Exception:
            lldp = []
        node.lldp_neighbors = len(lldp)
        for local_port, rem_name, rem_port in lldp:
            rem_ip = name_to_ip.get((rem_name or "").lower())
            graph.edges.append(TopoEdge(
                source=ip,
                target=rem_ip or rem_name or "unknown",
                edge_type="lldp",
                local_port=local_port,
                remote_name=rem_name,
                remote_port=rem_port,
            ))
            if rem_ip and rem_ip not in visited and depth + 1 <= max_depth:
                queue.append((rem_ip, depth + 1))
            elif not rem_ip and rem_name:
                graph.unresolved.append(rem_name)

        # FDB: MAC → порты (без разрешения MAC→IP здесь; см. scan_topology)
        try:
            fdb = client.get_fdb(ip)
        except Exception:
            fdb = []
        node.fdb_entries = len(fdb)

    if on_progress:
        on_progress(f"Topology: {len(graph.nodes)} nodes, "
                    f"{len(graph.edges)} edges", 100)
    return graph


def resolve_neighbor_names(graph: TopologyGraph, arp_map: dict) -> int:
    """Разрешить unresolved LLDP-имена через ARP-таблицу {mac/name: ip}.

    arp_map: hostname(lower) -> ip. Возвращает число исправленных рёбер.
    """
    fixed = 0
    resolved_names = set()
    for e in graph.edges:
        if e.edge_type != "lldp":
            continue
        key = (e.remote_name or "").lower()
        if e.target == "unknown" or key and e.target == e.remote_name:
            ip = arp_map.get(key)
            if ip:
                e.target = ip
                fixed += 1
                resolved_names.add(key)
                if ip not in graph.nodes:
                    graph.nodes[ip] = TopoNode(ip=ip, name=e.remote_name)
    graph.unresolved = [n for n in graph.unresolved
                        if n.lower() not in resolved_names]
    return fixed


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="NetMap BFS topology")
    parser.add_argument("ips", nargs="+", help="start IPs (gateway/switches)")
    parser.add_argument("--community", default="public")
    parser.add_argument("--depth", type=int, default=3)
    args = parser.parse_args()

    g = build_topology(args.ips, community=args.community,
                       max_depth=args.depth,
                       on_progress=lambda m, p: print(f"[{p:3d}%] {m}"))
    print(g.to_dot())
