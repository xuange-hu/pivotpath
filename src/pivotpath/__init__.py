"""pivotpath - shortest credential lateral-movement path finder.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("PV001", 'critical asset within two hops', "critical", 'a leaked secret reaches a critical host in at most two hops'),
    Rule("PV002", 'wildcard secret scope', "high", 'secret scope contains a wildcard, so its blast radius is unbounded'),
    Rule("PV003", 'medium-length reachable path', "medium", 'secret reaches a host in three to four hops'),
    Rule("PV004", 'secret shared across hosts', "high", 'the same secret is present on more than one host'),
)
RULE_BY_ID = {r.id: r for r in RULES}


def _bfs_distances(graph: dict, start: str) -> dict:
    distances = {start: 0}
    frontier = [start]
    while frontier:
        following = []
        for node in frontier:
            for neighbour in graph.get(node, []):
                if neighbour not in distances:
                    distances[neighbour] = distances[node] + 1
                    following.append(neighbour)
        frontier = following
    return distances


def audit_text(text: str, source: str = "topology.json") -> Report:
    findings = []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    hosts = data.get("hosts", [])
    secrets = data.get("secrets", [])
    if not isinstance(hosts, list) or not isinstance(secrets, list):
        report = build_report([])
        report.errors.append("hosts and secrets must be JSON arrays")
        return report
    graph = {}
    critical = set()
    for host in hosts:
        if not isinstance(host, dict):
            continue
        host_id = str(host.get("id", ""))
        reachable = host.get("reachable", [])
        graph[host_id] = [str(x) for x in reachable] if isinstance(reachable, list) else []
        if host.get("critical"):
            critical.add(host_id)
    scanned = 0
    for secret in secrets:
        if not isinstance(secret, dict):
            continue
        scanned += 1
        sid = str(secret.get("id", ""))
        origin = str(secret.get("found_on", ""))
        scope = str(secret.get("scope", ""))
        if "*" in scope:
            findings.append(make(RULE_BY_ID, source, scanned, "PV002",
                                 f"secret={sid} scope={scope}"))
        distances = _bfs_distances(graph, origin)
        for asset in sorted(critical):
            hops = distances.get(asset)
            if hops is not None and hops <= 2:
                findings.append(make(RULE_BY_ID, source, scanned, "PV001",
                                     f"secret={sid} hops={hops} to={asset}"))
                break
        for asset, hops in sorted(distances.items()):
            if asset == origin or asset in critical:
                continue
            if 3 <= hops <= 4:
                findings.append(make(RULE_BY_ID, source, scanned, "PV003",
                                     f"secret={sid} hops={hops} to={asset}"))
                break
        on_hosts = secret.get("hosts", [])
        if isinstance(on_hosts, list) and len(on_hosts) > 1:
            findings.append(make(RULE_BY_ID, source, scanned, "PV004",
                                 f"secret={sid} hosts={on_hosts}"))
    return build_report(findings, scanned=scanned)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
