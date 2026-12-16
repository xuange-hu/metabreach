"""metabreach - cloud metadata SSRF encoding-bypass detector.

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
    Rule("MB001", 'decimal-encoded metadata IP', "critical", 'link-local metadata IP written as a decimal integer'),
    Rule("MB002", 'hex or octal IP encoding', "high", 'IP address written in hex/octal to evade literal deny lists'),
    Rule("MB003", 'IPv6-mapped loopback/metadata', "high", 'IPv4-mapped IPv6 address resolving to loopback or metadata'),
    Rule("MB004", 'metadata hostname not denied', "high", 'well-known metadata hostname reachable'),
)
RULE_BY_ID = {r.id: r for r in RULES}


META_INT = 0xA9FEA9FE  # 169.254.169.254
LOOP_INT = 0x7F000001


def _norm(host: str) -> int | None:
    host = host.strip().lower()
    if host.startswith("[::ffff:") and host.endswith("]"):
        host = host[8:-1]
    parts = host.split(".")
    if len(parts) == 4:
        vals = []
        for p in parts:
            try:
                if p.lower().startswith("0x"):
                    v = int(p, 16)
                elif p.isdigit() and len(p) > 1 and p.startswith("0"):
                    v = int(p, 8)
                else:
                    v = int(p, 10)
            except ValueError:
                return None
            if not 0 <= v <= 255:
                return None
            vals.append(v)
        return (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
    if host.isdigit():
        v = int(host)
        return v if 0 <= v <= 0xFFFFFFFF else None
    return None


HOST_RE = re.compile(r"https?://(\[[^\]]+\]|[^/\s:]+)", re.I)


def audit_text(text: str, source: str = "targets.txt") -> Report:
    findings = []
    denied = set()
    for line in text.splitlines():
        if line.strip().lower().startswith("deny "):
            denied.add(line.strip().split(None, 1)[1])
    for idx, line in enumerate(text.splitlines(), 1):
        if not line.strip().lower().startswith("target "):
            continue
        m = HOST_RE.search(line)
        if not m:
            report = build_report(findings)
            report.errors.append(f"line {idx}: no host in target")
            continue
        host = m.group(1)
        ip = _norm(host)
        if ip is None:
            continue
        kind = None
        if re.fullmatch(r"\d+", host):
            kind = "MB001" if ip == META_INT else None
        elif "0x" in host.lower():
            kind = "MB002"
        elif "::ffff" in host.lower() or "[" in host:
            kind = "MB003"
        if ip in (META_INT, LOOP_INT) and kind is None:
            kind = "MB002"
        if kind and host not in denied and str(ip) not in denied:
            findings.append(make(RULE_BY_ID, source, idx, kind, line.strip()[:160]))
        if host in ("metadata.google.internal", "metadata.goog") and host not in denied:
            findings.append(make(RULE_BY_ID, source, idx, "MB004", line.strip()[:160]))
    return build_report(findings, scanned=len(text.splitlines()))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
