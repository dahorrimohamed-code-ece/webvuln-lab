"""Render findings as coloured terminal text, JSON, or a self-contained HTML page.

The HTML report escapes every finding field. Evidence often contains the exact
payload an attacker would send, so writing it into the page unescaped would make
the report itself vulnerable, the very bug the scanner looks for.
"""

from __future__ import annotations

import html
import json

from .findings import SEVERITY_ORDER

COLOURS = {
    "critical": "\033[1;37;41m", "high": "\033[31m", "medium": "\033[33m",
    "low": "\033[36m", "info": "\033[37m",
}
RESET = "\033[0m"


def _strip_control(text: str) -> str:
    # Findings carry attacker-influenced text; drop control chars before printing.
    return "".join(ch for ch in text if ch >= " " or ch in "\t")


def terminal(findings, use_colour=True) -> str:
    if not findings:
        return "No findings. (This does not prove the target is secure.)"

    lines = []
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        tag = f"[{f.severity.upper()}]"
        if use_colour:
            tag = f"{COLOURS.get(f.severity, '')}{tag}{RESET}"
        where = f.url + (f" (param: {f.param})" if f.param else "")
        lines.append(f"{tag} {f.name} — {where}")
        lines.append(f"    {_strip_control(f.detail)}")
        if f.evidence:
            lines.append(f"    evidence: {_strip_control(f.evidence)}")
        if f.cwe:
            lines.append(f"    {f.cwe} · fix: {_strip_control(f.remediation)}")
        lines.append("")

    summary = ", ".join(f"{counts[s]} {s}" for s in SEVERITY_ORDER if s in counts)
    lines.append(f"Summary: {len(findings)} finding(s) — {summary}")
    return "\n".join(lines)


def to_json(findings) -> str:
    return json.dumps([f.__dict__ for f in findings], indent=2)


def to_html(findings, target: str) -> str:
    e = html.escape
    rows = []
    for f in findings:
        rows.append(
            "<tr class='sev-{sev}'><td>{sev}</td><td>{name}</td>"
            "<td>{url}<br><small>{param}</small></td>"
            "<td>{detail}<br><code>{evidence}</code></td>"
            "<td>{cwe}<br>{rem}</td></tr>".format(
                sev=e(f.severity), name=e(f.name), url=e(f.url),
                param=e(f.param), detail=e(f.detail), evidence=e(f.evidence),
                cwe=e(f.cwe), rem=e(f.remediation)))
    body = "".join(rows) or "<tr><td colspan='5'>No findings.</td></tr>"
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>webvuln-lab report</title>
<style>
 body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a1a; }}
 table {{ border-collapse: collapse; width: 100%; }}
 th, td {{ border: 1px solid #ddd; padding: .5rem; text-align: left; vertical-align: top; }}
 th {{ background: #f4f4f4; }}
 code {{ background: #f6f6f6; padding: 0 .2rem; word-break: break-all; }}
 .sev-critical td:first-child {{ background:#b00020; color:#fff; }}
 .sev-high td:first-child {{ color:#b00020; font-weight:bold; }}
 .sev-medium td:first-child {{ color:#9a6700; font-weight:bold; }}
 .sev-low td:first-child {{ color:#0b6; }}
</style></head><body>
<h1>webvuln-lab report</h1>
<p>Target: <code>{e(target)}</code> · {len(findings)} finding(s)</p>
<p>A clean report does not prove a target is secure; it means these checks found nothing.</p>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Location</th>
<th>Detail &amp; evidence</th><th>CWE &amp; fix</th></tr></thead>
<tbody>{body}</tbody></table>
</body></html>"""
