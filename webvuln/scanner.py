"""Tie the pieces together: crawl, run every check, collect findings."""

from __future__ import annotations

from urllib.parse import urlparse

from . import checks
from .checks import cors, disclosure
from .crawler import crawl
from .httpclient import HttpClient


def scan(base_url, client=None, max_pages=25, progress=lambda msg: None):
    """Scan ``base_url`` and return a de-duplicated, severity-sorted list of findings."""
    client = client or HttpClient()
    passive_checks, active_checks = checks.all_checks()

    progress(f"crawling {base_url}")
    pages, points = crawl(base_url, client, max_pages=max_pages)
    progress(f"found {len(pages)} page(s) and {len(points)} injection point(s)")

    findings = []

    # Passive checks: one look per fetched page.
    for resp in pages:
        for check in passive_checks:
            findings.extend(check(resp))

    # CORS needs an Origin header, so probe each unique page URL once.
    seen = set()
    for resp in pages:
        url = resp.url.split("?", 1)[0]
        if url not in seen:
            seen.add(url)
            findings.extend(cors.probe_origin(resp.url, client))

    # Sensitive-path sweep: once against the host root.
    findings.extend(disclosure.active_sensitive_paths(base_url, client))

    # Active checks: each injection point against each applicable check.
    progress("testing injection points")
    for point in points:
        for check in active_checks:
            findings.extend(check(point, client))

    # De-duplicate (type, url, param) and sort by severity.
    unique = {}
    for finding in findings:
        unique.setdefault(finding.dedupe_key(), finding)
    result = _collapse_site_wide(list(unique.values()))
    result = sorted(result, key=lambda f: f.sort_key())
    progress(f"done: {len(result)} finding(s)")
    return result


# Findings that are a property of the whole site, not one page: showing them on
# every page buries the real bugs. Collapse them to one per (name, param).
_SITE_WIDE = {"Missing security header"}


def _collapse_site_wide(findings):
    grouped = {}
    kept = []
    for f in findings:
        if f.name in _SITE_WIDE:
            grouped.setdefault((f.name, f.param), []).append(f)
        else:
            kept.append(f)
    for (name, param), group in grouped.items():
        first = group[0]
        pages = len(group)
        if pages > 1:
            first.detail += f" (seen on {pages} pages)"
        kept.append(first)
    return kept
