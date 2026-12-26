"""Information disclosure.

Two parts:

* ``passive`` looks at each fetched page for a directory listing and for error
  output (stack traces) that leaks how the app is built.
* ``active_sensitive_paths`` asks the server for files that should never be
  public (source control, environment files, backups). It is driven once per
  host by the scanner, not per injection point.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

from ..findings import Finding

# Paths worth a look. Keep this short and well-known; this is a teaching tool.
SENSITIVE_PATHS = [
    "/.env", "/.git/HEAD", "/.git/config", "/backup.zip", "/backup.sql",
    "/config.php.bak", "/.htaccess", "/server-status", "/phpinfo.php",
]

LISTING_MARKERS = ("Index of /", "Directory listing for")

# Signatures that a framework error / stack trace leaked into the response.
TRACE_SIGNATURES = [
    r"Traceback \(most recent call last\)",
    r"\bat [\w.$]+\([\w.]+\.java:\d+\)",      # Java stack frame
    r"Fatal error:.*on line \d+",             # PHP
    r"Warning: \w+\(\).*on line \d+",         # PHP
    r"<b>Stack trace:</b>",
    r"System\.\w+Exception",                  # .NET
]
_TRACE_RE = re.compile("|".join(TRACE_SIGNATURES))


def passive(resp):
    findings = []
    if resp.status == 0:
        return findings
    body = resp.body

    if resp.status == 200 and any(marker in body for marker in LISTING_MARKERS):
        findings.append(Finding(
            name="Directory listing enabled", severity="medium", url=resp.url,
            detail="The server returns a browsable file listing, exposing files "
                   "that were not meant to be linked.",
            evidence=next(m for m in LISTING_MARKERS if m in body),
            remediation="Disable automatic directory indexing on the web server.",
            cwe="CWE-548"))

    match = _TRACE_RE.search(body)
    if match:
        findings.append(Finding(
            name="Verbose error / stack trace", severity="low", url=resp.url,
            detail="The page leaks a stack trace or framework error, which tells "
                   "an attacker about the technology and code paths in use.",
            evidence=match.group(0)[:120],
            remediation="Return a generic error page; log details server-side only.",
            cwe="CWE-209"))
    return findings


def active_sensitive_paths(base_url, client):
    """Request well-known sensitive paths against the target's root."""
    findings = []
    for path in SENSITIVE_PATHS:
        url = urljoin(base_url, path)
        resp = client.get(url)
        if resp.status == 200 and resp.body.strip():
            findings.append(Finding(
                name="Sensitive file exposed", severity="high", url=url, param=path,
                detail=f"{path} is reachable and returned content. Files like this "
                       "often hold secrets, source history, or backups.",
                evidence=f"HTTP 200, {len(resp.body)} bytes",
                remediation="Block access to these paths and keep such files out of the web root.",
                cwe="CWE-538"))
    return findings
