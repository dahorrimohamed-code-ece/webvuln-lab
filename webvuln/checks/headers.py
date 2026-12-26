"""Passive check: missing HTTP security headers.

These headers tell the browser how to protect the user. Their absence is not an
exploit by itself, but it removes defences against clickjacking, MIME sniffing
and cross-site script injection, so it is worth flagging.
"""

from __future__ import annotations

from urllib.parse import urlparse

from ..findings import Finding

# name -> (severity, what it does, CWE)
EXPECTED = {
    "content-security-policy": ("medium", "limits where scripts and resources may load from, "
                                "the main defence against XSS", "CWE-693"),
    "x-frame-options": ("medium", "stops the page being framed by another site (clickjacking)",
                        "CWE-1021"),
    "x-content-type-options": ("low", "stops the browser guessing a response's type (MIME "
                               "sniffing); expected value is nosniff", "CWE-693"),
    "referrer-policy": ("low", "controls how much of the URL is sent to other sites", "CWE-200"),
}


def passive(resp):
    findings = []
    # Only look at real HTML pages; headers on a redirect or a binary matter less.
    ctype = resp.header("content-type")
    if resp.status == 0 or "html" not in ctype:
        return findings

    present = {k for k in resp.headers}
    for name, (severity, what, cwe) in EXPECTED.items():
        # A CSP frame-ancestors directive also covers clickjacking.
        if name == "x-frame-options" and "frame-ancestors" in resp.header("content-security-policy"):
            continue
        if name not in present:
            findings.append(Finding(
                name="Missing security header", severity=severity, url=resp.url,
                param=name, detail=f"The {name} header is missing. It {what}.",
                evidence=f"no {name} in the response",
                remediation=f"Set the {name} header on responses.", cwe=cwe))

    # HSTS only makes sense over HTTPS.
    if urlparse(resp.url).scheme == "https" and "strict-transport-security" not in present:
        findings.append(Finding(
            name="Missing security header", severity="medium", url=resp.url,
            param="strict-transport-security",
            detail="Strict-Transport-Security is missing. It forces browsers to use HTTPS.",
            evidence="no strict-transport-security in the response",
            remediation="Set Strict-Transport-Security with a long max-age.", cwe="CWE-319"))

    return findings
