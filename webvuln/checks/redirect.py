"""Active check: open redirect.

If a parameter controls where the server sends the browser next, an attacker can
craft a link on the trusted site that bounces the victim to a site they control
(useful for phishing and for stealing OAuth tokens). We send an external URL and
see whether the app redirects to it.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from . import send
from ..findings import Finding

EVIL = "https://evil.example/"
# Only parameters that plausibly carry a destination are worth testing.
HINTS = ("url", "next", "redirect", "return", "returnto", "dest", "destination",
         "continue", "goto", "r", "u", "link", "target", "to")


def _looks_like_redirect_param(name: str) -> bool:
    low = name.lower()
    return any(hint == low or hint in low for hint in HINTS)


def active(point, client):
    if not _looks_like_redirect_param(point.param):
        return []

    resp = send(point, EVIL, client)

    # Case 1: an HTTP redirect whose Location points at the attacker host.
    if resp.status in (301, 302, 303, 307, 308):
        location = resp.header("location")
        if urlparse(location).netloc == "evil.example":
            return [Finding(
                name="Open redirect", severity="medium", url=point.url, param=point.param,
                detail="The parameter controls the redirect destination, so a link on "
                       "this site can send users to an attacker's site.",
                evidence=f"Location: {location}",
                remediation="Redirect only to a fixed allow-list of paths or hosts.",
                cwe="CWE-601")]

    # Case 2: a meta-refresh or JavaScript redirect in the body.
    if re.search(r"(?:url=|location\.href\s*=\s*['\"])https?://evil\.example", resp.body, re.I):
        return [Finding(
            name="Open redirect", severity="medium", url=point.url, param=point.param,
            detail="The page performs a client-side redirect to a URL taken from the "
                   "parameter, which an attacker can point anywhere.",
            evidence="meta/JS redirect to evil.example",
            remediation="Redirect only to a fixed allow-list of paths or hosts.",
            cwe="CWE-601")]
    return []
