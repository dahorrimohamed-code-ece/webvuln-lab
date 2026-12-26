"""Passive check: cookies set without protective flags.

HttpOnly keeps JavaScript (and therefore an XSS payload) from reading a cookie.
Secure keeps it off plaintext HTTP. SameSite limits when it is sent with
cross-site requests, which blunts CSRF.
"""

from __future__ import annotations

from urllib.parse import urlparse

from ..findings import Finding


def _name_of(cookie: str) -> str:
    return cookie.split("=", 1)[0].strip()


def passive(resp):
    findings = []
    if not resp.set_cookies:
        return findings

    https = urlparse(resp.url).scheme == "https"
    for cookie in resp.set_cookies:
        low = cookie.lower()
        name = _name_of(cookie)
        missing = []
        if "httponly" not in low:
            missing.append("HttpOnly")
        if https and "secure" not in low:
            missing.append("Secure")
        if "samesite" not in low:
            missing.append("SameSite")
        if missing:
            findings.append(Finding(
                name="Insecure cookie", severity="medium" if "HttpOnly" in missing else "low",
                url=resp.url, param=name,
                detail=f"The cookie {name!r} is set without: {', '.join(missing)}.",
                evidence=cookie,
                remediation="Add the missing attributes when setting the cookie "
                            "(HttpOnly; Secure; SameSite=Lax or Strict).",
                cwe="CWE-1004"))
    return findings
