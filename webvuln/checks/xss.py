"""Active check: reflected cross-site scripting (XSS).

We send a unique marker that contains HTML-significant characters. If those
characters come back in the response *unescaped* (a real ``<`` rather than
``&lt;``), the app would let an attacker inject live HTML or script into the
page. If they come back encoded, the app is doing the right thing.
"""

from __future__ import annotations

from . import send
from ..findings import Finding

# A recognisable token plus the characters that matter for breaking out of HTML.
MARKER = "wvl9k3"
PAYLOAD = f'{MARKER}"><svg/onload=alert(1)>'


def active(point, client):
    resp = send(point, PAYLOAD, client)
    body = resp.body
    if MARKER not in body:
        return []  # input is not reflected at all

    # Reflected. Is it dangerous (raw markup) or safe (encoded)?
    raw = f'{MARKER}"><svg/onload=alert(1)>'
    if raw in body or f"{MARKER}\"><svg" in body:
        return [Finding(
            name="Reflected XSS", severity="high", url=point.url, param=point.param,
            detail="Input is reflected into the page without HTML-encoding, so an "
                   "attacker could run script in a victim's browser.",
            evidence=f"payload reflected raw: {raw}",
            remediation="HTML-encode output by context, and set a Content-Security-Policy.",
            cwe="CWE-79")]

    # The marker is present but the angle brackets were encoded: good behaviour.
    return []
