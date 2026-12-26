"""Passive check: Cross-Origin Resource Sharing (CORS) misconfiguration.

If a response reflects an attacker's Origin and also allows credentials, any
site can read the response in the victim's browser with the victim's cookies.
A wildcard origin with credentials is a related mistake.
"""

from __future__ import annotations

from ..findings import Finding

PROBE_ORIGIN = "https://scanner-probe.example"


def probe_origin(url, client):
    """Re-request a URL with an attacker-style Origin to reveal reflection."""
    resp = client.get(url, headers={"Origin": PROBE_ORIGIN})
    return passive(resp)


def passive(resp):
    acao = resp.header("access-control-allow-origin")
    acac = resp.header("access-control-allow-credentials").lower()
    if not acao:
        return []

    findings = []
    if acac == "true" and acao == "*":
        # Browsers reject this combination, but it still signals a broken policy.
        findings.append(Finding(
            name="CORS misconfiguration", severity="medium", url=resp.url,
            param="access-control-allow-origin",
            detail="The response allows any origin (*) together with credentials.",
            evidence=f"Access-Control-Allow-Origin: {acao}; Allow-Credentials: {acac}",
            remediation="List specific trusted origins; never pair '*' with credentials.",
            cwe="CWE-942"))
    elif acac == "true" and acao not in ("", "null"):
        # A specific (reflected) origin with credentials is the dangerous case.
        findings.append(Finding(
            name="CORS misconfiguration", severity="high", url=resp.url,
            param="access-control-allow-origin",
            detail="The response reflects the request Origin and allows credentials, "
                   "so a malicious site could read this data as the logged-in user.",
            evidence=f"Access-Control-Allow-Origin: {acao}; Allow-Credentials: true",
            remediation="Only echo an Origin you trust from an allow-list; "
                        "otherwise do not send Allow-Credentials.",
            cwe="CWE-942"))
    return findings
