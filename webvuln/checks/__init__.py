"""The security checks.

Two kinds of check:

* passive checks look at a page the crawler already fetched (headers, cookies,
  the page body). They implement ``passive(response) -> list[Finding]``.
* active checks send a crafted value into one injection point and judge the
  reply. They implement ``active(point, client) -> list[Finding]``.

A check module exposes whichever it supports via the module-level ``PASSIVE``
and ``ACTIVE`` lists collected in ``all_checks``.
"""

from __future__ import annotations

from ..crawler import InjectionPoint
from ..httpclient import HttpClient, Response


def send(point: InjectionPoint, value: str, client: HttpClient) -> Response:
    """Send one value into an injection point, keeping the other fields benign."""
    params = dict(point.base_params)
    params[point.param] = value
    if point.method == "POST":
        return client.request(point.url, method="POST", data=params)
    return client.request(point.url, method="GET", params=params)


def all_checks():
    """Return (passive_checks, active_checks) as two lists of callables."""
    from . import headers, cookies, cors, disclosure, sqli, xss, traversal, redirect

    passive = [headers.passive, cookies.passive, disclosure.passive]
    active = [sqli.active, xss.active, traversal.active, redirect.active]
    return passive, active
