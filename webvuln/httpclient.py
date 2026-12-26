"""A thin HTTP client over urllib, tuned for scanning.

It does not follow redirects (so the open-redirect check can see the Location
header), captures Set-Cookie headers, and never raises on an HTTP error status.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlencode

DEFAULT_UA = "webvuln-lab/0.1 (educational scanner)"


@dataclass
class Response:
    url: str
    status: int
    headers: dict          # lower-cased header name -> value (last wins)
    set_cookies: list      # raw Set-Cookie header values
    body: str
    error: str = ""

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # do not follow; we want to inspect the redirect itself


class HttpClient:
    def __init__(self, timeout: float = 10.0, user_agent: str = DEFAULT_UA,
                 max_body: int = 400_000):
        self.timeout = timeout
        self.user_agent = user_agent
        self.max_body = max_body
        self._opener = urllib.request.build_opener(_NoRedirect)

    def request(self, url, method="GET", params=None, data=None, headers=None) -> Response:
        if params:
            sep = "&" if "?" in url else "?"
            url = url + sep + urlencode(params, doseq=True)

        body_bytes = urlencode(data).encode() if data else None
        req = urllib.request.Request(url, data=body_bytes, method=method)
        req.add_header("User-Agent", self.user_agent)
        req.add_header("Accept", "*/*")
        for key, value in (headers or {}).items():
            req.add_header(key, value)

        try:
            raw = self._opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            raw = exc  # HTTPError is itself a readable response
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return Response(url=url, status=0, headers={}, set_cookies=[], body="",
                            error=str(exc))

        try:
            payload = raw.read(self.max_body)
        except OSError as exc:
            payload = b""
        finally:
            try:
                raw.close()
            except Exception:
                pass

        hdrs = {}
        cookies = []
        for key, value in raw.headers.items():
            if key.lower() == "set-cookie":
                cookies.append(value)
            hdrs[key.lower()] = value

        body = payload.decode(raw.headers.get_content_charset() or "utf-8", "replace")
        return Response(url=url, status=getattr(raw, "status", raw.getcode() or 0),
                        headers=hdrs, set_cookies=cookies, body=body)

    def get(self, url, **kw):
        return self.request(url, method="GET", **kw)
