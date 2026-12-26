"""A small same-host crawler.

It fetches a few pages starting from the base URL, and collects two things the
scanner needs: the pages themselves (for passive checks on headers, cookies,
page bodies) and the injection points (query parameters and form fields, for
active checks). It stays on the starting host and stops at a page budget so a
lesson never turns into an accidental stress test.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qs, urlencode

from .httpclient import HttpClient, Response


@dataclass
class InjectionPoint:
    url: str                       # the path without the query string
    method: str                    # GET or POST
    param: str                     # the field being tested
    base_params: dict              # the other fields, with benign values

    def key(self):
        return (self.url, self.method, self.param, tuple(sorted(self.base_params)))


class _LinkFormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""),
                          "method": (a.get("method") or "get").lower(),
                          "fields": {}}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = a.get("name")
            if name:
                self._form["fields"][name] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _same_host(url, host):
    return urlparse(url).netloc == host


def crawl(base_url, client: HttpClient, max_pages=25):
    """Return (pages, injection_points) discovered from base_url."""
    base = urlparse(base_url)
    host = base.netloc

    seen_urls = set()
    seen_points = set()
    pages = []
    points = []

    queue = deque([base_url])
    while queue and len(pages) < max_pages:
        url = queue.popleft()
        # Normalise: strip the fragment, keep the query for fetching.
        if url in seen_urls:
            continue
        seen_urls.add(url)

        resp = client.get(url)
        if resp.status == 0:
            continue
        pages.append(resp)

        # Injection points from this URL's own query string.
        parsed = urlparse(url)
        base_path = url.split("?", 1)[0]
        query = parse_qs(parsed.query)
        for name in query:
            point = InjectionPoint(
                url=base_path, method="GET", param=name,
                base_params={k: v[0] for k, v in query.items()})
            if point.key() not in seen_points:
                seen_points.add(point.key())
                points.append(point)

        if "html" not in resp.header("content-type", "text/html"):
            continue

        parser = _LinkFormParser()
        try:
            parser.feed(resp.body)
        except Exception:
            pass

        for href in parser.links:
            target = urljoin(url, href.split("#", 1)[0])
            if target.startswith(("http://", "https://")) and _same_host(target, host):
                if target not in seen_urls:
                    queue.append(target)

        for form in parser.forms:
            action = urljoin(url, form["action"] or url)
            if not _same_host(action, host):
                continue
            action_path = action.split("?", 1)[0]
            fields = {name: (val or "test") for name, val in form["fields"].items()}
            if form["method"] == "get" and action not in seen_urls:
                queue.append(action + ("?" + urlencode(fields) if fields else ""))
            for name in fields:
                point = InjectionPoint(url=action_path, method=form["method"].upper(),
                                       param=name, base_params=dict(fields))
                if point.key() not in seen_points:
                    seen_points.add(point.key())
                    points.append(point)

    return pages, points
