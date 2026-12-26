"""An intentionally vulnerable web application, for practice only.

Every endpoint here contains a deliberate security hole so that webvuln-lab has
a safe, legal target to scan. It keeps no real data and reads no real files:
the "path traversal" endpoint returns a canned fake /etc/passwd line instead of
touching the disk, so running it exposes nothing on your machine.

Run it with:  python3 -m targetapp
Then scan it:  python3 -m webvuln scan http://127.0.0.1:8000

DO NOT deploy this on a network others can reach. It is broken on purpose.
"""

from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# A fake system file. The real /etc/passwd is never read; this canned text lets
# the traversal check see the signature it looks for without exposing anything.
FAKE_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

HOME = """<!doctype html>
<html><head><title>Acme Demo Shop</title></head>
<body>
<h1>Acme Demo Shop</h1>
<p>A deliberately broken app for learning. Nothing here is real.</p>
<ul>
  <li><a href="/search?q=shoes">Search</a> (reflected XSS)</li>
  <li><a href="/user?id=1">User lookup</a> (SQL injection)</li>
  <li><a href="/page?file=welcome.txt">Read a page</a> (path traversal)</li>
  <li><a href="/go?url=/search?q=hi">Redirect</a> (open redirect)</li>
  <li><a href="/admin/">Admin files</a> (directory listing)</li>
  <li><a href="/api/me">API</a> (CORS misconfiguration)</li>
</ul>
<form action="/search" method="get">
  <input name="q" placeholder="search"><button>Go</button>
</form>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "AcmeDemo/0.1"
    protocol_version = "HTTP/1.1"

    # --- helpers -------------------------------------------------------
    def _send(self, body: str, status: int = 200, extra=None, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # NOTE: no Content-Security-Policy, X-Frame-Options, X-Content-Type-Options,
        # or Referrer-Policy here, on purpose, so the header check has something to find.
        for key, value in (extra or []):
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def log_message(self, *args):  # keep the demo quiet
        pass

    # --- routing -------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        route = parsed.path.rstrip("/") or "/"
        params = parse_qs(parsed.query)
        origin = self.headers.get("Origin")

        if route == "/":
            # A session cookie with none of HttpOnly / Secure / SameSite set.
            self._send(HOME, extra=[("Set-Cookie", "session=demo123; Path=/")])

        elif route == "/search":
            q = params.get("q", [""])[0]
            # VULN: user input echoed straight into HTML -> reflected XSS.
            self._send(f"<html><title>Search</title><body><h2>Results for {q}</h2>"
                       f"<p>No products matched.</p></body></html>")

        elif route == "/user":
            uid = params.get("id", [""])[0]
            # VULN: input concatenated into a query; a quote breaks it and the
            # database error is shown to the user -> error-based SQL injection.
            if "'" in uid or '"' in uid or any(c in uid for c in "\\;"):
                self._send(
                    "<html><body><h2>Database error</h2><pre>"
                    "sqlite3.OperationalError: near &quot;'&quot;: syntax error\n"
                    f"query: SELECT * FROM users WHERE id = '{html.escape(uid)}'"
                    "</pre></body></html>", status=500)
            else:
                self._send(f"<html><body><h2>User {html.escape(uid)}</h2>"
                           "<p>name: Demo User</p></body></html>")

        elif route == "/page":
            name = params.get("file", ["welcome.txt"])[0]
            # VULN: no check for ../ -> path traversal. We fake the result so the
            # demo never reads a real file.
            if "../" in name or "..\\" in name or name.startswith("/"):
                self._send(FAKE_PASSWD, ctype="text/plain; charset=utf-8")
            else:
                self._send(f"<html><body><h2>{html.escape(name)}</h2>"
                           "<p>Welcome to the demo.</p></body></html>")

        elif route == "/go":
            dest = params.get("url", ["/"])[0]
            # VULN: redirects anywhere the user asks -> open redirect.
            self._send("", status=302, extra=[("Location", dest)])

        elif route == "/admin":
            # VULN: a directory listing that exposes backup and secret files.
            self._send("<html><head><title>Index of /admin</title></head><body>"
                       "<h1>Directory listing for /admin/</h1><ul>"
                       '<li><a href="/.env">.env</a></li>'
                       '<li><a href="/backup.zip">backup.zip</a></li>'
                       '<li><a href="/.git/HEAD">.git/HEAD</a></li>'
                       "</ul></body></html>")

        elif route == "/.env":
            self._send("DB_PASSWORD=sup3rs3cret\nAPI_KEY=demo-key-abc123\n",
                       ctype="text/plain; charset=utf-8")
        elif route == "/.git/HEAD":
            self._send("ref: refs/heads/main\n", ctype="text/plain; charset=utf-8")
        elif route == "/backup.zip":
            self._send("PK\x03\x04 (pretend this is a backup archive)",
                       ctype="application/zip")

        elif route == "/api/me":
            # VULN: reflects any Origin and allows credentials -> CORS misconfig.
            extra = [("Access-Control-Allow-Credentials", "true")]
            extra.append(("Access-Control-Allow-Origin", origin or "*"))
            self._send('{"user": "demo", "email": "demo@example.com"}',
                       ctype="application/json", extra=extra)

        else:
            self._send("<html><body><h1>404 Not Found</h1></body></html>", status=404)

    def do_HEAD(self):
        self.do_GET()


def build_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Run the intentionally vulnerable demo app.")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default 127.0.0.1; do not expose this app)")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    server = build_server(args.host, args.port)
    print(f"Demo target on http://{args.host}:{args.port}  (Ctrl-C to stop)")
    print("This app is vulnerable on purpose. Keep it on your own machine.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
