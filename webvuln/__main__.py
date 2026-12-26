"""Command-line entry point.

    python3 -m webvuln scan http://127.0.0.1:8000
    python3 -m webvuln scan https://example.com --authorize
"""

from __future__ import annotations

import argparse
import sys
from urllib.parse import urlparse

from . import __version__, report
from .authorization import NotAuthorized, ensure_authorized
from .httpclient import HttpClient
from .scanner import scan


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="webvuln",
        description="An educational web vulnerability scanner. "
                    "Only scan systems you own or are authorized to test.")
    parser.add_argument("--version", action="version", version=f"webvuln-lab {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="scan a target URL")
    scan_p.add_argument("url", help="base URL, e.g. http://127.0.0.1:8000")
    scan_p.add_argument("--authorize", action="store_true",
                        help="confirm you are authorized to test a non-local host")
    scan_p.add_argument("--yes", action="store_true",
                        help="skip the typed confirmation (use only in scripts you control)")
    scan_p.add_argument("--max-pages", type=int, default=25,
                        help="most pages to crawl (default 25)")
    scan_p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout (s)")
    scan_p.add_argument("--html", metavar="FILE", help="also write an HTML report")
    scan_p.add_argument("--json", metavar="FILE", help="also write a JSON report")
    scan_p.add_argument("--no-colour", action="store_true", help="plain terminal output")
    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)

    parsed = urlparse(args.url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("error: the target must be a full URL, e.g. http://127.0.0.1:8000",
              file=sys.stderr)
        return 2
    host = parsed.hostname or ""

    try:
        ensure_authorized(host, authorized=args.authorize, assume_yes=args.yes)
    except NotAuthorized as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3

    client = HttpClient(timeout=args.timeout)
    findings = scan(args.url, client=client, max_pages=args.max_pages,
                    progress=lambda m: print(f"... {m}", file=sys.stderr))

    print(report.terminal(findings, use_colour=not args.no_colour))

    if args.html:
        with open(args.html, "w", encoding="utf-8") as handle:
            handle.write(report.to_html(findings, args.url))
        print(f"\nHTML report written to {args.html}", file=sys.stderr)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            handle.write(report.to_json(findings))
        print(f"JSON report written to {args.json}", file=sys.stderr)

    # Exit code: 1 if anything was found, 0 if clean (handy in scripts/CI).
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
