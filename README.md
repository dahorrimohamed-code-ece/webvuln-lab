# webvuln-lab

A small, readable web vulnerability scanner for **learning** — and its own
intentionally-vulnerable demo app to practise on. Python standard library only,
no dependencies.

It crawls a web app and reports the common, well-known web security holes, each
with a plain-English explanation, the evidence, a CWE id to look up, and how to
fix it. It ships with a broken demo app so you always have a safe, legal target.

*Un scanner de vulnérabilités web pédagogique, sans dépendances, livré avec une
application volontairement vulnérable pour s'entraîner légalement.*

> ## Use it only where you are allowed to
> Scanning a website or server you do not own, without written permission, is
> illegal in most countries. This tool is for your own machines, the bundled
> demo app, and systems you are explicitly authorized to test (a lab, a CTF, a
> bug-bounty program's in-scope assets). The scanner refuses any non-local
> target until you pass `--authorize` and confirm. **You are responsible for how
> you use it.**

## Quick start

```bash
# 1. Start the deliberately vulnerable demo app (in one terminal)
python3 -m targetapp

# 2. Scan it (in another terminal)
python3 -m webvuln scan http://127.0.0.1:8000

# Or do both at once with the demo script:
./demo.sh
```

Add `--html report.html` or `--json report.json` to save a report.

## What it checks

| Check | Class | CWE | How it decides |
|---|---|---|---|
| SQL injection | error-based | CWE-89 | a DB error appears only after a SQL metacharacter is sent |
| Reflected XSS | injection | CWE-79 | a marker with `<>"` comes back **unescaped** in the HTML |
| Path traversal | file access | CWE-22 | a `../../etc/passwd` payload returns an `/etc/passwd` signature |
| Open redirect | redirect | CWE-601 | a destination parameter sends the browser to an external host |
| Missing security headers | hardening | CWE-693 | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, HSTS |
| Insecure cookies | hardening | CWE-1004 | cookies set without HttpOnly / Secure / SameSite |
| CORS misconfiguration | access control | CWE-942 | the app reflects an attacker Origin and allows credentials |
| Sensitive files / listing | disclosure | CWE-538/548 | `.env`, `.git`, backups reachable; directory listing enabled |
| Verbose errors | disclosure | CWE-209 | a stack trace or framework error leaks into a page |

Each check is one short, commented file under [`webvuln/checks/`](webvuln/checks/)
— read them to see exactly how a vulnerability class is detected.

## Example output

The HTML report from scanning the bundled demo app:

![webvuln-lab HTML report listing 14 findings by severity](docs/report.jpg)

In the terminal, scanning the demo finds, among others:

```
[HIGH]   SQL injection (error-based) — /user (param: id)
[HIGH]   Reflected XSS — /search (param: q)
[HIGH]   Path traversal — /page (param: file)
[HIGH]   Sensitive file exposed — /.env
[MEDIUM] Open redirect — /go (param: url)
[MEDIUM] Insecure cookie — session (no HttpOnly, no SameSite)
[HIGH]   CORS misconfiguration — /api/me
...
Summary: 14 finding(s) — 7 high, 5 medium, 2 low
```

## How it works

```
 target URL ──> crawler ──> pages + injection points
                               │
         passive checks ───────┤   headers, cookies, CORS, disclosure
         active checks  ───────┘   SQLi, XSS, traversal, open redirect
                               │
                          findings ──> terminal / HTML / JSON report
```

1. **Crawl** the target, staying on the same host, up to a page budget.
   Collect every page (for passive checks) and every query/form parameter
   (for active checks).
2. **Passive checks** read a response the crawler already fetched — no extra
   requests, nothing intrusive.
3. **Active checks** send one crafted value into a single parameter and judge
   the reply, always comparing against a benign baseline to avoid false alarms.
4. **Report** de-duplicated findings, sorted by severity.

## The demo target

[`targetapp/`](targetapp/) is a tiny HTTP server where every endpoint has one
planted bug. It keeps no real data and never reads a real file — the "path
traversal" endpoint returns a canned fake `/etc/passwd` line — so running it
exposes nothing on your computer. It still must stay on your own machine; it is
broken on purpose.

## Authorization gate

- Loopback targets (`127.0.0.1`, `localhost`, `::1`) run freely.
- Any other host needs `--authorize`, then you type the exact hostname to
  confirm. Each authorization is appended to
  `~/.local/share/webvuln-lab/authorizations.log`.
- `--yes` skips the typed confirmation for scripts you control.

## Run the tests

```bash
python3 -m unittest -v
```

The end-to-end test starts the demo app on a random port and confirms every
vulnerability class is detected.

## Limits (read these)

- This is a **teaching** scanner, not a replacement for Burp Suite, OWASP ZAP or
  a professional assessment. It favours clarity over coverage.
- It only tests GET and simple POST parameters it can find by crawling. It does
  not log in, handle JavaScript-rendered pages, APIs behind auth, JSON bodies,
  CSRF tokens, or multi-step flows.
- Detection is heuristic: expect both false positives and missed bugs. A clean
  report does **not** mean a site is secure.
- It makes real requests. Even read-only checks can create data (e.g. a search
  that gets logged). Only run it where that is acceptable.

## Learn more

- OWASP Top Ten — <https://owasp.org/www-project-top-ten/>
- PortSwigger Web Security Academy (free labs) — <https://portswigger.net/web-security>
- The MITRE CWE list — <https://cwe.mitre.org/>

## License

MIT — see [LICENSE](LICENSE).
