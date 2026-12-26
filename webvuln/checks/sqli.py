"""Active check: error-based SQL injection.

The classic beginner signal: send a single quote into a parameter and watch for
a database error in the response. A clean app treats the quote as data; a
vulnerable one pastes it into a query, breaks the SQL, and often prints the
driver's error message. We confirm by checking that a harmless value does *not*
produce the same error.
"""

from __future__ import annotations

import re

from . import send
from ..findings import Finding

PAYLOADS = ["'", '"', "')", "' OR '1'='1"]

# Error strings from common databases and drivers.
DB_ERRORS = [
    r"SQL syntax.*MySQL", r"Warning.*\bmysqli?_", r"MySqlException",
    r"sqlite3?\.\w*Error", r"SQLite/JDBCDriver", r"unrecognized token",
    r"near \".*\": syntax error",
    r"PostgreSQL.*ERROR", r"pg_query\(\)", r"PG::\w+Error",
    r"ORA-\d{5}", r"Oracle error",
    r"Microsoft OLE DB Provider", r"Unclosed quotation mark", r"SqlException",
]
_ERR_RE = re.compile("|".join(DB_ERRORS), re.IGNORECASE)


def active(point, client):
    # Baseline with a benign value so we don't mistake a pre-existing error.
    baseline = send(point, "1", client)
    if _ERR_RE.search(baseline.body):
        return []  # the page errors even on clean input; inconclusive

    for payload in PAYLOADS:
        resp = send(point, payload, client)
        match = _ERR_RE.search(resp.body)
        if match:
            return [Finding(
                name="SQL injection (error-based)", severity="high",
                url=point.url, param=point.param,
                detail="A database error appeared only after sending a SQL "
                       "metacharacter, which means input reaches a query unescaped.",
                evidence=f"payload {payload!r} -> {match.group(0)[:80]!r}",
                remediation="Use parameterised queries / prepared statements; "
                            "never build SQL by string concatenation.",
                cwe="CWE-89")]
    return []
