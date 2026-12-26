"""The data model for a single finding and the severity order."""

from __future__ import annotations

from dataclasses import dataclass, field

# Severity, from most to least serious. Used for sorting and colour.
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


@dataclass
class Finding:
    name: str              # short title, e.g. "Reflected XSS"
    severity: str          # one of SEVERITY_ORDER
    url: str               # where it was found
    detail: str            # what it means, in plain words
    evidence: str = ""     # the proof: the payload sent or the string seen back
    param: str = ""        # the parameter or header involved, if any
    remediation: str = ""  # how to fix it
    cwe: str = ""          # the matching CWE id, for students to look up

    def sort_key(self):
        try:
            rank = SEVERITY_ORDER.index(self.severity)
        except ValueError:
            rank = len(SEVERITY_ORDER)
        return (rank, self.name, self.url, self.param)

    def dedupe_key(self):
        # One finding per (type, url, param): avoids repeating the same hole.
        return (self.name, self.url, self.param)
