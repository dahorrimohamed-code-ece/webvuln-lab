"""The authorization gate.

Scanning a system you are not allowed to test is, in many places, a crime.
This gate lets the bundled demo (and anything else on your own machine) run
freely, but makes you state and confirm authorization before the scanner will
touch any other host, and records that you did.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import os
from pathlib import Path

LOOPBACK_NAMES = {"localhost", "ip6-localhost", "ip6-loopback"}


class NotAuthorized(Exception):
    """Raised when the target is not local and authorization was not given."""


def is_local(host: str) -> bool:
    """True for loopback hosts, which never need authorization."""
    if not host:
        return False
    host = host.strip().lower()
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def default_log_path() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return Path(base) / "webvuln-lab" / "authorizations.log"


def record(host: str, log_path: Path) -> None:
    """Append a timestamped line noting that this host was authorized."""
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.now().isoformat(timespec="seconds")
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(f"{stamp}\t{host}\n")
    except OSError:
        # A missing audit log must not stop a scan the user authorized.
        pass


def ensure_authorized(host, authorized, assume_yes=False, confirm=input,
                      log_path=None, out=print):
    """Allow the scan, or raise NotAuthorized with guidance.

    - Local hosts are always allowed.
    - Otherwise ``authorized`` (the --authorize flag) must be set, and unless
      ``assume_yes`` is given the caller must type the exact host to confirm.
    """
    if is_local(host):
        return

    if not authorized:
        raise NotAuthorized(
            f"{host!r} is not a local target. Only test systems you own or have "
            "written permission to test. If you do, pass --authorize to confirm.")

    if not assume_yes:
        out(f"\nYou are about to scan a non-local host: {host}")
        out("Scanning without permission can be illegal. Confirm you are authorized.")
        typed = confirm(f"Type the host name to continue (or anything else to abort): ")
        if typed.strip() != host:
            raise NotAuthorized("confirmation did not match the host; aborting.")

    record(host, log_path or default_log_path())
