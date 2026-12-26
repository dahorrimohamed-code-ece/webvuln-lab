import os
import tempfile
import unittest
from pathlib import Path

from webvuln.authorization import NotAuthorized, ensure_authorized, is_local


class AuthorizationTests(unittest.TestCase):
    def test_loopback_is_local(self):
        for host in ["127.0.0.1", "localhost", "::1", "127.5.5.5"]:
            self.assertTrue(is_local(host), host)

    def test_public_host_is_not_local(self):
        for host in ["example.com", "8.8.8.8", "192.168.1.10"]:
            self.assertFalse(is_local(host), host)

    def test_local_never_needs_authorization(self):
        # Should not raise, and should not prompt.
        ensure_authorized("127.0.0.1", authorized=False,
                          confirm=lambda _: self.fail("should not prompt"))

    def test_public_without_authorize_flag_is_refused(self):
        with self.assertRaises(NotAuthorized):
            ensure_authorized("example.com", authorized=False)

    def test_public_requires_matching_confirmation(self):
        with self.assertRaises(NotAuthorized):
            ensure_authorized("example.com", authorized=True,
                              confirm=lambda _: "typo", out=lambda *a: None)

    def test_public_authorized_and_confirmed_is_allowed_and_logged(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "auth.log"
            ensure_authorized("example.com", authorized=True,
                              confirm=lambda _: "example.com",
                              log_path=log, out=lambda *a: None)
            self.assertIn("example.com", log.read_text())

    def test_assume_yes_skips_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            ensure_authorized("example.com", authorized=True, assume_yes=True,
                              confirm=lambda _: self.fail("should not prompt"),
                              log_path=Path(tmp) / "auth.log", out=lambda *a: None)


if __name__ == "__main__":
    unittest.main()
