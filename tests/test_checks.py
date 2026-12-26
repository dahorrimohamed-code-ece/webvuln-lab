import unittest

from webvuln.checks import cookies, cors, disclosure, headers
from webvuln.httpclient import Response


def make(url="http://t/", status=200, hdrs=None, cookies_list=None, body="",
         ctype="text/html; charset=utf-8"):
    h = {"content-type": ctype}
    h.update({k.lower(): v for k, v in (hdrs or {}).items()})
    return Response(url=url, status=status, headers=h,
                    set_cookies=cookies_list or [], body=body)


class HeaderCheckTests(unittest.TestCase):
    def test_missing_headers_flagged(self):
        found = headers.passive(make(body="<html></html>"))
        params = {f.param for f in found}
        self.assertIn("content-security-policy", params)
        self.assertIn("x-frame-options", params)

    def test_present_headers_not_flagged(self):
        resp = make(hdrs={
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        }, body="<html></html>")
        params = {f.param for f in headers.passive(resp)}
        self.assertNotIn("content-security-policy", params)
        self.assertNotIn("x-frame-options", params)  # covered by frame-ancestors

    def test_non_html_skipped(self):
        self.assertEqual(headers.passive(make(ctype="application/json", body="{}")), [])


class CookieCheckTests(unittest.TestCase):
    def test_insecure_cookie_flagged(self):
        found = cookies.passive(make(cookies_list=["session=abc; Path=/"]))
        self.assertEqual(len(found), 1)
        self.assertIn("HttpOnly", found[0].detail)

    def test_secure_cookie_not_flagged_over_http(self):
        found = cookies.passive(make(
            cookies_list=["session=abc; HttpOnly; SameSite=Lax"]))
        self.assertEqual(found, [])


class CorsCheckTests(unittest.TestCase):
    def test_reflected_origin_with_credentials_is_high(self):
        resp = make(hdrs={"Access-Control-Allow-Origin": "https://evil.example",
                          "Access-Control-Allow-Credentials": "true"})
        found = cors.passive(resp)
        self.assertEqual(found[0].severity, "high")

    def test_no_cors_header_is_clean(self):
        self.assertEqual(cors.passive(make()), [])


class DisclosureCheckTests(unittest.TestCase):
    def test_directory_listing_flagged(self):
        found = disclosure.passive(make(body="<h1>Index of /admin</h1>"))
        self.assertTrue(any("Directory listing" in f.name for f in found))

    def test_stack_trace_flagged(self):
        found = disclosure.passive(make(body="Traceback (most recent call last): x"))
        self.assertTrue(any("stack trace" in f.name.lower() for f in found))


if __name__ == "__main__":
    unittest.main()
