import contextlib
import importlib.util
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace


SCRIPT = Path(__file__).parents[1] / "tamper.py"
SPEC = importlib.util.spec_from_file_location("tamper_cli_tests", SCRIPT)
tamper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tamper)


def fake_tamper(name):
    def transform(payload):
        return payload + name

    transform.__name__ = "general_" + name
    return transform


class TamperTests(unittest.TestCase):
    def test_url_payload_is_encoded(self):
        result = tamper.ParamsInjector(
            "https://example.test/?q=old",
            "' OR 1=1-- - &x",
        ).inject()
        self.assertIn("%20", result["get"][0])
        self.assertIn("%26", result["get"][0])
        self.assertNotIn(" ", result["get"][0])

    def test_star_marker_injects_get_post_and_header(self):
        get = tamper.ParamsInjector("http://x/index/id/*", "x OR 1").inject()
        self.assertEqual(get["get"], ["http://x/index/id/x%20OR%201"])
        post = tamper.ParamsInjector("http://x/", "x OR 1", data="id=1*").inject()
        self.assertEqual(post["post"], ["id=1x%20OR%201"])
        hdr = tamper.ParamsInjector(
            "http://x/", "x OR 1", headers={"X-Custom": "*"}
        ).inject()
        self.assertTrue(hdr["h_injected"])
        self.assertEqual(hdr["headers"]["X-Custom"], "x OR 1")

    def test_star_marker_takes_priority_over_auto_detect(self):
        result = tamper.ParamsInjector(
            "http://x/page.php?cat=1*&b=2", "p"
        ).inject()
        self.assertEqual(result["get"], ["http://x/page.php?cat=1p&b=2"])

    def test_unchanged_baseline_is_not_a_success(self):
        baseline = SimpleNamespace(
            code=200, content=b"same", content_length=4,
            headers={"content-type": "application/json; charset=utf-8"},
        )
        self.assertFalse(tamper._is_success(baseline, {}, baseline))

    def test_combination_search_is_bounded(self):
        calls = []
        original = tamper._test_combo

        def fake_test(combo, payload, kwargs, requester, header=None):
            calls.append(combo)
            return None

        tamper._test_combo = fake_test
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                tamper._auto_combine(
                    {"payload": "x", "max_depth": 2, "threads": 2,
                     "max_combinations": 3},
                    None,
                    [fake_tamper("a"), fake_tamper("b"), fake_tamper("c"), fake_tamper("d")],
                    None,
                )
        finally:
            tamper._test_combo = original
        self.assertEqual(len(calls), 3)

    def test_combination_reports_blocked_response_with_depth_and_diff(self):
        original = tamper._test_combo
        response = SimpleNamespace(
            code=403, content=b"blocked response", content_length=16,
            headers={"content-type": "text/plain"},
        )
        baseline = SimpleNamespace(
            code=429, content=b"blocked", content_length=7,
            headers={"content-type": "application/json"},
        )

        def fake_test(combo, payload, kwargs, requester, header=None):
            return False, response.code, payload, response

        tamper._test_combo = fake_test
        try:
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                tamper._auto_combine(
                    {"payload": "x", "max_depth": 2, "threads": 1,
                     "max_combinations": 1, "verbose": True},
                    None,
                    [fake_tamper("hexentities"), fake_tamper("space2comment")],
                    baseline,
                )
        finally:
            tamper._test_combo = original

        self.assertIn('return HTTP error code: "403"', output.getvalue())
        self.assertIn("depth 2", output.getvalue())
        self.assertIn("code 429→403", output.getvalue())
        self.assertIn("content-type changed", output.getvalue())

    def test_output_json_is_a_valid_array(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "found.json"
            tamper._save_results(str(path), "payload", ["one"], None)
            tamper._save_results(str(path), "payload2", [], "one,two")
            with path.open(encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertIsInstance(data, list)
            self.assertEqual(len(data), 2)

    def test_output_jsonl_is_line_delimited(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "found.jsonl"
            tamper._save_results(str(path), "payload", ["one"], None)
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["tampers"], ["one"])

    def test_dry_run_does_not_send(self):
        kwargs = {
            "url": "https://example.test/?q=old",
            "data": "",
            "headers": {},
        }
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            tamper._dry_run(kwargs, [fake_tamper("alpha")], ["x"])
        self.assertIn("DRY-RUN", output.getvalue())
        self.assertIn("tamper=alpha", output.getvalue())

    def test_parser_exposes_safety_and_search_controls(self):
        args = tamper.make_parser().parse_args([
            "-u", "https://example.test/?q=old", "-p", "x",
            "--insecure", "--dry-run", "--max-combinations", "7",
            "--output-format", "jsonl",
        ])
        self.assertTrue(args.insecure)
        self.assertTrue(args.dry_run)
        self.assertEqual(args.max_combinations, 7)
        self.assertEqual(args.output_format, "jsonl")

    def test_extract_tokens_finds_hidden_input_meta_and_json(self):
        html = (
            '<input type="hidden" name="csrf_token" value="abc123">'
            '<meta name="csrf-token" content="def456">'
            'window.CONFIG = {"access_token": "xyz789"}'
            '<input type="text" name="username">'
        )
        tokens = dict(tamper.extract_tokens(html))
        self.assertEqual(tokens.get("csrf_token"), "abc123")
        self.assertEqual(tokens.get("csrf-token"), "def456")
        self.assertEqual(tokens.get("access_token"), "xyz789")
        self.assertNotIn("username", tokens)

    def test_inject_token_params_preserves_existing_encoding(self):
        data = "id=x%27%20OR%201=1--"
        out = tamper._inject_token_params(data, {"csrf_token": "tok123"})
        self.assertIn("id=x%27%20OR%201=1--", out)
        self.assertIn("csrf_token=tok123", out)
        self.assertEqual(out.count("csrf_token="), 1)

    def test_inject_token_params_skips_existing_names(self):
        data = "csrf_token=old&id=1"
        out = tamper._inject_token_params(data, {"csrf_token": "new"})
        self.assertIn("csrf_token=old", out)
        self.assertNotIn("csrf_token=new", out)

    def test_token_header_name_maps_common_names(self):
        self.assertEqual(tamper._token_header_name("csrf_token"), "X-CSRF-Token")
        self.assertEqual(tamper._token_header_name("access_token"), "X-Access-Token")
        self.assertEqual(tamper._token_header_name("custom_x"), "X-custom_x")

    def test_inject_labels_track_injection_points(self):
        get = tamper.ParamsInjector("http://x/?a=1&b=2", "p").inject()
        self.assertEqual(get["get_labels"], ["GET:a", "GET:b"])
        post = tamper.ParamsInjector("http://x/", "p", data="u=1&v=2").inject()
        self.assertEqual(post["post_labels"], ["POST:u", "POST:v"])
        marker = tamper.ParamsInjector("http://x/index/id/*", "p").inject()
        self.assertEqual(marker["get_labels"], ["URL"])
        hdr = tamper.ParamsInjector(
            "http://x/", "p", headers={"X-A": "*", "X-B": "1"}
        ).inject()
        self.assertEqual(hdr["header_labels"], ["X-A"])

    def test_send_all_tags_injection_points(self):
        class FakeRequester:
            def send(self, url, method, data=None, headers=None, rotate=None):
                return SimpleNamespace(
                    code=200, content=b"x", content_length=1,
                    headers={}, waf_header=None,
                )

        inj = tamper.ParamsInjector("http://x/?a=1&b=2", "p").inject()
        kwargs = {"url": "http://x/?a=1&b=2", "data": "", "method": "GET",
                  "headers": {}}
        results = tamper._send_all(kwargs, FakeRequester(), inj)
        self.assertEqual(
            [getattr(r, "inject_point", None) for r in results],
            ["GET:a", "GET:b"],
        )

    def test_parallel_stop_on_first_skips_remaining(self):
        original = tamper._try_tamper
        baseline = SimpleNamespace(
            code=200, content=b"base", content_length=4,
            headers={"content-type": "text/plain"},
        )
        called = []

        def fake(tamper_func, original_payload, url, method, data, headers,
                 requester, kwargs, baseline, rotate=None, modified=None):
            name = tamper._tamper_short_name(tamper_func)
            called.append(name)
            if name == "win":
                resp = SimpleNamespace(
                    code=200, content=b"hit", content_length=3,
                    headers={"content-type": "text/plain"}, text="hit",
                    inject_point="GET:id", waf_header=None,
                )
                return name, 200, tamper_func, resp
            time.sleep(0.3)
            return name, 403, None, None

        tamper._try_tamper = fake
        tampers = [fake_tamper("win"), fake_tamper("b"), fake_tamper("c"),
                   fake_tamper("d"), fake_tamper("e"), fake_tamper("f")]
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                found, effective, details, best_header = tamper._run_tampers_parallel(
                    {"payload": "x", "url": "http://x/", "method": "GET",
                     "data": "", "threads": 2},
                    None, tampers, baseline, stop_on_first=True,
                )
        finally:
            tamper._try_tamper = original

        self.assertEqual(found, ["win"])
        self.assertNotIn("e", called)
        self.assertNotIn("f", called)
        self.assertEqual(details["win"]["injection"], "GET:id")

    def test_send_retries_on_rate_limit(self):
        requester = tamper.Requester(
            agent=None, cookie=None, proxy=None, socks5=None,
            timeout=None, delay=0, allow_redirect=False,
        )
        calls = []

        def http_error(code):
            return SimpleNamespace(
                geturl=lambda: "http://x/", getcode=lambda: code,
                read=lambda: b"", getheaders=lambda: [],
            )

        def fake_open(req):
            calls.append(req)
            if len(calls) < 2:
                return http_error(429)
            return SimpleNamespace(
                geturl=lambda: "http://x/", getcode=lambda: 200,
                read=lambda: b"fine", getheaders=lambda: [],
            )

        requester._opener.open = fake_open
        original_sleep = tamper.time.sleep
        tamper.time.sleep = lambda _: None
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                resp = requester.send("http://x/", retries=3)
        finally:
            tamper.time.sleep = original_sleep

        self.assertEqual(resp.code, 200)
        self.assertEqual(len(calls), 2)
        self.assertEqual(tamper._ERROR_COUNTS["rate limited"], 1)

    def test_parallel_prunes_noop_and_duplicate_tampers(self):
        original = tamper._try_tamper
        baseline = SimpleNamespace(
            code=200, content=b"base", content_length=4,
            headers={"content-type": "text/plain"},
        )
        called = []

        def fake(tamper_func, original_payload, url, method, data, headers,
                 requester, kwargs, baseline, rotate=None, modified=None):
            called.append(tamper._tamper_short_name(tamper_func))
            return tamper._tamper_short_name(tamper_func), 403, None, None

        def dup(payload):
            return payload + "DUP"

        def dup2(payload):
            return payload + "DUP"

        def same(payload):
            return payload

        dup.__name__ = "general_dup1"
        dup2.__name__ = "general_dup2"
        same.__name__ = "general_same"
        tamper._try_tamper = fake
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                tamper._run_tampers_parallel(
                    {"payload": "x", "url": "http://x/", "method": "GET",
                     "data": "", "threads": 2},
                    None, [dup, dup2, same], baseline,
                )
        finally:
            tamper._try_tamper = original

        self.assertEqual(sorted(called), ["dup1"])

    def test_parallel_tracks_best_header_from_near_misses(self):
        original = tamper._try_tamper
        baseline = SimpleNamespace(
            code=200, content=b"base", content_length=4,
            headers={"content-type": "text/plain"},
        )

        def fake(tamper_func, original_payload, url, method, data, headers,
                 requester, kwargs, baseline, rotate=None, modified=None):
            name = tamper._tamper_short_name(tamper_func)
            if rotate == "X-True-IP":
                code, body = 302, b"redirect"
            else:
                code, body = 403, b"blocked"
            resp = SimpleNamespace(
                code=code, content=body, content_length=len(body),
                headers={"content-type": "text/plain"}, text=body.decode(),
                inject_point="GET:id", waf_header=rotate,
            )
            return name, code, tamper_func, resp

        tamper._try_tamper = fake
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                _, _, _, best_header = tamper._run_tampers_parallel(
                    {"payload": "x", "url": "http://x/", "method": "GET",
                     "data": "", "threads": 2},
                    None,
                    [fake_tamper("a"), fake_tamper("b")],
                    baseline,
                    sweep_headers=["X-True-IP", "X-Real-IP"],
                )
        finally:
            tamper._try_tamper = original

        self.assertEqual(best_header, "X-True-IP")

    def test_sqlmap_hint_builds_command(self):
        kwargs = {"url": "http://x/page.php?id=1", "method": "POST",
                  "data": "u=1", "dbms": "mysql"}
        cmd = tamper._sqlmap_hint(
            kwargs,
            ["space2comment", "between"],
            "space2comment,versionedkeywords",
            {"space2comment": {"injection": "POST:user", "header": None}},
        )
        self.assertIn("--tamper=\"space2comment,between,space2comment,versionedkeywords\"", cmd)
        self.assertIn("--dbms=mysql", cmd)
        self.assertIn("worked via: POST:user", cmd)
        self.assertIsNone(tamper._sqlmap_hint(kwargs, [], None, {}))

    def test_refresh_baseline_when_rate_limited(self):
        original = tamper._baseline_warmup

        class RateLimited:
            def rate_limited(self):
                return True

            def reset_rate_limit(self):
                self.reset = True

        class NotRateLimited:
            def rate_limited(self):
                return False

        fresh = SimpleNamespace(code=200, content=b"f", content_length=1, headers={})
        old = SimpleNamespace(code=200, content=b"o", content_length=1, headers={})
        rl, nrl = RateLimited(), NotRateLimited()
        tamper._baseline_warmup = lambda kwargs, requester: fresh
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                result = tamper._refresh_baseline_if_needed({"url": "http://x/"}, rl, old)
                untouched = tamper._refresh_baseline_if_needed({"url": "http://x/"}, nrl, old)
        finally:
            tamper._baseline_warmup = original

        self.assertIs(result, fresh)
        self.assertIs(untouched, old)
        self.assertTrue(rl.reset)

    def test_refresh_session_when_auth_stale(self):
        original = tamper._session_warmup

        class Stale:
            session = True
            fetch_tokens = True

            def auth_stale(self):
                return True

            def refresh_tokens(self):
                self.refreshed = True

        class Fresh:
            session = True
            fetch_tokens = True

            def auth_stale(self):
                return False

            def refresh_tokens(self):
                self.refreshed = True

        stale, fresh = Stale(), Fresh()
        warmed = []
        tamper._session_warmup = lambda requester, url: warmed.append(url)
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                tamper._refresh_session_if_stale({"url": "http://x/"}, stale)
                tamper._refresh_session_if_stale({"url": "http://x/"}, fresh)
        finally:
            tamper._session_warmup = original

        self.assertTrue(stale.refreshed)
        self.assertEqual(warmed, ["http://x/"])
        self.assertFalse(hasattr(fresh, "refreshed"))


if __name__ == "__main__":
    unittest.main()
