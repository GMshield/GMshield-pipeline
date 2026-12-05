"""Authenticated ZAP scans in staging (Story 10.8 part B): the [dast.sign_in] contract table, the keep-out URL
regex, the ZAP hook, and the sign-in, checks and scan inside dast_staging with Docker replaced by a recorder.
Run: python3 -m unittest tests.test_dast_sign_in -v"""
import contextlib
import importlib.util
import io
import json
import re
import shutil
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

from gmshield_ci import config, stages
from gmshield_ci.config import ContractError, keep_out_regex
from tests.test_contract import FIX, RUN_ID, SHA, FakeDocker, contract_from, settings

AUTH = "Bearer gmshield-test-mode-frontend-credential-not-a-secret"
TOKEN = "s3cr3t-session-token_0123456789abcdefABCDEF"
COOKIE = "__Host-gmshield-session=example-session-token.4102444800"
KEEP_OUT = '["/api/v1/session", "/api/v1/session/renewal", "/api/v1/account"]'
BACKEND = ('[service]\nport = 8080\nhealth_path = "/actuator/health"\n'
           '[dast]\nopenapi = "/v3/api-docs/public"\n'
           f'auth_header = "Authorization: {AUTH}"\n'
           '[dast.sign_in]\nkind = "google-stand-in"\ncheck_path = "/api/v1/account"\n'
           f'keep_out = {KEEP_OUT}\n'
           '[staging]\nservices = ["postgres", "redis"]\n')
FRONTEND = ('[service]\nport = 3000\nhealth_path = "/api/health"\n'
            f'[dast]\npath = "/"\n[dast.sign_in]\nkind = "header"\nheader = "Cookie: {COOKIE}"\n'
            'check_path = "/account"\n')
NO_TABLE = BACKEND.split("[dast.sign_in]")[0] + '[staging]\nservices = ["postgres", "redis"]\n'


def sign_in_table(body: str) -> config.Contract:
    return contract_from(f'[service]\nport = 8080\n[dast.sign_in]\n{body}\n')


# ------------------------------------------------------------------ the contract

class ContractTest(unittest.TestCase):
    def test_absent_table_is_no_sign_in(self):
        self.assertIsNone(contract_from('[service]\nport = 8080\n[dast]\npath = "/"\n').dast_sign_in)
        self.assertIsNone(contract_from(NO_TABLE).dast_sign_in)

    def test_backend_table(self):
        si = contract_from(BACKEND).dast_sign_in
        self.assertEqual((si.kind, si.check_path, si.keep_out, si.header_name, si.header_value),
                         ("google-stand-in", "/api/v1/account",
                          ("/api/v1/session", "/api/v1/session/renewal", "/api/v1/account"), "", ""))

    def test_frontend_table_splits_the_header_and_hides_its_value(self):
        si = contract_from(FRONTEND).dast_sign_in
        self.assertEqual((si.kind, si.check_path, si.keep_out, si.header_name, si.header_value),
                         ("header", "/account", (), "Cookie", COOKIE))
        self.assertNotIn(COOKIE, repr(si))
        self.assertNotIn(COOKIE, repr(contract_from(FRONTEND)))

    def test_keep_out_defaults_to_none(self):
        self.assertEqual(sign_in_table('kind = "google-stand-in"\ncheck_path = "/me"').dast_sign_in.keep_out, ())

    def test_refusals_name_the_key_and_never_print_a_value(self):
        secret = "secret-value"
        cases = (
            (f'kind = "x"\ncheck_path = "/a"\nheader = "Cookie: {secret}"', r"\[dast\.sign_in\]\.kind"),
            ('check_path = "/a"', r"\[dast\.sign_in\]\.kind"),
            (f'kind = "google-stand-in"\ncheck_path = "/a"\nheader = "Cookie: {secret}"',
             r"\[dast\.sign_in\]\.header: not allowed"),
            ('kind = "header"\ncheck_path = "/a"', r"\[dast\.sign_in\]\.header: required"),
            (f'kind = "header"\ncheck_path = "/a"\nheader = "Cookie {secret}"', r"\[dast\.sign_in\]\.header"),
            (f'kind = "header"\ncheck_path = "/a"\nheader = "Cookie: {secret}\\nX: 1"', r"\[dast\.sign_in\]\.header"),
            (f'kind = "header"\nheader = "Cookie: {secret}"', r"\[dast\.sign_in\]\.check_path"),
            (f'kind = "header"\nheader = "Cookie: {secret}"\ncheck_path = "account"', r"check_path"),
            (f'kind = "header"\nheader = "Cookie: {secret}"\ncheck_path = "/a b"', r"check_path"),
            (f'kind = "header"\nheader = "Cookie: {secret}"\ncheck_path = "/a/../b"', r"check_path"),
            (f'kind = "header"\nheader = "Cookie: {secret}"\ncheck_path = 3', r"check_path"),
            (f'kind = "header"\nheader = "Cookie: {secret}"\ncheck_path = "/account?x=1"', r"check_path.*without a query"),
            ('kind = "google-stand-in"\ncheck_path = "/a"\nkeep_out = "/api/v1/session"', r"keep_out"),
            ('kind = "google-stand-in"\ncheck_path = "/a"\nkeep_out = ["api/v1/session"]', r"keep_out"),
            ('kind = "google-stand-in"\ncheck_path = "/a"\nkeep_out = ["/api/v1/session?x=1"]', r"keep_out"),
            ('kind = "google-stand-in"\ncheck_path = "/a"\nkeep_out = ["/a/../b"]', r"keep_out"),
            ('kind = "google-stand-in"\ncheck_path = "/a"\nkeep_out = [1]', r"keep_out"),
            (f'kind = "header"\nheader = "Cookie: {secret}"\ncheck_path = "/a"\nextra = 1', r"unknown key 'extra'"),
        )
        for body, key in cases:
            with self.subTest(body=body):
                with self.assertRaisesRegex(ContractError, key) as refused:
                    sign_in_table(body)
                self.assertNotIn(secret, str(refused.exception))

    def test_a_table_is_required(self):
        with self.assertRaisesRegex(ContractError, r"\[dast\.sign_in\] must be a table"):
            contract_from('[service]\nport = 8080\n[dast]\nsign_in = "yes"\n')


# ------------------------------------------------------------------ the URL regex ZAP's replacer gets

class KeepOutRegexTest(unittest.TestCase):
    PATHS = ("/api/v1/session", "/api/v1/session/renewal", "/api/v1/account")

    def with_session(self, url: str, paths=PATHS) -> bool:
        # ZAP's replacer matches the whole URL (Java Matcher.matches): Python's fullmatch does the same.
        return re.fullmatch(keep_out_regex(paths), url) is not None

    def test_kept_out_paths_go_without_the_session_with_or_without_a_query(self):
        for url in ("http://app:8080/api/v1/session", "http://app:8080/api/v1/session/renewal",
                    "http://app:8080/api/v1/session/renewal?x=1", "https://app:8443/api/v1/account",
                    "http://app/api/v1/account?", "HTTP://other.example:1/api/v1/session#frag",
                    "http://app:8080/api/v1/account?a=1&b=/api"):
            with self.subTest(url=url):
                self.assertFalse(self.with_session(url))

    def test_every_other_url_carries_it(self):
        for url in ("http://app:8080/", "http://app:8080/api/v1/account/export", "http://app:8080/api/v1/sessions",
                    "http://app:8080/api/v1/session/renewalx", "http://app:8080/api/v1/accounts?x=1",
                    "http://app:8080/x/api/v1/account", "http://app:8080/api/v1/campaigns?next=/api/v1/session",
                    "http://app:8080/v3/api-docs/public"):
            with self.subTest(url=url):
                self.assertTrue(self.with_session(url))

    def test_spellings_the_backend_normalises_stay_kept_out(self):
        for url in ("http://app:8080/api/v1/%61ccount", "http://app:8080/api/v1/%61%63%63%6F%75%6E%74",
                    "http://app:8080/api/v1/acc%6Funt", "http://app:8080/api/v1/acc%6funt",
                    "http://app:8080/%61%70%69/v1/account", "http://app:8080/api%2Fv1%2faccount",
                    "http://app:8080/api/v1/account;x", "http://app:8080/api;a/v1;b/account;c=1?x=2",
                    "http://app:8080/api/v1//account", "http://app:8080//api///v1/account",
                    "http://app:8080/api/v1/account/", "http://app:8080/api/v1/account//?x=1",
                    "http://app:8080/api/v1/account/;x", "http://app:8080/api/v1/session/renewal/?x=1",
                    "http://app:8080/api/v1/%73ession/renewal;jsessionid=1"):
            with self.subTest(url=url):
                self.assertFalse(self.with_session(url))
        for url in ("http://app:8080/api/v1/%62ccount", "http://app:8080/api/v1/account/x",
                    "http://app:8080/api/v1/account;x/export", "http://app:8080/api/v1/ACCOUNT",
                    "http://app:8080/api/v1/account%3Bx", "http://app:8080/api/v1/accountx/"):
            with self.subTest(url=url):
                self.assertTrue(self.with_session(url))

    def test_special_characters_are_literal(self):
        paths = ("/a.b", "/c+d", "/e~f;g=h", "/i%2Fj", "/k:l@m,n-o_p")
        for p in paths:
            self.assertFalse(self.with_session(f"http://app{p}", paths))
        self.assertFalse(self.with_session("http://app/a%2Eb", paths))          # an encoded "." is the same path
        self.assertFalse(self.with_session("http://app/c%2bd", paths))
        for url in ("http://app/aXb", "http://app/ccd", "http://app/c+dd"):
            self.assertTrue(self.with_session(url, paths))

    def test_no_paths_means_every_url(self):
        self.assertEqual(keep_out_regex(()), ".*")
        self.assertTrue(self.with_session("http://app:8080/api/v1/session", ()))

    def test_only_constructs_java_reads_alike(self):
        rx = keep_out_regex(self.PATHS + ("/a.b_c",))
        self.assertTrue(rx.startswith("^(?!") and rx.endswith(").*$"))
        self.assertNotIn("(?P", rx)                       # no Python-only named group
        # No escaped ASCII letter or digit (Java reserves unknown letter escapes; a digit is a back-reference).
        self.assertIsNone(re.search(r"\\[A-Za-z0-9]", rx.replace("\\\\", "")))


# ------------------------------------------------------------------ the ZAP hook

def load_hook():
    spec = importlib.util.spec_from_file_location("gmshield_sign_in_hook", stages.SIGN_IN_HOOK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeReplacer:
    def __init__(self, answer="OK"):
        self.rules, self.answer = [], answer

    def add_rule(self, **kw):
        self.rules.append(kw)
        return self.answer


class HookTest(unittest.TestCase):
    ENV = {"GMSHIELD_SIGN_IN_HEADER": "X-Session-Token", "GMSHIELD_SIGN_IN_VALUE": TOKEN,
           "GMSHIELD_SIGN_IN_URL": keep_out_regex(KeepOutRegexTest.PATHS)}

    def started(self, env, answer="OK"):
        zap = types.SimpleNamespace(replacer=FakeReplacer(answer))
        out = io.StringIO()
        with mock.patch.dict("os.environ", env, clear=True), contextlib.redirect_stdout(out):
            load_hook().zap_started(zap, "http://app:8080/v3/api-docs/public")
        return zap.replacer.rules, out.getvalue()

    def test_adds_one_request_header_rule_for_every_url_but_the_kept_out(self):
        rules, printed = self.started(self.ENV)
        self.assertEqual(rules, [{"description": "gmshield-sign-in", "enabled": "true", "matchtype": "REQ_HEADER",
                                  "matchregex": "false", "matchstring": "X-Session-Token", "replacement": TOKEN,
                                  "url": self.ENV["GMSHIELD_SIGN_IN_URL"]}])
        self.assertIn(stages.SIGN_IN_MARKER, printed)
        self.assertNotIn(TOKEN, printed)

    def test_missing_variables_or_a_refused_rule_stop_the_scan(self):
        for key in self.ENV:
            with self.subTest(missing=key), self.assertRaises(RuntimeError) as stopped:
                self.started({k: v for k, v in self.ENV.items() if k != key})
            self.assertNotIn(TOKEN, str(stopped.exception))
        with self.assertRaises(RuntimeError):
            self.started(self.ENV, answer="Does Not Exist")

    def shutdown(self, pages, env=None):
        calls = []

        def messages(start, count):
            calls.append((start, count))
            return pages[len(calls) - 1] if len(calls) <= len(pages) else []

        zap = types.SimpleNamespace(core=types.SimpleNamespace(messages=messages))
        out = io.StringIO()
        with mock.patch.dict("os.environ", self.ENV if env is None else env, clear=True), \
                contextlib.redirect_stdout(out):
            load_hook().zap_pre_shutdown(zap)
        return out.getvalue(), calls

    @staticmethod
    def message(status, header="X-Session-Token"):
        request = f"GET http://app:8080/x HTTP/1.1\r\nhost: app\r\n" + (f"{header}: {TOKEN}\r\n" if header else "")
        return {"requestHeader": request, "responseHeader": f"HTTP/1.1 {status} X\r\n" if status else ""}

    def test_before_shutdown_it_counts_the_answered_signed_in_messages_page_by_page(self):
        first = [self.message(200)] * 499 + [self.message(401)]
        second = [self.message(403), self.message(302), self.message(200, header=None), self.message(None),
                  self.message(500, header="x-session-token")]
        printed, calls = self.shutdown([first, second])
        self.assertIn("GMshield sign-in hook: 501 signed-in answers", printed)
        self.assertEqual(calls, [("1", "500"), ("501", "500")])
        self.assertNotIn(TOKEN, printed)

    def test_status_lines_without_a_reason_phrase_count(self):
        """As ZAP recorded the backend's answers in develop run 20261205-005554-c339f157: no reason phrase after
        the code, and "HTTP/1.0 0" for a request that got no answer."""
        def answer(response):
            return {**self.message(200), "responseHeader": response}
        page = [answer("HTTP/1.1 404\r\nContent-Type: application/json\r\n\r\n"),
                answer("HTTP/1.1 201\r\nContent-Length: 0\r\n\r\n"),
                answer("HTTP/1.1 401\r\nContent-Length: 0\r\n\r\n"),
                answer("HTTP/1.1 403\r\n\r\n"),
                answer("HTTP/1.0 0\r\n\r\n")]
        printed, _ = self.shutdown([page])
        self.assertIn("GMshield sign-in hook: 2 signed-in answers", printed)

    def test_a_count_that_fails_prints_no_count_line(self):
        zap = types.SimpleNamespace(core=types.SimpleNamespace(messages=mock.Mock(side_effect=OSError("down"))))
        out = io.StringIO()
        with mock.patch.dict("os.environ", self.ENV, clear=True), contextlib.redirect_stdout(out):
            load_hook().zap_pre_shutdown(zap)
        self.assertIsNone(stages.SIGN_IN_COUNTED.search(out.getvalue()))

    def test_the_hook_imports_nothing_beyond_the_standard_library(self):
        text = stages.SIGN_IN_HOOK.read_text()
        self.assertEqual(re.findall(r"^\s*(?:import|from)\s+(\S+)", text, re.MULTILINE), ["os"])


# ------------------------------------------------------------------ _zap with a session

class ZapTest(unittest.TestCase):
    def zap(self, contract, session, active=True, marker=True, counted="GMshield sign-in hook: 12 signed-in answers"):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        report = (FIX / "reports" / "zap.json").read_bytes()

        class ZapDocker(FakeDocker):
            def run(self, name, image, args, **kw):
                (kw["mounts"][0][0] / "zap.json").write_bytes(report)
                lines = ([f"{stages.SIGN_IN_MARKER} (X)"] if marker else []) + ([counted] if counted else [])
                (kw["mounts"][0][0] / "zap.log").write_text("".join(f"{x}\n" for x in lines))
                return super().run(name, image, args, **kw)

        run = types.SimpleNamespace(s=settings(tmp), contract=contract, docker=ZapDocker(), src=tmp / "src")
        result = stages._zap(run, "net", "http://app:8080", tmp / "dast", active, session=session)
        [(_, _, args, kw)] = run.docker.calls
        return result, args, kw

    def test_the_session_goes_through_the_hook_and_the_environment_only(self):
        c = contract_from(BACKEND)
        sess = stages.ScanSession("X-Session-Token", TOKEN, keep_out_regex(c.dast_sign_in.keep_out))
        (outcome, _, files, summary), args, kw = self.zap(c, sess)
        self.assertEqual(outcome, "ok")
        self.assertIn("--hook=/zap/hooks/sign_in.py", args)
        self.assertIn((stages.SIGN_IN_HOOK, "/zap/hooks/sign_in.py", "ro"), kw["mounts"])
        self.assertEqual(kw["env"], {"ZAP_AUTH_HEADER": "Authorization", "GMSHIELD_SIGN_IN_HEADER": "X-Session-Token",
                                     "GMSHIELD_SIGN_IN_URL": sess.url})
        self.assertEqual(kw["secret_env"], {"ZAP_AUTH_HEADER_VALUE": AUTH, "GMSHIELD_SIGN_IN_VALUE": TOKEN})
        self.assertNotIn(TOKEN, " ".join(args) + summary)
        self.assertTrue(stages.SIGN_IN_HOOK.is_file())

    def test_a_scan_whose_hook_did_not_run_is_an_error(self):
        sess = stages.ScanSession("X-Session-Token", TOKEN, ".*")
        (outcome, m, files, _), _, _ = self.zap(contract_from(BACKEND), sess, marker=False)
        self.assertEqual(outcome, "error")
        self.assertIn("without its session", m["error"])
        self.assertIn("dast/zap.json", files)

    def test_a_scan_without_the_count_line_is_an_error(self):
        sess = stages.ScanSession("X-Session-Token", TOKEN, ".*")
        (outcome, m, files, _), _, _ = self.zap(contract_from(BACKEND), sess, counted=None)
        self.assertEqual(outcome, "error")
        self.assertEqual(m["error"], "the scan sent no signed-in request that was answered")
        self.assertIn("dast/zap.json", files)

    def test_a_scan_with_no_signed_in_answer_is_an_error(self):
        sess = stages.ScanSession("X-Session-Token", TOKEN, ".*")
        (outcome, m, _, _), _, _ = self.zap(contract_from(BACKEND), sess,
                                            counted="GMshield sign-in hook: 0 signed-in answers")
        self.assertEqual(outcome, "error")
        self.assertEqual(m["error"], "the scan sent no signed-in request that was answered")

    def test_a_passive_scan_never_carries_a_session(self):
        sess = stages.ScanSession("X-Session-Token", TOKEN, ".*")
        (outcome, _, _, _), args, kw = self.zap(contract_from(BACKEND), sess, active=False, marker=False)
        self.assertEqual(outcome, "ok")
        self.assertFalse(any("hook" in a for a in args))
        self.assertNotIn("GMSHIELD_SIGN_IN_VALUE", kw.get("secret_env", {}))
        self.assertEqual(len(kw["mounts"]), 1)


# ------------------------------------------------------------------ the staging session, Docker recorded

class StagingTest(unittest.TestCase):
    """dast_staging with each curl answer chosen by the test (status and JSON body, by container name)."""

    def setUp(self):
        self.reset()
        for p in (mock.patch.object(stages, "sh", self.fake_sh),
                  mock.patch.object(stages, "capture", self.fake_capture),
                  mock.patch.object(stages, "container_logs", lambda name, dest: Path(dest).write_text("log\n")),
                  mock.patch.object(stages, "_zap", self.fake_zap)):
            p.start()
            self.addCleanup(p.stop)

    def reset(self):
        """Fresh state for one case (the patches of setUp read it through self, so they are never stacked)."""
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.cmds = []
        self.zap_calls = []
        self.answers = {
            "sign-in-start": (200, {"attemptToken": "attempt-1", "expiresInSeconds": 600,
                                    "authorizationUrl": "/auth/google/callback?state=state-1&code=stand-in.1.gm%40example.test"}),
            "sign-in-callback": (200, {"outcome": "username_required"}),
            "sign-in-complete": (200, {"sessionToken": TOKEN, "expiresInSeconds": 604800, "renewAfterSeconds": 900}),
            "check-before": (200, {"username": "dast_scan"}),
            "check-signed-out": (401, {"code": "session.unauthenticated"}),
            "check-after": (200, {"username": "dast_scan"}),
        }
        self.requests = {}          # name -> (request body, header file text, its mode, the folder's mode)

    def fake_sh(self, cmd, log=None, timeout=600, env=None, cwd=None):
        self.cmds.append(cmd)
        return 0

    def fake_capture(self, cmd, timeout=120):
        self.cmds.append(cmd)
        return 0, "PONG" if "redis-cli" in cmd else "accepting connections"

    def fake_zap(self, run, net, base, outdir, active, session=None):
        self.zap_calls.append((base, active, session))
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "zap.json").write_text("{}")
        return "ok", {"high": 0, "medium": 0, "low": 2, "scan": "zap-api-scan"}, ["dast/zap.json"], \
            "zap-api-scan: high 0, medium 0, low 2"

    def run_for(self, text=BACKEND):
        test = self

        class Docker(FakeDocker):
            def run(self, name, image, args, **kw):
                self.calls.append((name, image, args, kw))
                if name in test.answers:
                    work = kw["mounts"][0][0]
                    arg = lambda flag: args[args.index(flag) + 1]
                    hdr = work / arg("-H").removeprefix("@/work/") if "-H" in args else None
                    body = work / arg("--data-binary").removeprefix("@/work/") if "--data-binary" in args else None
                    test.requests[name] = (json.loads(body.read_text()) if body else None,
                                           hdr.read_text() if hdr else None,
                                           (hdr.stat().st_mode & 0o777) if hdr else None,
                                           work.stat().st_mode & 0o777)
                    status, answer = test.answers[name]
                    if status:
                        (work / arg("-D").removeprefix("/work/")).write_text(f"HTTP/1.1 {status} X\r\nA: b\r\n\r\n")
                        (work / arg("-o").removeprefix("/work/")).write_text(json.dumps(answer))
                    return 0 if status else 7
                return 0

        s = settings(self.tmp / "home")
        d = self.tmp / "artifacts"
        d.mkdir(exist_ok=True)
        work = self.tmp / "work"
        work.mkdir(exist_ok=True)
        return types.SimpleNamespace(
            s=s, contract=contract_from(text, "FROM a AS test\nFROM b\n", repo="GMshield-api"), id=RUN_ID, sha=SHA,
            dir=d, work=work, src=self.tmp / "src", docker=Docker(), local_image=f"gmshield-ci/api:{SHA}",
            image_built=True, repo=types.SimpleNamespace(url="file:///x"), log=lambda m: None, lock=threading.Lock(),
            records=[], titles={})

    def names(self, run):
        return [c[0] for c in run.docker.calls if c[0] != "probe" and not c[0].startswith("staging-")]

    def artifacts_text(self, run):
        return "".join(f.read_text(errors="replace") for f in run.dir.rglob("*") if f.is_file())

    def assert_no_token_outside_work(self, run, outcome):
        _, m, _, detail = outcome
        self.assertNotIn(TOKEN, json.dumps(m) + detail + self.artifacts_text(run))
        for name, _, args, _ in run.docker.calls:
            self.assertNotIn(TOKEN, " ".join(args), name)
        self.assertFalse(any(TOKEN in " ".join(c) for c in self.cmds))

    def test_backend_signs_in_and_scans_with_the_session(self):
        run = self.run_for()
        result = stages.dast_staging(run)
        outcome, m, files, detail = result
        self.assertEqual(outcome, "ok", detail)
        self.assertEqual(self.names(run), ["sign-in-start", "sign-in-callback", "sign-in-complete", "check-before",
                                           "check-signed-out", "check-after"])
        [(base, active, sess)] = self.zap_calls
        self.assertEqual((base, active, sess.header, sess.value), ("http://app:8080", True, "X-Session-Token", TOKEN))
        self.assertEqual(sess.url, keep_out_regex(("/api/v1/session", "/api/v1/session/renewal", "/api/v1/account")))
        self.assertTrue(m["signed_in"])
        self.assertIn("signed in", detail)
        self.assert_no_token_outside_work(run, result)

    def test_the_stand_in_calls_follow_the_sign_in_and_carry_the_auth_header(self):
        run = self.run_for()
        stages.dast_staging(run)
        calls = {c[0]: c for c in run.docker.calls}
        self.assertEqual(calls["sign-in-start"][2][-1], "http://app:8080/api/v1/sign-in/google")
        self.assertEqual(calls["sign-in-callback"][2][-1], "http://app:8080/api/v1/sign-in/google/callback")
        self.assertEqual(calls["sign-in-complete"][2][-1], "http://app:8080/api/v1/sign-in/complete")
        self.assertEqual(calls["check-before"][2][-1], "http://app:8080/api/v1/account")
        for name in ("sign-in-start", "sign-in-callback", "sign-in-complete", "check-before"):
            self.assertEqual(calls[name][3]["network"], f"gmshield-ci-{RUN_ID}")
            self.assertNotIn("-L", calls[name][2])                      # redirects are never followed
            self.assertIn(f"Authorization: {AUTH}", self.requests[name][1])
            self.assertEqual(self.requests[name][2], 0o600)
            self.assertNotIn(AUTH, " ".join(calls[name][2]))
        self.assertEqual(self.requests["sign-in-callback"][0],
                         {"attemptToken": "attempt-1", "state": "state-1", "code": "stand-in.dast.dast-scan@example.test"})
        self.assertEqual(self.requests["sign-in-complete"][0],
                         {"attemptToken": "attempt-1", "termsAccepted": True, "username": "dast_scan",
                          "language": "pt-BR"})
        self.assertIn(f"X-Session-Token: {TOKEN}", self.requests["check-before"][1])
        self.assertNotIn("X-Session-Token", self.requests["sign-in-start"][1])
        # The answers holding the token stay in the run's owner-only work folder, removed when the stage ends.
        self.assertEqual({r[3] for r in self.requests.values()}, {0o700})
        self.assertEqual(self.requests["check-signed-out"][1], f"Authorization: {AUTH}\n")
        self.assertFalse((run.work / "dast-sign-in").exists())

    def test_a_callback_already_signed_in_uses_its_session(self):
        self.answers["sign-in-callback"] = (200, {"outcome": "signed_in", "session": {"sessionToken": TOKEN}})
        run = self.run_for()
        outcome, m, _, detail = stages.dast_staging(run)
        self.assertEqual(outcome, "ok", detail)
        self.assertNotIn("sign-in-complete", self.names(run))
        self.assertEqual(self.zap_calls[0][2].value, TOKEN)

    def test_a_refused_sign_in_runs_no_scan(self):
        cases = (("sign-in-start", (401, {"code": "service.unauthenticated"}),
                  "POST /api/v1/sign-in/google answered 401 (service.unauthenticated)"),
                 ("sign-in-start", (0, None), "POST /api/v1/sign-in/google did not answer"),
                 ("sign-in-start", (200, {"attemptToken": "a"}), "no attempt or state"),
                 ("sign-in-callback", (400, {"code": "request.invalid"}), "callback answered 400 (request.invalid)"),
                 ("sign-in-callback", (400, {"code": TOKEN + " x"}), "callback answered 400"),
                 ("sign-in-complete", (409, {"code": "request.username_taken"}),
                  "complete answered 409 (request.username_taken), after the callback's outcome 'username_required'"),
                 ("sign-in-complete", (200, {"expiresInSeconds": 1}), "no session token"),
                 ("sign-in-complete", (200, {"sessionToken": "bad token\nX: 1"}), "no session token"))
        for name, answer, why in cases:
            with self.subTest(name=name, why=why):
                self.reset()
                self.answers[name] = answer
                run = self.run_for()
                result = stages.dast_staging(run)
                outcome, m, files, detail = result
                self.assertEqual(outcome, "error")
                self.assertIn("could not sign in", m["error"])
                self.assertIn(why, m["error"])
                self.assertEqual(self.zap_calls, [])
                self.assertNotIn("check-before", self.names(run))
                self.assert_no_token_outside_work(run, result)
                self.assertFalse((run.work / "dast-sign-in").exists())

    def test_a_failed_check_before_runs_no_scan(self):
        for status in (401, 307, 0):
            with self.subTest(status=status):
                self.reset()
                self.answers["check-before"] = (status, {"code": "session.unauthenticated"} if status else None)
                run = self.run_for()
                result = stages.dast_staging(run)
                outcome, m, _, _ = result
                self.assertEqual(outcome, "error")
                self.assertIn("could not sign in: GET /api/v1/account", m["error"])
                self.assertEqual(self.zap_calls, [])
                self.assert_no_token_outside_work(run, result)

    def test_a_check_path_open_without_the_session_runs_no_scan(self):
        self.answers["check-signed-out"] = (200, {"username": "someone"})
        run = self.run_for()
        outcome, m, _, _ = stages.dast_staging(run)
        self.assertEqual(outcome, "error")
        self.assertIn("check_path answers 200 without the session", m["error"])
        self.assertEqual(self.zap_calls, [])
        self.assertNotIn("X-Session-Token", self.requests["check-signed-out"][1])

    def test_a_session_lost_during_the_scan_is_an_error_with_the_reports_kept(self):
        self.answers["check-after"] = (401, {"code": "session.unauthenticated"})
        run = self.run_for()
        result = stages.dast_staging(run)
        outcome, m, files, detail = result
        self.assertEqual(outcome, "error")
        self.assertIn("the scan lost its session", m["error"])
        self.assertIn("answered 401", m["error"])
        self.assertFalse(m["signed_in"])
        self.assertEqual((m["high"], m["low"]), (0, 2))
        self.assertIn("dast/zap.json", files)
        self.assertTrue((run.dir / "dast" / "zap.json").is_file())
        self.assert_no_token_outside_work(run, result)

    def test_the_frontend_sends_its_fixed_header(self):
        run = self.run_for(FRONTEND)
        outcome, m, _, detail = stages.dast_staging(run)
        self.assertEqual(outcome, "ok", detail)
        self.assertEqual(self.names(run), ["check-before", "check-signed-out", "check-after"])
        calls = {c[0]: c for c in run.docker.calls}
        self.assertEqual(calls["check-before"][2][-1], "http://app:3000/account")
        self.assertEqual(self.requests["check-before"][1], f"Cookie: {COOKIE}\n")
        [(_, _, sess)] = self.zap_calls
        self.assertEqual((sess.header, sess.value, sess.url), ("Cookie", COOKIE, ".*"))
        self.assertTrue(m["signed_in"])
        self.assertNotIn(COOKIE, detail + json.dumps(m) + self.artifacts_text(run))
        self.assertFalse(any(COOKIE in " ".join(c[2]) for c in run.docker.calls))

    def test_without_the_table_the_scan_runs_as_before(self):
        run = self.run_for(NO_TABLE)
        outcome, m, _, detail = stages.dast_staging(run)
        self.assertEqual(outcome, "ok", detail)
        self.assertEqual(self.names(run), [])
        self.assertEqual(self.zap_calls, [("http://app:8080", True, None)])
        self.assertNotIn("signed_in", m)
        self.assertNotIn("signed in", detail)


class ProductionTest(unittest.TestCase):
    def test_the_production_scan_stays_passive_and_signed_out(self):
        seen = []
        c = contract_from(BACKEND)
        run = types.SimpleNamespace(contract=c, deployed=True, s=settings(), prod_name="gmshield-backend",
                                    dir=Path("/nonexistent"))
        with mock.patch.object(stages, "_zap", lambda *a, **kw: seen.append((a, kw)) or ("ok", {}, [], "")):
            stages.dast_production(run)
        [(args, kw)] = seen
        self.assertEqual(args[1:], ("gmshield-app", "http://gmshield-backend:8080", Path("/nonexistent/dast-post-deploy")))
        self.assertEqual(kw, {"active": False})


if __name__ == "__main__":
    unittest.main()
