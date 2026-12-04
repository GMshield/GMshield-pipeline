"""The sample library's setup command (Story 10.4) against a fake backend (tests/fixtures/sample_library/stub.py):
the file taken in, the same file again answered "already set up", a session that is not an administrator's, a file
that is not a PDF or too big, no session, a refused renewal; the session file rewritten after the renewal; neither the
credential nor the token nor the file's content on standard output. Run: python3 -m unittest tests.test_sample_library -v
"""
import contextlib
import importlib.util
import io
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gmshield_ci import __main__ as cli
from gmshield_ci import sample_library, sm2

STUB_PATH = Path(__file__).resolve().parent / "fixtures" / "sample_library" / "stub.py"
_spec = importlib.util.spec_from_file_location("sample_library_stub", STUB_PATH)
stub = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stub)

PDF = b"%PDF-1.7\n% CONTENT-SECRET\n%%EOF\n"


class SampleLibraryTest(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pdf = self.tmp / "SRD_CC_v5.2.1.pdf"
        self.pdf.write_bytes(PDF)
        self.session = self.tmp / "admin-session"

    def run_with(self, backend, file: Path | None = None) -> tuple[int, str]:
        if not self.session.exists():
            self.session.write_text(backend.token + "\n")
            self.session.chmod(0o600)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = sample_library.run(file or self.pdf, self.session,
                                      target=sm2.Target(backend.base, backend.credential))
        text = out.getvalue()
        for secret in ("cred-SECRET", "CONTENT-SECRET", "tok-"):
            self.assertNotIn(secret, text)
        return code, text

    def test_the_file_is_taken_in_once_then_answered_already_set_up(self):
        with stub.Backend() as backend:
            code, text = self.run_with(backend)
            again, text_again = self.run_with(backend)

        self.assertEqual(code, sample_library.EXIT_DONE)
        self.assertIn("taken in", text)
        self.assertIn("state waiting", text)
        self.assertIn(f"{len(PDF)} bytes", text)
        self.assertEqual(again, sample_library.EXIT_DONE)
        self.assertIn("already set up", text_again)
        self.assertIn("state ready", text_again)
        self.assertEqual(len(backend.files), 1)
        posted = [r for r in backend.requests if r["path"] == sample_library.ROUTE]
        self.assertEqual([r["contentType"] for r in posted], ["application/pdf"] * 2)
        self.assertEqual([r["bytes"] for r in posted], [len(PDF)] * 2)
        # Renewed first, each time, and the new token written back with mode 600.
        self.assertEqual(backend.renewals, 2)
        self.assertEqual(self.session.read_text().strip(), backend.token)
        self.assertEqual(stat.S_IMODE(self.session.stat().st_mode), 0o600)

    def test_a_session_that_is_not_an_administrators_is_refused(self):
        with stub.Backend(administrator=False) as backend:
            code, text = self.run_with(backend)

        self.assertEqual(code, sample_library.EXIT_REFUSED)
        self.assertIn("not an administrator", text)
        self.assertEqual(backend.files, {})

    def test_a_file_that_is_not_a_pdf_missing_or_too_big_never_reaches_the_backend(self):
        text_file = self.tmp / "notes.txt"
        text_file.write_bytes(b"just text")
        empty = self.tmp / "empty.pdf"
        empty.write_bytes(b"")
        with stub.Backend() as backend:
            for file in (text_file, empty, self.tmp / "missing.pdf"):
                code, text = self.run_with(backend, file)
                self.assertEqual(code, sample_library.EXIT_STOPPED, file)
                self.assertIn("cannot start", text)
            with mock.patch.object(sample_library, "MAX_BYTES", len(PDF) - 1):
                code, text = self.run_with(backend)
                self.assertEqual(code, sample_library.EXIT_STOPPED)
        self.assertEqual(backend.requests, [])

    def test_no_session_or_a_refused_renewal_stops_before_the_file_is_sent(self):
        with stub.Backend(renewal_refused=True) as backend:
            code, text = self.run_with(backend)
            self.assertEqual(code, sample_library.EXIT_STOPPED)
            self.assertIn("renewal refused", text)
            self.session.write_text("")
            code, text = self.run_with(backend)
            self.assertEqual(code, sample_library.EXIT_STOPPED)
            self.assertIn("no session token", text)
        self.assertEqual([r["path"] for r in backend.requests], ["/api/v1/session/renewal"])

    def test_the_command_line_names_the_file_and_the_session(self):
        with mock.patch.object(sample_library, "run", return_value=0) as run:
            code = cli.main(["sample-library", "--file", str(self.pdf), "--session-file", str(self.session),
                             "--backend-container", "gm27-backend", "--network", "gm27-app"])

        self.assertEqual(code, 0)
        run.assert_called_once_with(self.pdf, self.session, backend_container="gm27-backend", network="gm27-app")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main(["sample-library"])


if __name__ == "__main__":
    unittest.main()
