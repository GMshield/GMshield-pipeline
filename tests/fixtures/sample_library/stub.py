"""A fake backend for `gmshield_ci sample-library` (Story 10.4): the session renewal and the administrator route, on
127.0.0.1. It checks the bearer credential and the session token as the backend does, refuses a session that is not an
administrator's with 404, a body that is not a PDF with 400, and answers "already set up" for a file it has seen."""
from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Backend:
    def __init__(self, credential: str = "cred-SECRET", token: str = "tok-0", administrator: bool = True,
                 renewal_refused: bool = False):
        self.credential, self.token = credential, token
        self.administrator = administrator
        self.renewal_refused = renewal_refused
        self.renewals = 0
        self.files: dict[str, str] = {}
        self.requests: list[dict] = []
        self.base = ""
        self._server: ThreadingHTTPServer | None = None

    def __enter__(self):
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.base = f"http://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        assert self._server is not None
        self._server.shutdown()
        self._server.server_close()

    def _handler(self):
        backend = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def problem(self, status: int, code: str) -> None:
                self.reply(status, {"status": status, "code": code})

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                backend.requests.append({"path": self.path, "contentType": self.headers.get("Content-Type"),
                                         "bytes": len(body), "session": self.headers.get("X-Session-Token")})
                if self.headers.get("Authorization") != f"Bearer {backend.credential}":
                    return self.problem(401, "request.unauthenticated")
                if self.headers.get("X-Session-Token") != backend.token:
                    return self.problem(401, "session.required")
                if self.path == "/api/v1/session/renewal":
                    if backend.renewal_refused:
                        return self.problem(409, "session.renewal_conflict")
                    backend.renewals += 1
                    backend.token = f"tok-{backend.renewals}"
                    return self.reply(200, {"sessionToken": backend.token, "renewAfterSeconds": 900})
                if self.path != "/api/v1/administration/sample-library":
                    return self.problem(404, "request.not_found")
                if not backend.administrator:
                    return self.problem(404, "request.not_found")
                if self.headers.get("Content-Type") != "application/pdf" or not body.startswith(b"%PDF-"):
                    return self.problem(400, "request.invalid")
                digest = hashlib.sha256(body).hexdigest()
                created = digest not in backend.files
                backend.files.setdefault(digest, f"0195a3c0-0000-7000-8000-{len(backend.files) + 1:012d}")
                return self.reply(200, {"systemId": "0195a3c0-0000-7000-8000-0000000000f1",
                                        "materialId": backend.files[digest],
                                        "versionId": "0195a3c0-0000-7000-8000-0000000000f2",
                                        "state": "waiting" if created else "ready", "created": created})

        return Handler
