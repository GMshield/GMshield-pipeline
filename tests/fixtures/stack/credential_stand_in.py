"""A stand-in for the backend's check of the two service credentials, for tests/stack_trial.sh.

Like the backend, it holds the values of the env file it was created with: 200 on /api/v1/version with the
frontend's credential as `Authorization: Bearer`, 200 on /internal/v1/version with the worker's, 401 without.
"""
import hmac
import http.server
import os

PATHS = {"/api/v1/version": "GMSHIELD_FRONTEND_CREDENTIAL", "/internal/v1/version": "GMSHIELD_WORKER_CREDENTIAL"}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        want = os.environ.get(PATHS.get(self.path, ""), "")
        sent = self.headers.get("Authorization", "")
        ok = bool(want) and hmac.compare_digest(sent.encode(), f"Bearer {want}".encode())
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):       # nothing of a request is ever written down
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("", 8080), Handler).serve_forever()
