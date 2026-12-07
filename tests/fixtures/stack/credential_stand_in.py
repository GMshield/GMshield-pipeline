"""A stand-in for the backend's check of the two service credentials, for tests/stack_trial.sh.

Like the backend, it holds the values of the env file it was created with: 200 on /api/v1/version with the
frontend's credential as `Authorization: Bearer`, 200 on /internal/v1/version with the worker's, 401 without, and
200 on /actuator/health. Like the production backend since L9 part B, it serves HTTPS only, on 8443, TLS 1.3, with
the backend's leaf mounted at /run/gmshield/certs (the trial's throwaway authority): nothing listens on 8080.
"""
import hmac
import http.server
import os
import ssl

PATHS = {"/api/v1/version": "GMSHIELD_FRONTEND_CREDENTIAL", "/internal/v1/version": "GMSHIELD_WORKER_CREDENTIAL"}
CERTS = "/run/gmshield/certs"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/actuator/health":
            ok = True
        else:
            want = os.environ.get(PATHS.get(self.path, ""), "")
            sent = self.headers.get("Authorization", "")
            ok = bool(want) and hmac.compare_digest(sent.encode(), f"Bearer {want}".encode())
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):       # nothing of a request is ever written down
        pass


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer(("", 8443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(f"{CERTS}/tls.crt", f"{CERTS}/tls.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
