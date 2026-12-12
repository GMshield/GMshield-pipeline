"""The sample library's setup (Story 10.4): the D&D SRD 5.2.1 PDF handed to the backend's administrator route.

Run on roberto-server, in ~/gmshield-ci/runner, with an administrator's session:

    python3 -m gmshield_ci sample-library --file ~/SRD_CC_v5.2.1.pdf

The backend (POST /api/v1/administration/sample-library) creates the reserved account and its system when missing,
takes the file in as that account's upload, and accepts it and approves its proposals once it reaches review; the
same file again stores nothing new ("already set up"). The file is never downloaded here: docs/product-tests.md names
the official URL. The backend's address and the frontend's service credential come from `docker inspect`, as `sm2`
resolves them (`sm2.resolve_target`), and the session as `sm2` keeps it (`sm2.Session`: renewed first, the file
rewritten with mode 600). Standard output carries ids, a state and the file's size only; never the credential, the
token or the file's content.

Exit status 0 when the backend took the file (or had it already), 1 when it refused it, 2 when the run cannot start
(no file, not a PDF, too big, no session, no target, the session refused).
"""
from __future__ import annotations

from pathlib import Path

from . import sm2

ROUTE = "/api/v1/administration/sample-library"
# The backend takes one upload part at most (90 MiB).
MAX_BYTES = 90 * 1024 * 1024
PDF_MAGIC = b"%PDF-"
EXIT_DONE, EXIT_REFUSED, EXIT_STOPPED = 0, 1, 2
# The official page of the SRD 5.2.1 (CC-BY-4.0); docs/product-tests.md says where to download it from.
SRD_URL = "https://www.dndbeyond.com/srd"


def read_pdf(path: Path) -> bytes:
    """The file's bytes; `sm2.Refused` when it is missing, empty, not a PDF or over `MAX_BYTES`."""
    if not path.is_file():
        raise sm2.Refused(f"no file at {path} (download the SRD 5.2.1 PDF from {SRD_URL} first)")
    size = path.stat().st_size
    if size == 0 or size > MAX_BYTES:
        raise sm2.Refused(f"{path} has {size} bytes: the backend takes 1 to {MAX_BYTES}")
    data = path.read_bytes()
    if not data.startswith(PDF_MAGIC):
        raise sm2.Refused(f"{path} is not a PDF")
    return data


def run(file: Path, session_file: Path, *, target: sm2.Target | None = None,
        backend_container: str = "gmshield-backend", network: str = "gmshield-app") -> int:
    try:
        data = read_pdf(file)
        session = sm2.Session(session_file)
        target = target or sm2.resolve_target(backend_container, network)
    except (sm2.Refused, OSError) as e:
        sm2.say(f"sample-library: cannot start: {e}")
        return EXIT_STOPPED
    api = sm2.Api(target, session)
    try:
        api.renew_if_due(force=True)
        r = api.checked(api.call("POST", ROUTE, body=data, timeout=600,
                                 headers={"Content-Type": "application/pdf"}))
    except sm2.SessionStopped as e:
        sm2.say(f"sample-library: cannot start: {e}")
        return EXIT_STOPPED
    if r.status == 404:
        sm2.say("sample-library: refused: the session is not an administrator's (request.not_found)")
        return EXIT_REFUSED
    if r.status != 200:
        sm2.say(f"sample-library: refused: {r.code}")
        return EXIT_REFUSED
    g = r.json()
    what = "taken in" if g.get("created") else "already set up"
    sm2.say(f"sample-library: {what}: system {g.get('systemId')}, material {g.get('materialId')}, "
            f"version {g.get('versionId')}, state {g.get('state')}, {len(data)} bytes")
    if g.get("created"):
        sm2.say("sample-library: ingestion runs now; the backend accepts the file and approves its proposals when it "
                "reaches review. Run the command again to check: it answers the state without taking the file twice.")
    return EXIT_DONE
