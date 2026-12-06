"""Approval of main (security report F18): a commit of main runs on this server only once Dalton has approved it
with an SSH-signed tag, made on his own machine (deploy/approve.sh) with a key that never goes to GitHub.

The tag is annotated, named approved/<full sha>, points at that commit, and is signed with an SSH key listed in
~/gmshield-ci/allowed_signers (GMSHIELD_HOME), a file kept on the server only. The check reads the runner's
mirror of the repository, with the signers file passed on git's command line: no git configuration changes.

Without the signers file the check is not enforced (the roll-out), and says so; once the file exists nothing
switches it off."""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import gitops

PREFIX = "approved/"
SIGNERS = "allowed_signers"
SSH_SIGNATURE = "-----BEGIN SSH SIGNATURE-----"
VERIFY_SECONDS = 60
# No other kind of signature is ever accepted: an OpenPGP one (GitHub's web-flow signs with GPG) or an X.509 one
# would be verified by programs that always fail. The signers file is the only one SSH signatures are checked against.
_ONLY_SSH = ("-c", "gpg.openpgp.program=false", "-c", "gpg.program=false", "-c", "gpg.x509.program=false")

APPROVED, NOT_ENFORCED, MISSING, INVALID = "approved", "not enforced", "missing", "invalid"
UNCHECKED, NOT_DESCENDANT = "could not be checked", "not a descendant"
# state/approval.json: {"signers_seen": true once the runner has seen allowed_signers (never unset),
# "approved": {repo: the last sha whose run passed the check with a valid tag}}. Its own file: state.json holds
# repositories only.
STATE = "approval.json"


@dataclass
class Verdict:
    state: str          # approved | not enforced | missing | invalid
    detail: str         # one line, for the stage and the note: never key material

    @property
    def passes(self) -> bool:
        return self.state in (APPROVED, NOT_ENFORCED)


def signers_file(home: Path) -> Path:
    return home / SIGNERS


def tag_name(sha: str) -> str:
    return PREFIX + sha


def command(repo: str) -> str:
    """What Dalton runs on his own machine to approve the head of main."""
    return f"bash ~/agentic-RPG/GMshield-pipeline/deploy/approve.sh {repo}"


def load(state_dir: Path) -> dict:
    try:
        data = json.loads((state_dir / STATE).read_text())
    except (FileNotFoundError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save(state_dir: Path, data: dict) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    tmp = state_dir / (STATE + ".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    tmp.replace(state_dir / STATE)


def record_approved(state_dir: Path, repo: str, sha: str) -> None:
    data = load(state_dir)
    data.setdefault("approved", {})[repo] = sha
    save(state_dir, data)


def _git(mirror: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(mirror), *args], capture_output=True, text=True, errors="replace",
                          timeout=VERIFY_SECONDS, stdin=subprocess.DEVNULL)


def verdict(home: Path, state_dir: Path, repo: str, mirror: Path, sha: str) -> Verdict:
    """The check of a run of main, with what the runner remembers: once allowed_signers has been seen it stays
    enforced, and an approved commit must be the last approved one or a descendant of it (no replay of an old
    approved commit by moving main back). Never raises: anything that cannot run or does not end is a refusal."""
    try:
        data = load(state_dir)
        if os.path.lexists(signers_file(home)) and not data.get("signers_seen"):
            data["signers_seen"] = True                  # one way: nothing ever sets it back
            save(state_dir, data)
        v = _check(home, mirror, sha, bool(data.get("signers_seen")))
        last = (data.get("approved") or {}).get(repo)
        if v.state == APPROVED and last and last != sha and not gitops.is_ancestor(mirror, last, sha):
            return Verdict(NOT_DESCENDANT, f"{sha[:12]} is not a descendant of the last approved commit "
                                           f"{str(last)[:12]}: an older commit cannot be run again")
        return v
    except (OSError, ValueError, subprocess.SubprocessError, gitops.GitError) as e:
        return Verdict(UNCHECKED, f"the tag {tag_name(sha)} could not be checked: {type(e).__name__}")


def check(home: Path, mirror: Path, sha: str, signers_seen: bool = False) -> Verdict:
    """The tag alone. Never raises (see verdict)."""
    try:
        return _check(home, mirror, sha, signers_seen)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        return Verdict(UNCHECKED, f"the tag {tag_name(sha)} could not be checked: {type(e).__name__}")


def _check(home: Path, mirror: Path, sha: str, signers_seen: bool) -> Verdict:
    signers = signers_file(home)
    if not os.path.lexists(signers):
        if signers_seen:
            return Verdict(INVALID, f"{SIGNERS} was here and is gone ({signers}): no signature can be accepted")
        return Verdict(NOT_ENFORCED, f"not enforced: no {SIGNERS} ({signers})")
    if not signers.is_file() or not os.access(signers, os.R_OK):
        return Verdict(INVALID, f"{signers} exists but cannot be read as a file: no signature can be accepted")
    st = signers.stat()
    if st.st_mode & 0o022 or st.st_uid != os.getuid():
        return Verdict(INVALID, f"{signers} can be written by group or others, or is not the runner's own: "
                                f"no signature can be accepted (chmod 600, owned by the runner's user)")
    name = tag_name(sha)
    ref = f"refs/tags/{name}"
    kind = _git(mirror, "cat-file", "-t", ref)
    if kind.returncode != 0:
        return Verdict(MISSING, f"no tag {name}")
    if kind.stdout.strip() != "tag":
        return Verdict(INVALID, f"{name} is a lightweight tag: it carries no signature")
    raw = _git(mirror, "cat-file", "tag", ref)
    if raw.returncode != 0:
        return Verdict(INVALID, f"{name} cannot be read")
    head, _, body = raw.stdout.partition("\n\n")
    fields = dict(line.split(" ", 1) for line in head.splitlines() if " " in line)
    if fields.get("object") != sha or fields.get("type") != "commit":
        return Verdict(INVALID, f"{name} points at {fields.get('type', '?')} {fields.get('object', '?')[:12]}, "
                                f"not at commit {sha[:12]}")
    if fields.get("tag") != name:
        return Verdict(INVALID, f"{name} was made as a tag named {fields.get('tag', '?')!r}")
    if SSH_SIGNATURE not in body:
        return Verdict(INVALID, f"{name} has no SSH signature")
    out = _git(mirror, *_ONLY_SSH, "-c", f"gpg.ssh.allowedSignersFile={signers.resolve()}", "verify-tag", ref)
    said = [line.strip() for line in (out.stderr + out.stdout).splitlines() if line.strip()]
    if out.returncode != 0:
        why = next((line for line in said if "signature" in line.lower() or "principal" in line.lower()),
                   said[0] if said else f"exit {out.returncode}")
        return Verdict(INVALID, f"the signature of {name} is not accepted by {SIGNERS}: {why[:200]}")
    good = next((line for line in said if line.startswith("Good")), "good signature")
    return Verdict(APPROVED, f"{name}: {good[:200]}")
