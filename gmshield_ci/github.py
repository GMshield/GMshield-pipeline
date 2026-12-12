"""Optional GitHub reporting: commit statuses and releases.

Active only when a token exists at ~/.config/gmshield/github_token (or GMSHIELD_GITHUB_TOKEN).
Fine-grained token, GMshield repos only: Commit statuses (read/write) and Contents (read/write); the sync
pull request after a release also needs Pull requests (read/write), and without it only the sync branch is made.
Polling never needs it: the repos are public. Errors here never fail a pipeline run.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path

TOKEN_FILE = Path.home() / ".config" / "gmshield" / "github_token"


def _token() -> str | None:
    tok = os.environ.get("GMSHIELD_GITHUB_TOKEN")
    if not tok and TOKEN_FILE.is_file():
        tok = TOKEN_FILE.read_text().strip()
    return tok or None


def _api(method: str, path: str, body: dict) -> tuple[int, dict]:
    tok = _token()
    if not tok:
        return 0, {}
    req = urllib.request.Request(
        f"https://api.github.com{path}", method=method, data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "gmshield-ci"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception:
        return -1, {}


def status(org: str, repo: str, sha: str, state: str, context: str, description: str) -> None:
    _api("POST", f"/repos/{org}/{repo}/statuses/{sha}",
         {"state": state, "context": context, "description": description[:140]})


def create_release(org: str, repo: str, tag: str, sha: str, title: str) -> str:
    if not _token():
        return "skipped (no token)"
    code, _ = _api("POST", f"/repos/{org}/{repo}/releases",
                   {"tag_name": tag, "target_commitish": sha, "name": f"{tag} {title}"[:120],
                    "body": f"Released by the GMshield pipeline on roberto-server.\n\nCommit: {sha}",
                    "make_latest": "true"})
    return "created" if code == 201 else f"failed (HTTP {code})"


def open_sync(org: str, repo: str, sha: str, label: str) -> tuple[bool, str]:
    """After a release: a branch `sync/main-<sha8>` at main's head and a pull request from it into develop, so
    develop gets main's merge commit (and a hotfix's change). Returns (the pull request is open, what happened);
    never raises, and a failure here never fails a run."""
    if not _token():
        return False, "skipped (no token)"
    branch = f"sync/main-{sha[:8]}"
    code, body = _api("POST", f"/repos/{org}/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha})
    if code not in (201, 422):                # 422: the branch is already there (a run repeated by hand)
        return False, f"branch {branch} not created (HTTP {code})"
    code, body = _api("POST", f"/repos/{org}/{repo}/pulls",
                      {"title": f"Sync main into develop ({label})", "head": branch, "base": "develop",
                       "body": "Opened by the GMshield pipeline on roberto-server after a release.\n\n"
                               f"`main` is at `{sha}`, which `develop` does not have yet. Merge this pull request so "
                               "the next pull request from `develop` into `main` is up to date; after a hotfix, "
                               "this is also what brings the fix to `develop`, where the full pipeline runs on it."})
    if code == 201:
        return True, f"pull request {body.get('html_url') or branch} opened"
    if code == 422:                           # one is already open for this branch, or develop has the commits
        return False, f"branch {branch} is there; no pull request opened (HTTP 422: one exists, or nothing to merge)"
    if code in (403, 404):
        return False, (f"branch {branch} pushed, but the pull request was refused (HTTP {code}): give the pipeline's "
                       "token the permission Pull requests (read and write), or open it by hand on GitHub")
    return False, f"branch {branch} pushed, but the pull request was not opened (HTTP {code})"
