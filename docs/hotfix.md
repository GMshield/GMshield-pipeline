# Hotfix and sync

An urgent fix can reach `main` without passing `develop`: a `hotfix/*` branch cut from `main` gets a shorter set of checks, and its pass allows the pull request into `main`. After every release the pipeline opens the pull request that brings `main` back into `develop`, where the full pipeline then runs on the fix.

## When to use it

Use a hotfix for a change that cannot wait for a `develop` run: a fix for something broken in production, or a change with no behaviour (documentation, a comment). Everything else takes the usual path through `develop`, because the hotfix skips most of the gates before the deploy.

## Steps

1. Cut the branch from `main` and name it `hotfix/<something>`:
   `git fetch origin && git switch -c hotfix/login-error origin/main`
2. Commit the fix and push the branch. Open the pull request with base **`main`**.
3. At its next poll the server runs the hotfix checks on the branch's head and posts the result on the commit, under the status `gmshield-ci/develop` (the one GitHub requires for a merge into `main`), with the text "HOTFIX checks (reduced)".
4. When it is green, merge the pull request. The `main` run that follows is the usual one: promotion check, image rebuilt and scanned, deploy with its health check, passive DAST, rollback on failure, release.
5. The release opens a pull request `sync/main-<sha8>` into `develop` (below). Merge it: `develop` now holds the fix, and its full run checks it with every gate.

If `main` moves while the hotfix is open, GitHub asks for the branch to be updated; merge `main` into it (the "Update branch" button) and the new head is checked again.

## What a hotfix run checks

| Stage | In a hotfix run |
|---|---|
| Hotfix base | The branch must hold `main`'s head. A branch cut from `develop`, or behind `main`, fails here and nothing else runs |
| Unit tests | Yes |
| Secret scan (Gitleaks) | Yes, on the commits `main` does not have |
| SAST (Semgrep) | Yes |
| SCA, SBOM and IaC (Trivy) | Yes |
| SonarQube | No |
| Staging image, integration tests | No (the `main` run builds and scans the production image) |
| DAST, active | No |
| NFR-1 at rest | No |
| End-to-end test, SM-1 leak test | No |

The same gates of `gates.toml` judge the stages that run. A pass records the code's git tree as promotable, exactly as a `develop` pass does, so the promotion check of the `main` run accepts the merge; the run's summary says "same code passed the hotfix checks (hotfix/<name>)".

**What this costs.** Code merged this way reaches production without SonarQube's gate, the active scan, the at-rest check, the browser test and the leak test. They run only afterwards, on `develop`, once the sync pull request is merged: a finding there means production already has the problem, and the fix is another change. Merge the sync right after the release, and read the `develop` run that follows.

## Which branches the server builds

`develop`, `main`, and branches of the GMshield repositories whose name starts with `hotfix/`. Pull requests and forks are still never built: a `hotfix/*` branch can be pushed only by someone with write access to the repository, the same people who can merge into `develop`.

A hotfix branch is run when its head is new and `main` does not hold it yet, so a branch just created at `main`, or one already merged, is not run. A repository's hotfix branches are checked before its `develop` and `main`, at most `max_hotfix_branches` (5, `tools.toml`) in one poll. Delete the branch after the merge.

Results are in `~/gmshield-ci/artifacts/<repo>/hotfix/<run>/` (`latest` links to the newest), and `python3 -m gmshield_ci status` adds a `hotfix` line for a repository that has had one. To run a hotfix branch again by hand: `python3 -m gmshield_ci run backend hotfix/login-error`.

To turn the flow off, set `hotfix_prefix = ""` in `repos.toml`.

## The sync pull request

After each release (a passed `main` run), when `develop` does not hold `main`'s head, the pipeline:

1. creates the branch `sync/main-<sha8>` at `main`'s head;
2. opens a pull request from it into `develop`, titled "Sync main into develop (<release tag>)".

A release from `develop` needs it because the merge into `main` adds a merge commit `develop` lacks, which would leave the next `develop` → `main` pull request out of date; a hotfix needs it to bring the fix to `develop`. The pipeline does not merge it: the pull request gets the usual quick check, and a person merges it. If `develop` changed the same lines, GitHub shows the conflict and it is resolved in that pull request.

What happened is a note in the release run's summary ("Sync into develop: ..."). A failure here never fails the release.

**The token's permission.** Opening the pull request needs **Pull requests: read and write** on the pipeline's fine-grained token (`~/.config/gmshield/github_token`), besides Commit statuses and Contents. Without it the branch is still pushed and the note says the pull request was refused; open it by hand from the branch on GitHub. To add the permission: GitHub, Settings, Developer settings, Fine-grained tokens, the pipeline's token, Repository permissions.

To turn the sync off, set `sync_after_release = false` in `repos.toml`.
