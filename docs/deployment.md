# Deploy, rollback and redeploy

How the pipeline puts a new version of an app into production on `main`, how it returns to the previous container when something fails, and how `redeploy` creates a container again without a release (the way a changed secret or certificate reaches an app). After the post-deploy scan a `main` run also scans the public address when the contract names one: [public-address.md](public-address.md#the-public-address).

## Deploy and rollback

Before production is touched, the pipeline checks every network and the
certificates folder, and runs `deploy/certs.sh check`: a certificate of the private authority that
expires within 30 days becomes a warning of the deploy stage (in every report and on the dashboard);
it never blocks the deploy. It then stops the current container and renames it, unchanged,
`gmshield-<service>-previous`, and creates the new one. If the new container cannot be created,
connected or started, is unhealthy, or fails the post-deploy DAST gate, it is removed and the previous
container is renamed back and started exactly as it was (its own image, networks, mounts and
settings, not rebuilt from the new contract). The previous container is removed once the
post-deploy DAST passes (or fails while `rollback_on_fail` is off). Named volumes are never removed by a deploy.

## Redeploy

A container keeps the settings it was created with, so a changed
`~/gmshield-ci/secrets/<service>.env` or certificates folder reaches an app only when its container is
created again. `python3 -m gmshield_ci redeploy <repo>` does that without a release: it reads the commit
from the running container's `gmshield.sha` label (not the head of `main`), takes that commit's contract
from the mirror (GitHub is asked only if the mirror lacks the commit), and runs the deploy stage alone with
the image the container already runs. Nothing is built, scanned, pushed or tagged, and no release is made;
the checks before anything changes, the previous container kept aside, the health check and the rollback are
the ones above, and the previous container is removed once the new one is healthy. The container gets its
whole env file as it is now and the options the pipeline gives a container today (the process limit and the
log allowance, for one deployed before those). It runs under the pipeline's lock: during a run it says "try
again" and exits 1 (the lock does not wait, and the poller takes it every minute: pause CI first, as
[Replacing secrets](secrets.md#replacing-secrets) does). It refuses, changing nothing, when the app has no production container released by
the pipeline or when its image is no longer on the server. The container is looked for as
`gmshield-<repository name without its prefix>`, the name a contract gives unless it sets `[service].name`:
the contract cannot be read before the commit is known, and the commit is on the container, so an app whose
contract sets another name is refused (none does).

A redeploy that was interrupted after it set the container aside (a dropped SSH session is enough) leaves
`gmshield-<service>-previous`, stopped, and no `gmshield-<service>` or one that never passed its health check:
the app is down. Run the same redeploy again. It takes the release from the label of the container left aside,
which stays the version to return to (the deploy stage's rule), removes a current container of the same release
as never verified, and goes on. It refuses only when the two containers are of different releases, which is a
release that was interrupted: run `main` first (`python3 -m gmshield_ci run <repo> main`).

Every run ends with one line on production. Healthy: the container was created again; if
`gmshield-<service>-previous` could not be removed, a line says to remove it by hand, because the next deploy
would take it, with its old settings, for the last good version. Unhealthy: the new container is removed and the
previous one comes back as it was, with the env file it was created with, and the command exits 1. A rollback
that fails says `ROLLBACK FAILED` and prints the command that fits what Docker still has (the rename and the
start, or the start alone). A run that stops before the deploy stage (the release's files or contract could not
be read) says that production is unchanged, and one that crashes says to look at `docker ps -a`. The outcome is
recorded with the runs of `main`, in `artifacts/<repo>/main/<run-id>/` (`summary.md` headed `REDEPLOY`,
`deploy.log`) and as a line of `history.jsonl` with `"mode": "redeploy"`; `latest`, `state.json`, the
dashboard's result of the branch and the GitHub status stay those of the last run of the code.
