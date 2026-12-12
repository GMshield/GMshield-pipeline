# Data stack and its networks

The services every app depends on (Postgres, Redis, Qdrant, the registry and the tunnel's `cloudflared`), the Docker networks that separate them, how their secrets reach them and how they are confined. Related pages: the order of a first deploy ([installation.md](installation.md#first-deploy-of-the-data-stack)), credentials ([secrets.md](secrets.md#credentials)), certificates ([certificates.md](certificates.md)), the outbound filter, SSH and Ollama ([server-hardening.md](server-hardening.md)) and the tunnel ([public-address.md](public-address.md)).

The data stack (Postgres, Redis, Qdrant, the registry) is versioned here, in
[`infra/compose.yaml`](../infra/compose.yaml), and deployed by hand: `bash deploy/stack.sh up` copies
`infra/` to `~/stack` (keeping `.env`, `redis-users.acl` and `secrets/`, which it writes from `.env` and never
deletes), starts or updates it, waits until it is
healthy and creates the backend's role and database when absent. Never edit `~/stack` by hand.

## Restarting the apps after `up`

The last step of `up` looks after the apps. A container that is replaced may come back at another address, and an
app that holds connections to the old one is slow to find the new one (on 2026-12-05 Redis came back at
the address Qdrant had, and the backend retried the old one for ten minutes, its health check failing
meanwhile). So when the run
replaced the container of `postgres`, `redis` or `qdrant` (its id before `compose up` differs from the one
after the stack is healthy), `up` restarts each app named in `GMSHIELD_STACK_RESTART` that is running, and
says which and why. The default is `gmshield-backend`; several names are separated by spaces; set to
empty, nothing is restarted (`tests/stack_trial.sh` sets it so: a trial never restarts production's
backend). Nothing is restarted either when no container was replaced or when the service had no container
before the run (a first deploy). A restarted app needs time to start before `tests/stack_check.sh` finds
it healthy.

## Networks

| Network | Subnet | Internet | Members |
|---|---|---|---|
| `gmshield-edge` | 172.30.1.0/24 | no | frontend, `cloudflared` |
| `gmshield-app` | 172.30.2.0/24 | no | frontend, backend |
| `gmshield-data` | 172.30.3.0/24 | no | backend, postgres |
| `gmshield-work` | 172.30.4.0/24 | no | backend, worker, redis, qdrant |
| `gmshield-model` | 172.30.5.0/24 | no | worker; Ollama on the host at the gateway 172.30.5.1:11434 |
| `gmshield-outbound` | 172.30.6.0/24 | TCP 443 and 587, DNS | backend, worker |
| `gmshield-tunnel` | 172.30.8.0/24 | port 7844 (Cloudflare), DNS | `cloudflared` alone |
| `gmshield-registry` | 172.30.7.0/24 | yes | registry (127.0.0.1:5000) |

Compose creates every network (a `gmshield-networks` container that only runs `true` holds the ones no
data service joins); the apps join theirs through their contracts. No data service or app publishes a
host port. The limits in the "Internet" column of `gmshield-outbound` and `gmshield-tunnel` hold once
`deploy/secure-network.sh` has run ([Outbound filter and SSH](server-hardening.md#outbound-filter-and-ssh)); before that both networks send anything. No app joins
`gmshield-tunnel`: whatever is on it shares `cloudflared`'s route out, so a contract that lists it in
`[deploy].networks` is refused.

## Reaching an app by hand

The apps publish no host port. To reach one by hand, use its address on `gmshield-app` from the server,
verified by name (`curl --cacert ~/gmshield-ci/certs/backend/ca.crt --resolve gmshield-backend:8443:$(docker
inspect -f '{{(index .NetworkSettings.Networks "gmshield-app").IPAddress}}' gmshield-backend)
https://gmshield-backend:8443/actuator/health`), or from the workstation forward to that address
(`ssh -N -L 8443:<that address>:8443 roberto-server`; the frontend likewise on port 3000, over HTTP).

## The data stack's secrets as files

No `environment:` of `compose.yaml` holds a
secret, so none shows in `docker inspect` or in a process's `/proc/<pid>/environ`. Each `up` writes the three
values of `~/stack/.env` into `~/stack/secrets/` (the folder 700, each file 600, roberto's; a file is replaced only
when its value changed), and Compose mounts each one read-only at `/run/secrets/<name>` in its own service
(`secrets:`; outside Swarm a bind mount that keeps the file's owner and mode, read by the start script or the
health check as root through `DAC_READ_SEARCH`, which every data service already had):

| File | From `.env` | Read by |
|---|---|---|
| `postgres_password` | `POSTGRES_PASSWORD` | `infra/postgres/start.sh`: a copy in its tmpfs, owned by postgres, mode 600, handed to the image's entrypoint as `POSTGRES_PASSWORD_FILE`; the entrypoint uses it only to initialise an empty volume and starts the server without any `POSTGRES_` variable |
| `redis_probe_password` | `REDIS_PROBE_PASSWORD` | the health check: `sh -c 'exec redis-cli ... --askpass ping < /run/secrets/redis_probe_password'`, one process (the shell replaces itself), the password on its standard input |
| `qdrant_api_key` | `QDRANT_API_KEY` | `infra/qdrant/start.sh`: written single-quoted into a configuration file in its tmpfs (`service.api_key`, owned by 10002, mode 600) that the server reads with `--config-path`; a key that is not one line of letters, digits, `-` and `_` is refused, and so is the start when the server's user cannot read that file (Qdrant would skip it and run without a key) |

`.env` stays the one place where they are kept and changed: `data-credentials.sh` writes and rotates it,
`stack_check.sh` compares with it and `backup-secrets.sh` backs it up; the files are derived from it at each `up`.
Compose no longer sees a value of `.env` change, so `up` stamps each service's secret file with its certificates,
account list and start script: `data-credentials.sh rotate qdrant-key` (or `redis-probe`) followed by `up`
creates that service again, and no other. Postgres's file is not stamped: its password is used only to initialise
an empty volume, so a new value changes nothing in a running database. The previous `compose.yaml` still works (a rollback): it reads the same
values from `.env`.

*Once, on a stack created before its secrets were files:* `bash ~/gmshield-ci/runner/deploy/stack.sh up` (check first that the
runner has updated itself), then `bash ~/gmshield-ci/runner/tests/stack_check.sh`. Postgres, Redis
and Qdrant are created again (Compose sees their new definition, and `up` again for the new stamps), the backend is
restarted, and the site is down for that minute. Until then the running containers keep their variables and work
as before; the stack check's rows "The data stack's secrets as files" fail and name that command.

## Capabilities, users and process limits

Every service drops all capabilities and
cannot gain any (`no-new-privileges`). Postgres, Redis and Qdrant start through a script
(`infra/<service>/start.sh`) that runs as root with four of them back (`CHOWN`, `DAC_READ_SEARCH`,
`SETGID`, `SETUID`): it copies the mode-600 key into a tmpfs for the server's user and, for Qdrant, gives
that user (10002, a number no other container uses) whatever in the volume is still root's. The server then runs as its own user with no
capability. The registry runs as root with none. No container holds `NET_RAW`, so none can forge packets
to redirect a neighbour's traffic. Each service has a `pids_limit`; the Redis health check is one process,
because redis-server does not collect what a timed-out check would leave behind, and each one left counts
against the limit. The previous `compose.yaml` still starts on a volume the new one has run on
(`tests/qdrant_owner_trial.sh` proves both directions on a throwaway volume). The sets are the smallest ones `tests/stack_trial.sh` passes
with; `tests/test_compose.py` refuses a service without these lines, and `tests/stack_check.sh` reads them
from the live containers.
