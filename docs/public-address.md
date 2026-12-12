# The public address and the tunnel

GMshield is reached from the internet through a Cloudflare Tunnel: `cloudflared` runs beside the data stack and is the only container with a route to Cloudflare. This page describes that service and the scan a `main` run makes of the public address. What `cloudflared` may send is set by the outbound filter ([server-hardening.md](server-hardening.md#outbound-filter-and-ssh)); its networks are listed in [data-stack.md](data-stack.md#networks); replacing its token is in [secrets.md](secrets.md#the-tunnel-token). The launch plan itself (`LAUNCH-READINESS.md`) is in the workspace documentation, outside this repository.

## The tunnel

`cloudflared` is a service of `infra/compose.yaml`: Cloudflare's image pinned by
version and digest, `tunnel --no-autoupdate --metrics 127.0.0.1:20241 run`, on `gmshield-edge` and
`gmshield-tunnel` only, as the image's user 65532, read-only, with no capability. It reads its token from
`~/stack/cloudflared.token` (Dalton creates it: owner 65532, mode 400), mounted as the Compose secret
`cloudflared_token` through `TUNNEL_TOKEN_FILE`; the token is never on a command line or in an environment value.
`deploy/stack.sh up` refuses to start without that file, and never reads or writes it. The tunnel publishes
nothing until a public hostname is added in Cloudflare's dashboard. The monitor watches the container
(`app.down`) and rescans its image weekly. `tests/stack_check.sh` checks its networks, user and hardening; a trial
(`tests/stack_trial.sh`) drops it from its copy, having no token.

## The public address

With `[dast].public_url` in the contract (the frontend's
`https://gmshield.app`), a main run whose post-deploy scan passed scans that address too: the same passive
baseline, as a visitor meets it, through the internet, Cloudflare and the tunnel. ZAP runs on
`gmshield-outbound`, the one network whose egress rules let public addresses on 443 out, signed out and without
`[dast].auth_header` (a credential of the server's never leaves it). Its gate is `[dast_public]` in `gates.toml`
(high 0, medium 10). Over the gate, the new version is rolled back like after `[dast_main]`; a scan that could not
run (no internet, Cloudflare down, the server's address refused) fails the run but keeps the new version, since
it says nothing about the version: the run is then not a release, and a rerun of main or the next merge scans
again. Reports are in the run's `dast-public/`.
