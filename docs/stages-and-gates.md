# Stages and gates

What a run does, stage by stage, on `develop` and on `main`; the thresholds a commit must meet; how SonarQube and its human review fit in; and what GitHub is told. The thresholds themselves are in [`gates.toml`](../gates.toml), the pinned tools and time limits in [`tools.toml`](../tools.toml). The contract that tells the pipeline how to build and run an app is in [pipeline-contract.md](pipeline-contract.md); the deploy stage is in [deployment.md](deployment.md); the end-to-end, leak and NFR-1 stages are in [product-tests.md](product-tests.md).

## Flow

```
push to develop ──► Resolve flow
                    ├─ Unit tests            (Dockerfile stage "test")
                    ├─ Secret scan           (Gitleaks, pushed commits; full history on first run)
                    ├─ SAST                  (Semgrep: p/default, p/owasp-top-ten, p/cwe-top-25)
                    └─ SCA, SBOM & IaC       (Trivy: dependencies, CycloneDX SBOM, Dockerfile misconfig)
                    ► SAST & quality         (SonarQube: its "GMshield" quality gate must be OK)
                    ► Container image        (build, SBOM, Trivy image scan)
                    ► Integration tests      (optional [test].target stage beside throwaway services)
                    ► DAST, active           (OWASP ZAP against a throwaway copy in an isolated network,
                                              GMSHIELD_MODE=test, beside its throwaway services)
                    ► NFR-1 at rest          (same session, before teardown: a random known text stored
                                              through [nfr1], read back, then searched for in pg_dump,
                                              a Redis RDB, each mounted volume and every log)
                    ► End-to-end             (backend, frontend and worker develop runs only: the three
                                              apps together in test mode with the fake model, driven by
                                              a real browser; docs/product-tests.md)
                    ► Leak test SM-1         (same runs, on its own stack: two campaigns of one system,
                                              40 questions each, no passage outside a campaign's scope
                                              found, fetched or cited; docs/product-tests.md)
                    ► Quality gate ──pass──► code is promotable (recorded by its git tree)
                                             + GitHub status gmshield-ci/develop = success

push to main ────► Resolve flow              (only via pull request from develop; GitHub requires
                                              gmshield-ci/develop = success before it allows the merge)
                    ► Promotion check        (this exact tree must have passed develop, else BLOCKED)
                    ► Container image        (rebuild + image gate, catches CVEs published since)
                    ► Publish image          (localhost:5000/gmshield-<service>:<sha>)
                    ► Deploy (prd)           (health-checked; unhealthy -> the previous container,
                                              kept stopped as gmshield-<service>-previous, is restored)
                    ► DAST post-deploy       (ZAP passive baseline; gate fail -> rollback)
                    ► DAST public address    ([dast].public_url through the internet and Cloudflare;
                                              gate fail -> rollback; could not run -> run failed, kept)
                    ► Release                (artifacts/<repo>/releases/<tag>, :prod tag, GitHub release)
```

Earlier commits of a multi-commit push to `develop` each get a light run (secrets, SAST, SCA/IaC),
so every commit has reports. Repositories without a Dockerfile run the source checks only. For this
repository, "deploy" on `main` means the runner updates itself (after the new code's tests pass).

## Quality gates

Defined in [`gates.toml`](../gates.toml). Defaults: no leaked secrets; no high-severity Semgrep findings
(medium <= 25); SonarQube quality gate OK; no fixable critical or high CVEs in dependencies or the
image; no critical or high Dockerfile misconfigurations; DAST high = 0 (medium <= 5 on develop,
<= 10 in production); NFR-1: the run's known text is seeded, read back, its data is present in the
searched stores, and the text is found in no store or log (repositories without `[nfr1]` skip it); failing unit tests always block. A scanner that crashes or times out blocks
the commit (fail closed). Reviewed false positives are suppressed in the app repo
(`.gitleaksignore`, `nosemgrep`, `.trivyignore`, `.gmshield/zap-ignore.txt`, or "Safe" in SonarQube),
never by loosening the gates.

**Warnings.** Semgrep exits successfully when it cannot fully scan a file, for example when the code
uses syntax newer than its parser (in Java 25: `import module` and statements before `super()`).
Findings in that code may be missing, so the run reports a warning for each such file, with the lines
when Semgrep gives them. A warning never changes the result: it appears in the SAST result,
`summary.md`, the artifacts index, `RELEASE.md` and the GitHub status.

## SonarQube and the human decision

The SonarQube gate **GMshield** (defined in `gates.toml`, applied by `sonar-setup`) requires, on new
code: security, reliability and maintainability ratings of A, at most 3% duplication, and **every
security hotspot reviewed by a person**. A hotspot is code that is only a risk in some contexts, so
the pipeline cannot decide alone: it blocks until you mark each one Safe, Fixed or Acknowledged in
SonarQube, then re-run the branch. Coverage (>= 80%) is listed but disabled until the apps have tests.

```
ssh -N -o ExitOnForwardFailure=no -L 9000:127.0.0.1:9000 roberto-server   # then http://localhost:9000
# start it if the pipeline is not running it: cd ~/gmshield-ci/sonarqube && docker compose up -d
# admin password: ~/gmshield-ci/sonarqube/credentials.env on roberto-server
ssh -o ClearAllForwardings=yes roberto-server 'cd ~/gmshield-ci/runner && python3 -m gmshield_ci run backend develop'   # after the review
```

SonarQube (26.10 Community Build + PostgreSQL 17, [`sonarqube/compose.yaml`](../sonarqube/compose.yaml))
starts on demand for the analysis and stops when the poll ends, unless someone had it open already.
Java projects must export compiled classes to `classes/` in their `test-reports` stage, and should
export their dependency jars (the test runtime classpath) to `libraries/`: the pipeline then passes
`sonar.java.binaries`, `sonar.java.libraries` and `sonar.java.test.libraries` (the jars plus the compiled main classes). For Java projects the
scanner also gets `sonar.java.jdkHome`: the JDK of the pinned `jdk27` image in `tools.toml` (the
backend's own build image), extracted once into `~/gmshield-ci/cache/jdk/<digest>` and mounted
read-only, so Java 27 types resolve although the scanner runs on an older Java. If the scanner log
still says "Unresolved imports/types", the stage carries a warning (the gate is unchanged). Any
`sonar-project.properties` in a repo (for example coverage report paths under `.gmshield-reports/`)
is honoured.

## GitHub integration

With the token in `~/.config/gmshield/github_token` (fine-grained, GMshield repositories, Commit
statuses and Contents read/write, and Pull requests read/write for the sync pull request of
[hotfix.md](hotfix.md)), every full run posts a commit status (`gmshield-ci/develop` or
`gmshield-ci/main`), and every passed `main` run creates a GitHub release. The `main via pull
request` ruleset requires `gmshield-ci/develop` to be green, so GitHub itself refuses to merge code
the pipeline rejected. A hotfix run posts its verdict under that same context on the hotfix
branch's head ([hotfix.md](hotfix.md)). Without the token everything else still works.

Pull requests into `develop` get one quick check on GitHub Actions (this repository's is [`.github/workflows/pr-checks.yml`](../.github/workflows/pr-checks.yml)): Gitleaks, the same pinned image as the pipeline, on the pull request's commits. It gives GitHub a fast check to require together with "branch must be up to date"; everything else runs on roberto-server after the merge. Only `develop`, `main` and `hotfix/*` branches are ever built there, never a pull request or a fork, so no outside code runs on the server.
