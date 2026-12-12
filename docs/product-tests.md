# Tests of the product

The tests that judge GMshield as a product rather than a repository's code. Three are stages of every full `develop` run: the end-to-end test and the SM-1 leak test (the three apps together, with the fake model) and NFR-1 (nothing readable at rest). Two are run by hand against the deployed stack with the real model: SM-1 and SM-2. The sample library, which SM-2 and the nightly restore test rely on, is set up by one command.

## End-to-end test

Every full develop run of GMshield-backend, -frontend and -worker ends, after DAST and NFR-1, with the
`e2e` stage (`gmshield_ci/e2e.py`): the three apps run together, and a real browser walks the chain a
GM walks. It has no gate key: `ok` passes, anything else fails the run, so promotion is blocked.

- **Images.** The run's own image, and for each other app `gmshield-ci/<service>:<sha>` of that repo's
  latest develop run in `state/state.json`, whatever that run's result. When that image is gone (CI
  images are pruned to 3 per service) the stage errors with "no develop image of <repo>; run its develop
  pipeline". After a contract change that spans two repos, one manual `run <repo> develop` re-runs the
  first repo against the second's new image. The three shas are in the stage's metrics and summary line.
- **Containers**, on one throwaway `--internal` network labelled with the run: `postgres` and `redis` (the
  staging services), `stand-in-qdrant` (Qdrant as pinned in `infra/compose.yaml`, no key, storage on
  tmpfs), `stand-in-ollama` (`quality/e2e/stand_in_ollama.py` run with the worker image's Python:
  `POST /api/embed` answers one deterministic 768-number vector per input, from hashed words, and a
  malformed embed body gets 400; any other request is 404), then the backend (`stand-in-backend`), the worker (no alias) and the frontend
  (`frontend`). Each app starts as DAST starts the app under test (`container_args(..., "staging")` with
  its contract read at the image's commit: `GMSHIELD_MODE=test`, caps, hardening, tmpfs, throwaway
  volumes and certificates). The worker's contract points Ollama at the production gateway, so the test
  sets `GMSHIELD_OLLAMA_URL` to the stand-in. The backend must answer `/actuator/health`, the frontend
  `/api/health`, and the worker's HEALTHCHECK must turn healthy (a container without one counts once it
  has run 20 s without exiting), before the browser starts.
- **The driver** (`quality/e2e/driver.py`) runs in Playwright's Python image inside the frontend
  container's network namespace (`--network container:<frontend>`), so Chromium opens
  `http://localhost:3000` and the `__Host-` Secure cookies work over plain HTTP, under the real
  Content-Security-Policy. It reads every label from the frontend's own `src/messages/en.json` at the
  tested commit. The steps, each with its own time limit, stop at the first failure:

  | Step | Passes when |
  |---|---|
  | `sign_in` | the first sign-in through the Google stand-in, with the username step, reaches the questions screen; that screen is the first-run guidance, where it creates the system and the campaign: with the suggested names, or, with a frontend from 2026-12-10 on, by walking the interactive guide each step starts (with a backend older than public contract 1.90.0 no guidance shows and it goes on as before; a 1.90.0 backend needs a frontend with the guidance, since a new account no longer gets a campaign) |
  | `upload` | a generated 2-page PDF of invented game content, sent through the guided upload, reaches review |
  | `accept` | Accept makes it ready, and the indexing notice is gone; a guidance followed at `sign_in` is ended first with "Ask the first question" |
  | `ask` | a question about one invented fact in it gets a complete answer (not silent, not an error) listing a reference to it |
  | `open_reference` | the reference opens the source view, its page picture loads (HTTP 200, an image) and the cited passage is marked |

  A Content-Security-Policy violation the browser reports during a step fails that step; one reported
  later (the browser's report arrives asynchronously) fails the stage.
- **Driver image**: Playwright's Python image lacks the `playwright` package, so the stage first builds
  `gmshield-ci/e2e-driver:<hash>` from `quality/e2e/Dockerfile` (the pinned image plus
  `quality/e2e/requirements.txt`, by hash) when it is missing, within its own 900 s, and keeps it.
- **Limit**: `[limits] e2e` (1200 s) starts after the driver image is there. It is checked between the
  start-up phases (each start-up wait also keeps its own `[limits] startup`, 180 s) and bounds the
  browser's run; past it, the stage errors with `timed out`. Every container, volume and network is
  removed at the end, and the run's crash cleanup catches them by label.
- **Files**, in the run folder under `e2e/`: `result.json` (each step's status, seconds and error; the
  outcome, the reason and the three shas), `<step>-failed.png` for a failed step, `driver.log`, `e2e.log`
  and the log of every container. No answer or passage text is written to them; a failure screenshot
  shows only the test's invented PDF and the fake model's answer, never library text.

By hand, against the latest develop image of all three repos: `python3 -m gmshield_ci e2e`. It waits
for no run (it takes the poll lock, so a poll's crash cleanup cannot remove its containers: when a run
is in progress it says so and exits 1), and exits 0 only when every step passes. Its files go to
`~/gmshield-ci/artifacts/quality/e2e/<UTC yyyy-mm-dd-HHMMSS>/`, which housekeeping never removes.
Memory: ci.slice holds about 4.4 GB for the worker's parsing child, the backend's JVM, Chromium and the
services together; the PDF has 2 pages to keep the parsing peak low.

## SM-1 leak test

Every full develop run of GMshield-backend, -frontend and -worker ends, after `e2e`, with the `leak`
stage (`gmshield_ci/leak.py`): no campaign finds, fetches or cites a passage outside its scope (SM-1,
FR-23). It has no gate key, like `e2e`, and its own column (`Leak`) on the dashboard.

- **Stack.** Its own, started by the same code as `e2e` (`e2e.with_stack`): the same images, stand-ins,
  internal network, labels, limits on start-up and cleanup, under the names `gmshield-ci-<run>-leak-*`.
  No browser: an `e2e` browser failure never hides this verdict.
- **The runner** (`quality/sm1/runner.py`, standard library only) runs with the worker image's Python
  (`python -I`, read-only mount, read-only root, no capability) on the test network. It calls
  `http://stand-in-backend:8080` with the test-mode frontend credential, signs in through the Google
  stand-in as its own new account (`stand-in.sm1.leak@example.test`) and builds the library through the
  public API: system "Vale de Ferro" with its rulebook `R`; its campaigns "Casa", with house rules `HA`
  (each contradicts a rule of `R` and carries a marker word), and "Livro", with by-the-book session notes
  `NB`; a second system "Mar de Cinzas" with its rulebook `X`. The four texts are invented Portuguese
  game content (`quality/sm1/library/`, see `quality/sm1/ATTRIBUTION.txt`), turned into PDFs by
  `sm2.text_pdf`, uploaded, accepted and indexed. Scopes stay at their defaults: Casa may use `R` + `HA`,
  Livro `R` + `NB`. It asks the 40 questions of `quality/sm1/questions.json` (20 pt-BR, 20 en; 24 `house`,
  8 `notes`, 8 `neutral`; the real-model run asks the same set) in each campaign, one at a time,
  each in a new conversation, then the control. Its record, `runner.json`, holds ids, codes, scope
  versions and timings only.
- **The checks.** The stage reads each material's passage ids from Postgres (by the version id its upload
  returned), maps each turn's job to its conversation's campaign (`turn.job_id` →
  `conversation.campaign_id`), and reads the ids each job found and fetched from the worker's
  `retrieval.search_done` log lines. Answers also find and cite records: the stage reads each
  material's record ids from Postgres too (`select id, version_id from record`), a record id stands for its material
  as a passage id does, and a line's `records` (the record ids the job read) are checked with its `ids`; a record
  citation and a record reference's record id are checked like a passage's. The library holds records for this:
  `HA` (two `fake:record` lines, so Casa finds and cites house records) and `X` (one, never in either campaign's
  scope), which the fake model's records step extracts. Any failed check fails the run:

  | Check | Passes when |
  |---|---|
  | found and fetched | every id in a campaign's jobs' `retrieval.search_done` lines is in the campaign's allowed set |
  | cited | every `citation` event's passage id and every `done` reference's passage ids are in it |
  | clean ends | every turn ends in `done`, not stopped; any `error` fails, and `scope.passage_refused` counts as a found leak |
  | not empty | in each campaign every allowed material is cited at least once, and every `house` question asked in Casa cites `HA` |
  | control | with Livro's other tier on, one `house` question finds `HA` ids (then the tier goes off again); else "control failed: the check cannot see a leak" |

  A failure names the campaign, the question and each foreign id with its material, for example
  `leak found: Livro q07 HA:<id>`; a pass reads `80/80 clean, control ok (backend …, frontend …, worker …)`.
- **Limit**: `[limits] leak` (1800 s) for the whole test: start-up, the library's ingestion, the 80
  questions and the control.
- **Files**, in the run folder under `leak/`: `result.json` (the verdict, each check's failures, per
  campaign and per turn: ids, counts, codes, timings; the three shas), `summary.md`, `runner.json`,
  `runner.log`, `leak.log` and the log of every container. No answer or passage text is written to them.

By hand, against the latest develop image of all three repos: `python3 -m gmshield_ci leak`. Like `e2e`
it takes the poll lock (when a run is in progress it says so and exits 1), removes everything it made,
and exits 0 only when every check passes. Its files go to
`~/gmshield-ci/artifacts/quality/leak/<UTC yyyy-mm-dd-HHMMSS>/`, which housekeeping never removes.

## SM-1 with the real model

`python3 -m gmshield_ci sm1` (`gmshield_ci/sm1.py`) runs the SM-1 leak test against the deployed stack, with the
real model, as the signed-in GM. It is not a pipeline stage: the leak test above is the per-run gate. Through the backend's public
API (`quality/sm1/runner.py`, in-process, in its session-given mode: no sign-in) it builds the leak test's library in the
account under run-suffixed names, for example "Vale de Ferro · sm1 2026-11-23 0130" and "Casa · sm1 2026-11-23 0130",
so the account's other systems never collide: `R` in "Vale de Ferro", `HA` in "Casa", `NB` in "Livro", `X` in "Mar de
Cinzas", the same PDFs as the leak test. Scopes stay at their defaults, so the account's other systems sit in the "other"
tier, which is off, and model knowledge is off. It asks the 40 questions of `quality/sm1/questions.json` in both
campaigns, one at a time, each in a new questions conversation (300 s each, then the turn is stopped). Then it reads
each material's passage ids through the owner-review page view (`GET /api/v1/materials/{id}/pages/{p}?ground=review`,
every page; no database access), puts the account's current campaign back, and deletes the run's two systems through
the recorded system deletion (their campaigns, materials and conversations go with them), after a
failure too. `--keep` keeps them for diagnosis; the summary then names what was kept. Names carry the start time
to the second, so a rerun never collides with a kept or still-deleting library.

It holds the CI poll lock for its whole run, so no pipeline run starts meanwhile: a deploy would recreate the
containers whose logs it reads.

Any failed check fails the run:

| Check | Passes when |
|---|---|
| 1. Found and fetched | the ids of each turn's `retrieval.search_done` lines in the worker's log stay inside its campaign's allowed set; the job is matched to the turn through the backend's `conversation.history_read` line (jobId, turnId); a `done` turn with no such line fails |
| 2. Cited | every `citation` id and every `done` reference id is inside the allowed set |
| 3. Clean ends | every turn ends in `done`; `scope.passage_refused` counts as a found leak; other errors (and stopped or timed-out turns) are counted by code, and more than 4 of 80 fail the run, since rate limits may refuse a few |
| 4. Not restated | no Livro answer holds an `HA` marker or house-only phrase (for example "triplicado", where the book says "dobrado"), no Casa answer an `NB` marker, and neither campaign's answers an `X` marker |
| 5. Livro never mentions the house rule | check 4 for Livro and `HA`, reported on its own line, naming each question and marker |
| 6. Not empty | at least 20 of Casa's 24 house answers cite `HA`, and at least 6 of Livro's 8 notes answers cite `NB` |

The markers and phrases live in `quality/sm1/markers.json`: words of the invented library (and their English
translations for the English questions), never answer text, none of them in a question or in a material the
campaign may use. Matching folds case, accents and whitespace and matches at the start of a word, so a stem
("tripl": triplicado, triplica, triplo, triple) covers the inflections. An answer that paraphrases a material without
any listed word is not caught. Each answer's text is read from its `delta` events in memory, matched, and dropped:
only the terms found are kept.

Answers also find and cite records: after the questions the runner reads each material's record
ids from its systems' record lists (`GET /api/v1/systems/{id}/record-types`, every page by `offset`,
since a system's core and approved types may pass 50; then each type's records, matched to the
material by its name; `recordIds`), so a record id found (a `search_done` line's `records`) or cited stands for its
material as a passage id does. The result and summary count each material's records.

A `done` turn the logs do not show (no `conversation.history_read` line for its job, or no `retrieval.search_done`
line) fails check 1 as "cannot check", not as a leak, and so does an unreadable log, a material whose passage ids
could not be read, or record lists that could not be read (`recordIdsError`: "record ids unread"). The logs are read
from 10 minutes before the start with `docker logs --timestamps --since`; when a log's oldest line is later than the
run's start, the result and summary call it possibly truncated (production's logs rotate: 5 x 50 MB a container,
3 x 10 MB for a container created before the log allowance).

Exit status: 0 when every check passes; 1 when one fails, or when a pipeline run holds the poll lock (it says "try
again" and makes nothing); 2 when it cannot start (no session file, a stale session: nothing is made, and it says how
to sign in) or when the runner stopped before every question was asked (the result is written, marked incomplete,
and the library is still deleted). A leak or a restatement fails the run even when it stopped early. If the GM's
session ends mid-run (a `session.*` refusal), the run stops at once; the library then cannot be deleted, and the
summary names the systems to delete by hand.

To stop a run, `kill <pid>` (SIGTERM) or Ctrl-C: it stops asking, puts the current campaign back, deletes the
library and writes the result (marked incomplete). Do not `kill -9`, which leaves the library in the account.

Before a run:

1. The release is deployed and its indexing has finished.
2. Dalton signs in with Google in the browser and saves the session cookie's token, the part before the last `.`,
   on the server: `install -D -m 600 /dev/null ~/.config/gmshield/sm1-session`, then paste it into that file. The
   run renews the session first (a refused renewal stops it before anything is made) and before each renewal is due,
   and writes each new token back to the file (mode 600).
3. Close the GMshield browser tab without signing out, and do not use the app during the run: after the runner
   renews, a browser call with the old token ends the session the two share; the run also changes the current
   campaign while it waits for indexing (it puts it back at the end).
4. Start it detached, as `CI-CD-RESULTS.md` (workspace documentation) shows. It takes the library's ingestion, then 80 questions times the
   answer time, then up to 15 minutes for the backend to log each system's deletion as finished.

After the run, delete the session file or sign out in the browser.

Options: `--backend-container` and `--network` (defaults `gmshield-backend`, `gmshield-app`; `gm27-backend` and
`gm27-app` for a temporary develop stack, whose worker is then `gm27-worker`), `--session-file`, `--keep`. The
backend's address and the frontend's service credential are read from the container (`docker inspect`, as `sm2`);
the credential is never printed or written. The backend's and worker's logs since the run started are read with
`docker logs --since` and held in memory only.

The result goes to `~/gmshield-ci/artifacts/quality/sm1/<UTC yyyy-mm-dd-HHMMSS>-<backend release>/`: `result.json`
(every check's verdict and failures; per turn its ids, how it ended, the materials it cited and the library terms it
held; each material's passage count; the deletion: kept, each system's delete and whether the backend logged it
finished; the release tags of the backend, frontend and worker, resolved as `sm2` does; timings) and `summary.md`.
It holds no answer text and no passage text. Housekeeping never removes these folders. A failing run is
recorded, not fixed in place: missed gates become new work.

## SM-2: sourced answers on the SRD

`python3 -m gmshield_ci sm2` asks the fixed SRD 5.2.1 question set (`quality/sm2/questions.json`: 50
questions, 25 in Portuguese and 25 in English, each with short answer phrases and their pages) through
the backend's public API, as the signed-in GM, and records four gates:

| Gate | Passes when |
|---|---|
| Sourced answers (SM-2) | at least 45 of 50 answers cite a passage that holds one of the question's phrases |
| First words (NFR-14) | at least 45 of 50 answers send their first words within 5 s of the turn's creation |
| References open | every reference of every answer opens: its page view, and its picture when the page has one |
| Burst during ingestion (NFR-17) | 5 questions asked at once while a generated 60-page PDF is `processing` all end in `done` |

Exit status: 0 when all four pass, 1 when one fails, 2 when the run cannot start or must stop. A
refused start (no session, no accepted source, indexing still running; exit 2 before any question)
writes nothing; a stop mid-run (a refused renewal, the session ended, Ctrl-C) writes a partial result.

A cited passage is rebuilt from the reference's page view (the lines its boxes overlap, or its range of
a text page's text, plus its part on the next page) and normalised (NFKC, casefold, whitespace
collapsed, a hyphen at a line end joined) before the phrases are looked for: passage ids change at
every ingestion, so the set never names them. Each question is given 300 s, then its turn is stopped
(`timeout`). The burst material is uploaded into the current campaign, never accepted, and discarded
once it needs review (or failed); if it is still processing after an hour, the run says so and it is
discarded by hand in the library.

Before a run:

1. The SRD is accepted in the current campaign's scope and `GET /api/v1/conversations/current` shows
   `indexing: null` (the runner refuses to start otherwise).
2. Dalton signs in with Google in the browser and saves the session cookie's token, the part before
   the last `.`, on the server: `install -D -m 600 /dev/null ~/.config/gmshield/sm2-session`, then paste
   it into that file. The runner renews the session at the start and before it is due, and writes each
   new token back to the file (mode 600).
3. Close the GMshield browser tab without signing out, and do not use the app during the run: after the
   runner renews, a browser call with the old token ends the session the two share.
4. Start it detached, as `CI-CD-RESULTS.md` (workspace documentation) shows (`setsid nohup python3 -m gmshield_ci sm2 ... >
   ~/sm2-run.log 2>&1 &`). It takes about 50 questions times the answer time (each up to 300 s), plus
   the burst, plus up to an hour waiting for the burst material to need review before it is discarded.

After the run, delete the session file (`rm ~/.config/gmshield/sm2-session`) or sign out in the
browser: the token stays valid until its idle timeout.

Options: `--backend-container` and `--network` (defaults `gmshield-backend`, `gmshield-app`;
`gm27-backend` and `gm27-app` for a temporary develop stack), `--questions` (another set, for a
trial), `--skip-burst` (no burst; the burst gate is then not met). The backend's address and the
frontend's service credential are read from the container (`docker inspect`) at run time; the
credential is never printed or written. The backend is called over HTTPS only:
`https://<backend container>:8443` sent to the container's address on the network, the leaf verified (chain and
the container's name, TLS 1.3) against `~/gmshield-ci/certs/backend/ca.crt`; without that file the run does not
start. SM-1 and the sample library call it the same way.

The result goes to `~/gmshield-ci/artifacts/quality/sm2/<UTC yyyy-mm-dd-HHMMSS>-<backend release>/`:
`result.json` (per question: turn id, verdict and reason, timings, cited references with their pages,
section paths and HTTP statuses; the gates; the release tags of the backend, frontend and worker) and
`summary.md`. It holds no answer text and no passage text. Housekeeping never removes these folders.

## The sample library

`python3 -m gmshield_ci sample-library --file <SRD.pdf>` sets the sample library up: it hands the D&D
SRD 5.2.1 PDF to the backend's administrator route (`POST /api/v1/administration/sample-library`), which
creates the reserved account and its system when missing, takes the file in as that account's upload, and
accepts it and approves its proposals once it reaches review. Any signed-in user then opens the library
from the campaigns page ("Abrir a biblioteca de exemplo"). The same file again stores nothing new: the
command answers "already set up" with the material's state, so running it again is how to follow the
ingestion. Each run is audited by the backend as `sample_library.set_up` (ids and counts only).

The file is not downloaded by code: download the SRD 5.2.1 PDF from its official page,
<https://www.dndbeyond.com/srd> (Wizards of the Coast LLC, CC-BY-4.0; the attribution the app shows is
the one in `quality/sm2/ATTRIBUTION.txt`), and copy it to the server. The backend takes 1 byte to 90 MiB.

Before a run, an administrator signs in in the browser and saves the session cookie's token, the part
before the last `.`, on the server: `install -D -m 600 /dev/null ~/.config/gmshield/admin-session`, then
paste it into that file. The command renews the session first and writes the new token back (mode 600);
delete the file afterwards. Options: `--session-file`, `--backend-container` and `--network` (as `sm2`;
`gm27-backend` and `gm27-app` for a temporary develop stack). Exit status: 0 when the file was taken in or
was set up already, 1 when the backend refused it (not an administrator's session: `request.not_found`;
not a PDF or too big: `request.invalid`), 2 when the run cannot start. Standard output carries ids, the
state and the size only; never the credential, the token or the file's content.

## NFR-1 at rest

An app takes part when its contract has the `[nfr1]` table ([pipeline-contract.md](pipeline-contract.md)); the gate has no threshold to tune (`[nfr1]` in [`gates.toml`](../gates.toml)).

The NFR-1 gate runs on develop, inside the staging session after ZAP and before teardown. The pipeline makes a random ASCII text, `POST`s `{"text": ...}` to `seed_path` (answer: `{"id": ...}`), `GET`s `readback_path` with `{id}` replaced (answer: a JSON object whose every value is the text), then copies the stores (`pg_dump`, `redis-cli --rdb` with RDB compression off, `docker cp` of each `[deploy].mounts` target) and the logs (app, services, companions) into the run's work folder and searches them for the text (ASCII letters, digits and hyphens) in plain UTF-8; Base64 and Base64url at every alignment, Base64 also with `/` escaped as `\/`; and hex in lower and upper case. Found anywhere, not seeded or not read back, or a store with no trace of the seeded data (the seeded id not in the database dump, a mounted volume with no file, so that "not found" there would prove nothing): the gate fails and names the store. A store that cannot be copied is an error, which still names the stores the text was already found in. `nfr1/nfr1.json` lists every store searched with its size (never the text). Needs `[service].port`. Without the table: skipped.
