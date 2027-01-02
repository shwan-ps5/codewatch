# codewatch: notes for Claude Code sessions

## Commit identity

Local sessions (on the maintainer's machine) commit only as `Shwan <344055753+shwan-ps5@users.noreply.github.com>`.
Before the first commit, run:

```
git config user.name "Shwan"
git config user.email "344055753+shwan-ps5@users.noreply.github.com"
```

Cloud sessions (Claude Code on the web) commit as `Claude <noreply@anthropic.com>`, the identity their environment
requires (the maintainer agreed, 2026-11-02). Never commit with any other name or email, never the maintainer's
real name, and never add one to commit messages, files or pull requests.

## How work is done here

- `PLAN.md` is the plan as it stands now (ground rules, current numbers, open items, next steps): read it before
  changing a rule, and keep its sections current. Every change and decision is a numbered step in
  `docs/plan-log.md`; add new steps at the end of that file, short (the log's header says what goes in one).
  "PLAN.md step N" anywhere means step N of the log.
- Keep the summaries current; they go stale fast and a new session trusts them first:
  - After reading a nightly report, refresh PLAN.md's "Where things stand" table and date when the numbers moved.
  - When a step closes or opens an open item, edit PLAN.md's open items and next steps in the same commit.
  - When a change alters what the README describes (the benchmark table and its paragraph, sources and sinks
    listed under Benchmarks, commands, setup), update the README in the same commit; refresh its benchmark table
    from the nightly at least weekly. Stale numbers in the README are public.
  - The README leads with the untuned numbers ("How well it works": blind and held-out suites). Keep that table
    current with the benchmark table, and regenerate `docs/rule-trust.md` (`benchmarks/rule_trust.py`) at the same
    weekly refresh.
  - `benchmarks/smoke.json` lists the CVE pairs CI re-scores on every push (`benchmarks/smoke.py`). A rule change
    that moves one of them on purpose updates the list in the same commit and says why in the log.
- Research-only agents (opencode or Ollama models on the maintainer's always-on desktop) follow `AGENTS.md`. They write candidate files
  only. A Claude session reviews those candidates before adding them to `suites.json`: check each open fix commit
  on GitHub against step 22's limits, and record the decisions as a step in `docs/plan-log.md`. `python3 -I benchmarks/reviewed.py
  ID|SHA...` says whether an advisory or fix commit has already been read. `tools/research-batch.sh` runs
  batches unattended on that desktop, hourly from a systemd timer. It pushes each batch, only after `reviewed.py
  guard` passes, to the `research` branch, and one open pull request ("Research batches waiting for review") carries
  them into `detection-gaps`. Review there: `gh pr checkout <n>`, `reviewed.py pending` lists the batches waiting,
  commit the decisions (statuses, `suites.json`, the log step) on `research`, push, and once CI passes merge with
  `gh pr merge <n> --merge` (a merge commit, not a squash, so the runs' commits keep their place). A reviewed batch's
  JSON status must stop starting with "research only".
- A second runner (`CODEWATCH_RESEARCH_KIND=gaps`, its own clone and timer at half past the hour) writes gap notes
  (AGENTS.md section 9): for each open CVE-pair case the last nightly missed, its source, sink, what's between and
  a probe; for each Python fix still flagged (review mode's hotspots too), why the fix's check isn't taken; a check
  of earlier Python notes' quotes against the code; and, a week after a still-missed case's newest note, a recheck
  of that note against the rules as they are now. When those run out it surveys each open lead of
  `benchmarks/gap-leads.json` (which only Claude sessions write: name a shape there before a rule session on it) and,
  weekly, groups the Python misses by the change that would find them (step 178). They come to the `research-gaps` branch and the pull request "Gap notes waiting to be read";
  `reviewed.py pending --gaps` lists them. Treat a note as a lead and check its quotes against the diff before
  writing a rule from it; mark the file read (status "read DATE (PLAN.md step N)") and merge as above.
- A scheduled Claude session (`tools/review-session.sh`, instructions in `tools/review-prompt.md`, the systemd user
  timer `codewatch-review.timer`: Monday, Wednesday and Friday at 08:30) reads the nightly and reviews and merges
  those two pull requests (step 228). Its reports are in `~/.cache/codewatch/review/`: read the newest first. It
  changes no rules, and leaves the `main` fast-forward, the README refresh and releases to an interactive session.
- Branches. `detection-gaps` is where all work lands, what the nightly measures, and GitHub's default branch (since
  2026-11-28). `research` and `research-gaps`
  carry only the runners' files and reach `detection-gaps` only through their pull requests. Merge each pull request
  as soon as its review is committed and CI passes, in the same session: a review left unmerged keeps the branch
  ahead, and the runner keeps adding to it. A review that a new batch overtook before the merge (the head moved
  while CI ran) reads that batch too, then merges with `--match-head-commit`. `main` has no commits of its own: at
  least weekly, after a nightly whose numbers didn't regress, fast-forward it (`git push origin
  origin/detection-gaps:main`, which refuses anything but a fast-forward) and say so in the morning summary.
- Releases (PyPI `codewatch-scan`, step 161). Cadence (agreed 2026-12-20, step 207): v0.2.0 on 2026-12-21, then
  every week or two as part of the Monday morning routine: after a clean nightly and the weekly fast-forward of
  `main`, release when 14+ days have passed since the last `v*` tag, or 7+ days and the rule or analyzer changes
  since it are worth shipping. pipx users only get new rules through a release (`pipx upgrade codewatch-scan`);
  OSV and registry lookups are live. Outside that cadence, only when the maintainer asks. Set the new version in
  `pyproject.toml` on `detection-gaps`, let CI pass (its package job installs the wheel and runs a real check),
  then tag that commit `vX.Y.Z` (`main` follows after the nightly, as usual) and push the tag: `release.yml` checks that the tag matches
  the version, runs the same wheel check and uploads through PyPI trusted publishing (no token anywhere). A
  version can't be uploaded twice, so a bad release is fixed by the next one. `make lock` changes also go into
  `pyproject.toml`'s analyzer pins (`tests/test_packaging.py` holds them equal).
- Blind sets (`~/.cache/codewatch/blind*`, the `cve-pairs-blind-*` suites) are scanned once, at the end of a round,
  and never used to adjust rules. Held-out suites (SecurityEval Copilot/InCoder, Vulnerable-Code-Snippets JS) are
  measured, never tuned on.
  On 2026-11-28 half of the round-2 Python blind cases (`benchmarks/blind-spent.json`, picked by
  `int(sha256(id), 16) // 3 % 2 == 0`) were run once to check the tuned numbers. They're spent; the other half and
  every JS and PHP blind suite stay sealed.
- Every rule change gets a test in `tests/test_detection.py` that fails without it; record in the log (`docs/plan-log.md`) and
  `benchmarks/suites.json` which case drove it.
- Before committing: `venv/bin/ruff check .` and `venv/bin/pytest -q -n auto`.
- Benchmarks: `venv/bin/python benchmarks/devtools.py bench [SUITE...]` (parallel; `CODEWATCH_BENCH_WORKERS`
  sets how many at once). Run `git checkout benchmarks/results` afterwards unless the results are meant to be
  committed.
- Day to day, check a change in isolation: its tests, a probe on the files of the case behind it, and
  `venv/bin/python benchmarks/devtools.py cases GHSA-...` for the CVE pairs it targets. The full verification
  (every suite and about 50 apps) runs overnight on the maintainer's machine (`benchmarks/nightly.sh`, report in
  `~/.cache/codewatch/nightly/DATE/summary.txt`). Commit and push work before the evening: the nightly measures
  origin's commit when the local branch is only behind it (steps 168, 232).
- Never edit rule or analyzer files while a benchmark is running: it reads them as it goes.
- This repository is public. Never name the maintainer's private projects or their findings in files, commits or
  pull requests.

## Cloud sessions (Claude Code on the web)

A cloud session starts from a fresh clone of the GitHub repository in a sandbox. It has none of the
maintainer's machine: no `~/.cache/codewatch` (learning-set apps, blind sets, nightly reports) and no private
projects. Cloud work is self-contained and comes back as a pull request, which the maintainer's machine
verifies, including the nightly run, before merging.

Setup, before anything else:

```
git config user.name "Claude"
git config user.email "noreply@anthropic.com"
python3 -m venv venv && venv/bin/pip install -q -e '.[dev]'
python3 -m venv tools/semgrep-venv && tools/semgrep-venv/bin/pip install -q --require-hashes -r tools/semgrep.lock
venv/bin/pytest -q -n auto     # check: the detection tests must run, not skip ("semgrep not installed")
```

Without `tools/semgrep-venv` every rule test skips itself and passes, which proves nothing. `npm ci --prefix tools`
adds ESLint and the other Node analyzers, needed only for JavaScript lint work. Setup takes about ten minutes; the
same commands can go in the cloud environment's setup script so each session starts ready.

For the maintainer: push `detection-gaps` (and with it this file and PLAN.md) before starting a cloud session. A
session clones what GitHub has when it starts and never sees later pushes unless it rebases.

What cloud sessions are for (2026-11-02, after the first one): work that its own tests and a quick check can
judge, and that doesn't need the maintainer's app sets:
- ground-truth research: finding advisories, reading each fix, accepting or rejecting it with a reason, and the
  blind split (PLAN.md step 22). No rule changes in the same pull request.
- self-contained engineering: the benchmark scorer, test helpers, the server-side scan container, tooling.

Not rule changes (new or changed sources, sinks, sanitizers or rules). Whether a rule is good is decided by its
false alarms on the learning-set apps and the maintainer's own projects, which exist only on the maintainer's
machine, so rule work is done in local sessions. A cloud session given a rule topic should say so and stop, or
limit itself to collecting cases and probe files for the local session to use.

Working rules for a cloud session:
- Branch from `detection-gaps` (the session's own branch name, such as `claude/<topic>-<id>`, is fine) and open the
  pull request against `detection-gaps`. Never push to `main` or `detection-gaps` directly.
- Priorities (since 2026-12-19, PLAN.md step 198): web apps in Python (Django, Flask, FastAPI, and the JavaScript
  they ship), JavaScript/TypeScript (Node and front-end frameworks), PHP and C# (ASP.NET), with none waiting for
  another; then Ruby, Rust and C/C++. Always detection of real issues with false alarms as close to zero as
  possible.
- One topic per session, for example "more Python front-end CVE pairs" or "score template-only fixes".
- New sinks, sources or sanitizers for a weakness that already has a rule go into that rule, in its existing file
  (e.g. more Node file APIs into `javascript-taint.yml`'s `codewatch.js.path-traversal`): no copied sources, no
  line reported by two rules, and no extra rule for the summary passes to multiply. A new file,
  `catalog/codewatch/rules/<language>-<topic>.yml` (loaded automatically), is for a new rule or a language with
  none yet; YAML anchors don't cross files, so it defines its own sources and sanitizers. Tests go in their own file,
  `tests/test_<language>_<topic>.py`; `semgrep_vulnerabilities` from `tests/test_detection.py` is the helper.
- Changes to shared files (`python-web.yml`, `javascript-taint.yml`, `core/analyzers/`) are allowed when needed,
  but the pull request has to say what changed there and why.
- Every rule has a test that fails without it, a vulnerable case and a safe look-alike, as in
  `tests/test_detection.py`. Verdict-mode false alarms must stay at 0% on the suites that measure them.
- Checks in a cloud session: `venv/bin/ruff check .`, the full `venv/bin/pytest -q -n auto` (a few minutes), the
  topic's tests each failing without its rule, and quick probes; `devtools.py cases GHSA-...` for a single CVE pair
  is fine. Leave whole benchmark suites and app scans to the maintainer's machine and the nightly run (an hour or
  more, lots of memory, and a container restart loses them); say in the pull request what to measure. Never run a
  blind suite (`cve-pairs-blind-*`); held-out suites are measured, never tuned on.
- Stop a background process by its PID, never `pkill -f` with a pattern: the pattern matches the shell running the
  command and kills it too.
- New ground truth follows PLAN.md step 22: reviewed GitHub advisories with one small fix commit in application
  code, each read and accepted or rejected with a reason, and split before any scan by the fixed rule (blind when
  `int(sha256(id), 16) % 3 == 0`). The blind half goes in its own `"blind": true` suite and is never scanned in
  the session. Before reading a candidate's diff, drop it if its fix commit is already in any suite, blind ones
  included (PR #2 read a blind case's diff that way). Keep GitHub API calls slow (two at a time with pauses): bursts have tripped rate limits before.
- Run `git checkout benchmarks/results` before committing, unless the pull request is about results.
- The pull request says which rules were added, which cases or suites drove them, what the suites measured
  before and after, and which shapes might cause false alarms on ordinary apps, so the nightly run can check
  them. End it with the attribution lines the session provides.
