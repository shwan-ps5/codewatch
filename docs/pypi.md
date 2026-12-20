# codewatch-scan

Security and quality checks for web apps in Python (Django, Flask, FastAPI), JavaScript/TypeScript, PHP and
C# (ASP.NET), built on open-source analyzers (Semgrep with codewatch's own taint rules, ruff, bandit, ESLint,
checkov, detect-secrets, pip-audit and more). It also reads the dependency lockfiles (pip, npm, Composer, NuGet)
for known-vulnerable versions, and flags the misconfigurations a one-line scanner finds on a deployed site: debug
mode on, committed machine keys and connection-string passwords, directory listing, cookies without Secure,
default admin passwords, database dumps in a served folder. It runs locally and uploads nothing.

**Alpha.** The rules are still being written, and the commands and output may change. On real Python CVE fixes it
was never tuned on, it finds about 28% (11 of 40, in verdict mode). Benchmarks, method and caveats are at
[github.com/shwan-ps5/codewatch](https://github.com/shwan-ps5/codewatch#how-well-it-works).

## Install

```bash
pipx install codewatch-scan     # or: pip install codewatch-scan, in a virtualenv
codewatch setup                 # Semgrep and checkov (each in its own venv) and the Node analyzers
```

`codewatch setup` installs every analyzer at the version and hash codewatch is tested with, into
`~/.local/share/codewatch/tools` (`CODEWATCH_TOOLS` moves it). The Node analyzers need Node.js 20 or later.
Linux and macOS; on Windows, use the Docker image from the repository.

Updating: `pipx upgrade codewatch-scan` (then `codewatch setup` again, in case an analyzer's pinned version moved).
New rules come with each release, every week or two; known-vulnerable dependency versions are looked up live on
every check.

## Use

```bash
cd your-repo
codewatch check --all           # every file; issues are listed, blocking ones marked !
codewatch check                 # only the files you changed, and only issues on changed lines block
```

The exit code is 1 when a bug, a vulnerability or a blocker/critical issue blocks, and 2 when an analyzer failed or
isn't installed, so the files weren't fully checked. `codewatch init --hook pre-commit` installs a git hook
that checks each commit's staged files.

The self-hosted server (history, new-code tracking, quality gates) also ships in this package
(`python -m codewatch migrate`, then `python -m codewatch runserver`), but the repository's Docker image is the
easier way to run it.

Licence: MIT.
