# codewatch: instructions for research agents

This file is for AI agents (opencode, Ollama-hosted models and the like) asked to do **research** in this repository:
finding CVE fix pairs that codewatch, a security scanner, can be measured against. Everything you need is here.
Don't ask the maintainer about the rules below. Follow them, and when a case is truly unclear, record it as
`unsure` with your question in the reason column. A later review session answers it.

## What you do and don't do

Do: find advisories, read each fix commit, accept or reject it with a reason, and write the results as candidate
files (below). Then commit them. The gap-notes runner instead explains cases codewatch misses (section 9).

Don't:
- edit `benchmarks/suites.json`, `PLAN.md`, `docs/`, `CLAUDE.md`, rules (`catalog/`), analyzers (`core/`) or tests. A review
  session on the maintainer's desktop checks your candidates and adds the accepted ones to the suites.
- run scans, benchmarks or the test suite. This machine is too slow for that, and the desktop runs them overnight.
- read anything about a blind case after it's split (see "Blind split").
- name the maintainer's private projects or anything from them. This repository is public.

## Setup

```
git checkout detection-gaps && git pull     # not in an unattended run: its script has set the branch up
git config user.name "Shwan"
git config user.email "344055753+shwan-ps5@users.noreply.github.com"
```

Commit only with that identity, never another name or email. You need `gh` (logged in) and `python3`; nothing else.

## 1. Skip what's already been looked at

Before reading any candidate's diff, check it:

```
python3 -I benchmarks/reviewed.py GHSA-xxxx-xxxx-xxxx [more ids or fix commit SHAs]
```

It prints `new` for unseen ids and exits 1 if any is already known (in a suite, accepted, rejected or unsure).
Skip anything known, including when only its fix commit matches. `python3 -I benchmarks/reviewed.py` with no
arguments lists everything known, every other id of a known advisory included (a GHSA's CVE and a CVE's GHSA, from
`~/advisory-database`). Load it once at the start of a batch and filter your candidate list with it, by every id
the candidate has: the same advisory under its other id is not new.

## 2. What to look for

Priorities (changed 2026-12-19, PLAN.md step 198): web applications in every language codewatch covers or is
about to, with none waiting for another:
- Python web apps (Django, Flask, FastAPI) and the JavaScript/templates those apps ship;
- Node and other JavaScript frameworks (Express, Next, Nest, Koa, Fastify, Vue/React front ends);
- PHP apps and CMSs;
- C# web apps (ASP.NET Core, ASP.NET MVC, Razor Pages, Blazor Server, Web Forms; topic 18).
Ruby, Rust and C/C++ come after these. Where a topic says "Python first", that order is history: read the
languages interleaved, newest first, unless the topic is about one language.

Weaknesses (CWE): 22 path traversal, 78/77 command injection, 79 XSS, 89 SQL injection, 94 code injection,
502 deserialization, 601 open redirect, 611 XXE, 918 SSRF, 1336 template injection, 73 external file path.
For Python (PLAN.md step 24) also: 23 and 36 (path variants), 90 LDAP, 113 header injection, 643 XPath, 943 NoSQL,
1333 ReDoS from request data.

Use only advisories that link a fix commit.

### Topic queue

If the maintainer just says "do the next topic", take the first one below not marked done or paused. A topic is finished
when its candidate list, rebuilt and filtered, is empty (one batch is not a topic; topic 3 was marked done on
2026-11-04 with 324 candidates left). Only then mark it `(done YYYY-MM-DD, file name)` in this list and commit that
with your batch. Don't start a topic that isn't
listed. If you have an idea for a new one, write it at the end as `(proposed)` and stop.

One exception to "the first one": topic 16 (new arrivals) is standing and is never marked done. Take it first
once a day: when no `benchmarks/cve-candidates-YYYY-MM-DD-new.*` file for today's date is on the branch, do topic
16; otherwise take the first topic not marked done or paused as usual, and topic 16 again when there is none. If
topic 16's filtered list is empty, write and commit nothing for it, and carry on with the next topic in the same
session.

Already mined, don't repeat: GitHub-reviewed PyPI advisories since 2021 (PLAN.md steps 22-27) and GitHub-reviewed
npm advisories (step 29). Those pools are nearly used up.

1. **Python web apps not published on PyPI.** (done 2026-11-03 after 4 batches, 255 read; the last two yielded 2 and
   2, and what's left is mostly library code.) Apps like these get advisories that GitHub never reviews, so they
   aren't in the PyPI pool. Source: GitHub's advisory database as a git repository, filtered locally with no API
   calls:
   ```
   git clone --depth 1 https://github.com/github/advisory-database ~/advisory-database
   ```
   The files to look at are `advisories/unreviewed/**/GHSA-*.json` (OSV format). Keep the ones published since
   2021 with a CWE from the list above (`database_specific.cwe_ids`) whose `references` hold exactly one
   `https://github.com/OWNER/REPO/commit/SHA` URL. Write that filter as a small Python script in
   `~/codewatch-research/` (your workspace outside the repository), never in the repository. Then drop anything `reviewed.py` already knows, by id or fix SHA. Group what's left by
   repository and get each one's language with GraphQL, 100 repositories per query, one query at a time with two
   seconds between them. Never send one call per repository in parallel: bursts get the account blocked.
   `gh api graphql -f query='{ r0: repository(owner:"O", name:"N") { nameWithOwner primaryLanguage { name }
   isArchived } r1: ... }'`; a null result means the repository is gone or renamed, so skip it. Keep the Python ones, then confirm Django, Flask or FastAPI
   from `requirements*.txt`, `pyproject.toml` or `setup.py` at the fix commit. Many reports are from huntr.dev; that
   doesn't matter. Judge each by section 3. Proposed suites: `cve-pairs-python` (views and handlers) or
   `cve-pairs-python-frontend` (templates and front-end JS); blind ones go in a new blind suite with the next unused
   number (section 4). Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-python-unreviewed.{tsv,json}`.
2. **Node web apps not published on npm.** (done 2026-11-04 after 2 batches, 93 read: every JS/TS candidate whose
   package.json declares one of the frameworks below was read.) Same source and method as topic 1, keeping JavaScript/TypeScript
   repositories with a web server (Express, Koa, Fastify, Nest, Next, Hapi) or a Vue/React front end. Suites:
   `cve-pairs-javascript` or `cve-pairs-javascript-nonhttp`, blind ones in the next unused
   `cve-pairs-blind-javascript-N` (one suite for the whole batch, not one per case) or, for non-HTTP input,
   `cve-pairs-blind-javascript-nonhttp`. Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-javascript-unreviewed.{tsv,json}`.
3. **JavaScript/TypeScript apps without a listed web framework.** (done 2026-11-05, cve-candidates-2026-11-05-javascript-noframework-2.*) Same source and filter as topic 2, but keep the
   non-archived JavaScript/TypeScript repositories that topic 2 skipped because their `package.json` (at the fix
   commit) declares none of its frameworks, or that have no `package.json` at the root (about 380 advisories in
   about 210 repositories on 2026-11-04). Expect Electron and Tauri apps, browser extensions, plain-Node servers
   (`http.createServer`), Discord/Telegram bots, VS Code extensions, static front ends and many libraries. Reject
   libraries and CLI tools whose input is the user's own arguments or files (section 3), as before; a published
   npm package is a library unless the advisory's vulnerable code is an app it ships (a server, a dashboard).
   Suites: request input in server code → `cve-pairs-javascript`; desktop IPC, extension messages, bot and chat
   messages, MCP tool arguments, remote content rendered in a client → `cve-pairs-javascript-nonhttp`. Blind ones:
   one new `cve-pairs-blind-javascript-N` per batch (next unused N) or `cve-pairs-blind-javascript-nonhttp`. Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-javascript-noframework.{tsv,json}`.
4. **PHP web apps.** (paused 2026-11-05 after 5 batches, 300 read: codewatch had no PHP rules yet, so Python
   came first; carried on as topic 10, don't work on it under this number.) Same source and filter as topics 1-3, keeping non-archived repositories whose primary language
   is PHP: applications and CMSs (Laravel, Symfony, CodeIgniter, Yii, Slim, WordPress/Drupal/Joomla themes and
   plugins, plain PHP apps), about 1,100 candidates on 2026-11-04. Reject libraries (Composer packages whose
   advisory is in library code), and fixes in vendored code. Request input is `$_GET`, `$_POST`, `$_REQUEST`,
   `$_COOKIE`, `$_FILES`, `$_SERVER` and the frameworks' request objects. Suites (new; create them as the first
   batch needs them): `cve-pairs-php` for request input, blind ones in `cve-pairs-blind-php-N` (one per batch).
   Templates (Blade, Twig, Smarty) count as source. codewatch has no PHP rules yet, so this is ground truth for
   later work: no scans. Files: `benchmarks/cve-candidates-YYYY-MM-DD-php-unreviewed.{tsv,json}`.
5. **Python web apps, fixes topic 1 couldn't take.** (done 2026-11-05, cve-candidates-2026-11-05-python-second-pass-2.*) Python (Django, Flask, FastAPI) is the priority, and topic 1
   only kept advisories whose references hold exactly one commit URL. Same source, filters and checks as topic 1
   (published since 2021, a CWE from the list, a non-archived Python repository found with GraphQL, Django, Flask
   or FastAPI confirmed at the fix commit, judged by section 3, Python's 5-file/200-line limit), but keep the
   advisories topic 1 dropped for their references, and also GitHub-reviewed PyPI advisories published before
   2021 with one commit URL (about 170 on 2026-11-05, mostly libraries: reject those as section 3 says). The
   references of an unreviewed advisory then hold either:
   - **no commit URL and exactly one pull request** (`https://github.com/OWNER/REPO/pull/N`, about 2,300 in all
     languages). Look the pull requests up with GraphQL, 100 per query, one query at a time with two seconds
     between: `pullRequest(number: N) { merged mergeCommit { oid } commits(first: 2) { totalCount nodes { commit
     { oid } } } }`. Not merged: reject ("pull request not merged"). The fix is the merge commit when it has one
     parent (a squash or rebase merge); for a two-parent merge, the pull request's own commit when it has exactly
     one, otherwise reject ("fix spread over N commits"). `reviewed.py size` must say 1 parent.
   - **several commit URLs, all in one repository** (about 1,100 in all languages). Usually one fix and its
     backports to release branches: take the one on the default branch when the others make the same change.
     When the commits are different parts of one fix, reject ("fix spread over N commits").
   Build the list from all three groups together, newest first, and read from the top, as for any topic. Write
   the fix commit you chose in the entry and say in the TSV which group the advisory came from (`pull request`,
   `several commits`, `reviewed before 2021`). Suites as topic 1: `cve-pairs-python` or `cve-pairs-python-frontend`
   (`cve-pairs-python-nonhttp` for MCP tool, bot or desktop input), blind ones in the next unused
   `cve-pairs-blind-python-N`, `cve-pairs-blind-python-frontend-N` or `cve-pairs-blind-python-nonhttp`. Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-python-second-pass.{tsv,json}`.

6. **Python advisories every earlier pass skipped.** (done 2026-11-06, cve-candidates-2026-11-06-python-skipped-7.*) Python is still the priority, and three groups slipped
   through topics 1 and 5 and the PyPI mining of PLAN.md steps 22-27. All three need a non-archived repository whose
   primary language is Python (GraphQL as in topic 1), and a web framework confirmed at the fix commit as in topic 1.
   One exception to the language rule: a PyPI advisory (`affected` names the PyPI ecosystem) whose repository's
   primary language is JavaScript, TypeScript, Vue or Svelte is kept too (about 20). That is usually a Python web
   app with a large front end. Read it like the others; when the fix is only in templates or front-end JS, the
   suite is `cve-pairs-python-frontend`.
   Counted on 2026-11-06, before dropping what `reviewed.py` knows by fix SHA, and mostly library code:
   - **GitHub-reviewed PyPI advisories published since 2021 that nobody has read** (about 235). Use
     `advisories/github-reviewed/**` in the advisory database, keep a CWE from the list, references in one
     repository, and drop every id and fix SHA `reviewed.py` knows. The references can hold one commit URL, one
     pull request, or several commits. The last two are resolved exactly as in topic 5.
   - **PyPA advisories with no GitHub advisory** (about 140): `git clone --depth 1
     https://github.com/pypa/advisory-database ~/pypa-advisory-database`, then the `vulns/**/PYSEC-*.yaml` files
     (YAML in OSV format) published since 2021 whose `aliases` hold no `GHSA-` id and whose references are in one
     repository. Most have no CWE, so judge the weakness from `details`; keep only those in the list above. The
     PYSEC id is the advisory's id everywhere: in the TSV, the JSON and `reviewed.py --split`.
   - **Advisories in Python repositories whose CWE is missing or outside the list but whose text names one of
     the listed weaknesses** (about 50, reviewed and unreviewed): "cross-site scripting", "SQL injection", "path
     traversal", "command injection", "template injection", "open redirect", "SSRF", "arbitrary file
     read/write/upload", "deserialization", "XXE" or "LDAP injection" in the summary or details. Advisories that
     only mention these as a consequence of something else (missing authorization, a DoS) are rejected.
   Reject without reading the diff when the repository is a framework or library itself: Django, Flask,
   Werkzeug, Jinja, Starlette, FastAPI, LangChain, NLTK, vLLM, Mistune, sqlparse, Ansible and the like, or Apache
   Airflow providers. A CMS or app that is also published on PyPI (Wagtail, NetBox, Home Assistant, Frappe,
   pgAdmin, web2py, Invenio modules) is an app: read it. Build the list from all three groups together, newest
   first, and read from the top. Say in the TSV which group each advisory came from (`reviewed unread`, `pypa
   only`, `cwe by text`). Suites as topic 5. Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-python-skipped.{tsv,json}`.
7. **JavaScript advisories every earlier pass skipped.** (done 2026-11-08, cve-candidates-2026-11-08-javascript-skipped-6.*) Start only when topic 6 is done. Same method as topic 6
   for non-archived repositories whose primary language is JavaScript, TypeScript, Vue or Svelte, leaving out the
   PyPI advisories topic 6 takes. Counted on 2026-11-06:
   - **GitHub-reviewed npm advisories published since 2021 that nobody has read** (about 240): one commit URL
     (about 120), one pull request, or several commits, resolved as in topic 5. Most are library code: reject
     those as section 3 says.
   - **Unreviewed advisories that topics 2 and 3 couldn't take** (about 170): one pull request or several
     commits, resolved as in topic 5 (about 130), and single-commit ones that neither topic read (about 40).
   Keep apps as topics 2 and 3 describe them (a web server, a front end, Electron, an extension, a bot). Build the
   list from all groups together, newest first. Say in the TSV which group each came from (`reviewed unread`,
   `pull request`, `several commits`, `single commit`). Suites as topics 2 and 3. Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-javascript-skipped.{tsv,json}`.
8. **Python: the weaknesses with too few cases.** (paused 2026-11-08 after 4 batches, 240 read, 1 accepted: the
   pool is mostly library code; topic 9 replaces it) Start only when topic 7 is done. The Python suites hold 26 path
   traversal cases but only a handful, or none, of these: command injection (77, 78), code injection (94, 95),
   deserialization (502), XXE (611), SSRF (918), template injection (1336), LDAP (90), header injection (113),
   XPath (643), NoSQL (943) and ReDoS from request data (1333). Keep only advisories with one of these CWEs, or
   with none of them but a summary or details naming one (as in topic 6). Sources and reference handling as topic
   6 (reviewed and unreviewed GitHub advisories since 2021, PYSEC with no GHSA alias; one commit, one pull
   request or several commits in one repository), in non-archived repositories whose primary language is Python
   (about 430 on 2026-11-07, mostly library code). Two filters are wider than topic 6's, for these weaknesses
   only:
   - **The framework may be declared anywhere in the repository**, not just at the root: `backend/requirements.txt`,
     `server/pyproject.toml`, `apps/api/setup.py` and the like (search the tree at the fix commit with
     `gh api repos/O/R/git/trees/SHA?recursive=1`, then fetch only the dependency files you need). The vulnerable
     code must be in that app.
   - **More frameworks count:** Django, Flask, FastAPI, Starlette, Litestar, Quart, Falcon, Pyramid and Bottle
     (still not Tornado, aiohttp, Gradio or Streamlit). Agent and MCP servers count too when the input is a tool
     argument or a message from a chat channel: suite `cve-pairs-python-nonhttp`, as in section 3.
   Reject library code as always (vLLM, LangChain, NLTK, Keras, picklescan, GitPython, Ansible and the like).
   Say in the TSV which filter let each one in (`root framework`, `nested framework`, `other framework`,
   `agent tool`). Suites as topic 5. Files: `benchmarks/cve-candidates-YYYY-MM-DD-python-thin.{tsv,json}`.

9. **Python NoSQL injection.** (done 2026-11-08, cve-candidates-2026-11-08-python-nosql.*; the whole 123-candidate pool
   was read in one pass and gave 1 case: 16 are Python repositories, all libraries, and the rest are not Python.) codewatch has a Python NoSQL rule (PLAN.md step 57) and no ground truth for it.
   Wanted: advisories where request data reaches a MongoDB query (operator injection such as `{"$ne": null}`
   from a JSON body, `$where`, `$regex` built from input), a DynamoDB expression or PartiQL statement, or another
   document store's query (Elasticsearch query DSL, CouchDB Mango, Redis commands built from input), in Python
   application code. Sources, both:
   - GitHub advisories (reviewed and unreviewed, any date) with CWE-943, or with no CWE-943 but a summary or
     details naming MongoDB, Mongo, pymongo, motor, mongoengine, DynamoDB, NoSQL, `$where`, `$ne` or operator
     injection; PYSEC entries with no GHSA alias, searched the same way.
   - Unlike topics 6 and 8, **the repository's primary language may be anything**: Flask/Django/FastAPI back ends
     beside a React or Vue front end often report JavaScript or TypeScript. What counts is that the vulnerable
     file in the fix commit is Python, in an app using one of topic 8's frameworks (declared anywhere in the
     tree), or an agent or MCP server's tool input (suite `cve-pairs-python-nonhttp`).
   Reject library and ODM code (pymongo, mongoengine, Beanie, motor, Flask-PyMongo themselves, Eve and the like)
   as always. This pool is expected to be small: read it to the end, and if the first full pass finds fewer than
   5 candidates worth a review, say so in the JSON's `method` and stop the topic rather than widen it on your own.
   Suites as topic 5 (`cve-pairs-python`, or `cve-pairs-python-nonhttp`). Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-python-nosql.{tsv,json}`.

10. **PHP web apps, carried on from topic 4.** (done 2026-11-16, cve-candidates-2026-11-16-php-7.*: rebuilt and
   filtered the list to 48 candidates, read all of them in one batch, 12 accepted; the list is used up.) Topic 4's five batches of 2026-11-05
   (`cve-candidates-2026-11-05-php-unreviewed*`, 300 read, held for review) left about 800 candidates. Same source, filter and rules as topic 4: GitHub
   advisories (reviewed and unreviewed) whose one fix commit is in a non-archived repository with PHP as its primary
   language; applications and CMSs (Laravel, Symfony, CodeIgniter, Yii, Slim, CakePHP, WordPress/Drupal/Joomla
   themes and plugins, plain PHP apps). Reject libraries (Composer packages whose advisory is in library code)
   and fixes in vendored code. Request input is `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER`
   and the frameworks' request objects (`$request->input()`, `$request->get()`, `Request::input()`, `$this->input`
   and the like); templates (Blade, Twig, Smarty) count as source. Size: the limit for other languages (3 source
   files, 120 lines; `reviewed.py size` without `--python`). Weaknesses: any the topic-4 batches took (SQL
   injection, XSS, command injection, path traversal and file inclusion, SSRF, open redirect, unsafe
   deserialization, unrestricted upload, XXE, code injection); skip CSRF-only, missing-authorization and
   business-logic advisories, as everywhere else. codewatch has no PHP rules yet, so this is ground truth for
   later work: no scans. Suites: `cve-pairs-php` for request input; blind ones in `cve-pairs-blind-php-N`, one per
   batch, numbered on from the highest `cve-pairs-blind-php-N` already in `suites.json` (17 on 2026-11-10).
   Files: `benchmarks/cve-candidates-YYYY-MM-DD-php.{tsv,json}`. When
   the list is used up, mark this topic done as usual.

11. **Python web app CVEs with no GitHub advisory.** (done 2026-11-13 after 4 batches, cve-candidates-2026-11-13-python-nvd-4.*; it was taken before topic 10.) Every earlier Python
   topic read GitHub's advisory database and PYSEC, and topic 8 found that pool nearly used up (1 accepted of 240).
   Many CVEs in Python apps never got a GitHub advisory, and datasets such as CVEfixes and MoreFixes (2024) collect
   their fix commits from NVD's references. Source: the CVE list as a git repository, filtered locally with no API
   calls:
   ```
   git clone --depth 1 https://github.com/CVEProject/cvelistV5 ~/cvelistV5
   ```
   The files are `cves/YEAR/*/CVE-*.json` (CVE JSON 5). Keep CVEs published since 2021 whose references (in
   `containers.cna` and any `containers.adp`) hold exactly one `https://github.com/OWNER/REPO/commit/SHA` URL, and
   drop every CVE that is an alias of a GitHub advisory or PYSEC entry: collect the `aliases` of all
   `advisories/**/GHSA-*.json` in a fresh clone of `github/advisory-database` (topic 1) and of PyPA's
   `advisory-database` (`vulns/**/PYSEC-*.yaml`), and skip any CVE named there. Write the filter in
   `~/codewatch-research/`, never in the repository. Then drop anything `reviewed.py` already knows, by id or fix
   SHA. Get each repository's language with GraphQL as topic 1 does (100 per query, one at a time, two seconds
   apart), keep non-archived Python repositories, and confirm one of topic 8's frameworks (Django, Flask, FastAPI,
   Starlette, Litestar, Quart, Falcon, Pyramid, Bottle; declared anywhere in the tree, as in topic 8) at the fix
   commit. CWEs: any section 3 takes (the CVE's `problemTypes`, or its description when it has none); the gaps
   this topic is for are XSS in templates and front-end JS, SSRF, open redirect and command injection, so say in
   the TSV when a case is one of them. Reject library code as always. The id is the CVE id (`CVE-YYYY-NNNNN`):
   `reviewed.py --split CVE-...` splits it as it does an advisory, and the suite entry's `id` and `cve` are both
   the CVE id. Suites as topic 5 (`cve-pairs-python`, `cve-pairs-python-frontend` or `cve-pairs-python-nonhttp`);
   blind ones in the next unused `cve-pairs-blind-python-N`, one per batch. If the first full filter leaves fewer
   than 30 candidates, read them all, say so in the JSON's `method` and mark the topic done. Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-python-nvd.{tsv,json}`.

12. **JavaScript/TypeScript app CVEs with no GitHub advisory.** (done 2026-11-15, cve-candidates-2026-11-15-javascript-nvd-2.*; it was taken before topic 10.) Topic 11's
   method for JavaScript: it accepted 12% of what it read, against well under 1% for the advisory database's last
   topics, and JavaScript is where codewatch misses most (path traversal, SSRF and open redirect in web apps;
   anything outside an HTTP handler). Source, filter and id handling as topic 11: CVEs since 2021 in
   `CVEProject/cvelistV5` with exactly one `https://github.com/OWNER/REPO/commit/SHA` reference, no alias of a
   GitHub advisory, dropped when `reviewed.py` knows the id or fix SHA; write the filter in
   `~/codewatch-research/`. Get each repository's language with GraphQL as topic 1 does and keep non-archived
   JavaScript or TypeScript repositories. Keep apps as topics 2 and 3 describe them: a web server (Express, Koa,
   Fastify, Nest, Next, Hapi, plain `http.createServer`), a Vue/React/Angular/Svelte front end, an Electron or
   Tauri app, a browser or VS Code extension, a bot, an agent or MCP server; reject libraries and CLI tools whose
   input is the user's own arguments or files (section 3), as before. CWEs: any section 3 takes; say in the TSV
   when a case is path traversal, SSRF, open redirect or command injection, the gaps this topic is for. The id is
   the CVE id (`reviewed.py --split CVE-...`). Suites: `cve-pairs-javascript` (web apps) or
   `cve-pairs-javascript-nonhttp` (desktop, extension, bot, agent and MCP tool input); blind ones in the next unused
   `cve-pairs-blind-javascript-N`, one per batch. If the first full filter leaves fewer than 30 candidates, read
   them all, say so in the JSON's `method` and mark the topic done. Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-javascript-nvd.{tsv,json}`.

13. **Front ends of Python web apps whose repository GitHub doesn't call Python.** (done 2026-11-16,
    cve-candidates-2026-11-16-python-frontend.*: the whole filtered list, 39 candidates, was read in one batch,
    5 accepted; the list is used up) Every
   Python topic kept repositories whose primary language is Python, and the JavaScript topics kept JS/TS servers,
   so a Django, Flask or FastAPI app with a large front end (GitHub calls it TypeScript, JavaScript, Svelte, Vue or
   HTML) fell between them. Their templates and shipped JS are what `cve-pairs-python-frontend` measures, and it is
   the weakest Python suite (PLAN.md, open items). Sources, both filtered locally with no API calls, merged and
   deduplicated (a CVE that is an alias of an advisory counts once, under the advisory's id): GitHub's advisory
   database, reviewed and unreviewed (`advisories/**/GHSA-*.json`, as topic 1), and `CVEProject/cvelistV5` (as topic
   11). Keep entries published since 2021 with a CWE from section 2 whose references hold exactly one
   `https://github.com/OWNER/REPO/commit/SHA` URL; write the filter in `~/codewatch-research/`, then drop anything
   `reviewed.py` knows by id or fix SHA. Get each repository's language with GraphQL as topic 1 does and keep
   non-archived repositories whose primary language is TypeScript, JavaScript, Svelte, Vue, HTML or CSS. Keep a
   candidate only when the tree at the fix commit declares a Python web framework (Django, Flask, FastAPI,
   Starlette, Litestar, Quart, Falcon, Pyramid, Bottle; in `requirements*.txt`, `pyproject.toml`, `setup.py` or
   `setup.cfg` anywhere in the tree, as topic 8), and the fix is in that app's own code: its templates (Django,
   Jinja), its front-end JS/TS/Vue/Svelte, or its Python views. Reject vendored, bundled or minified files and
   generated code, as always. Section 3 still decides: the value has to come from the request (query string, path,
   form, headers, cookies, `location`, `postMessage`) in code the fix or its scope shows; a value from an API
   response or the database is stored data. Say in the TSV which side the fix is on (`template`, `front-end JS`
   or `Python view`). Suites: `cve-pairs-python-frontend` (templates and front-end JS) or `cve-pairs-python` (a
   Python view); blind ones in the next unused `cve-pairs-blind-python-N`, one per batch. The id is the advisory's
   GHSA id, or the CVE id when there is no advisory (`reviewed.py --split CVE-...`). If the first full filter leaves
   fewer than 30 candidates, read them all, say so in the JSON's `method` and mark the topic done. Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-python-frontend.{tsv,json}`.

14. **Python and JavaScript/TypeScript web app CVEs from before 2021.** (done 2026-11-18, cve-candidates-2026-11-18-oldweb.*) Every topic so far kept
   entries published since 2021, and the GitHub and CVE-list pools since then are read to the bottom for Python and
   JS/TS apps (topic 13's whole filtered list was 39). The years before are untouched apart from topic 5's
   reviewed PyPI advisories with one commit URL. The gaps this topic is for, measured on 2026-11-17 (PLAN.md step
   80): XSS in Python templates and front-end JS (cve-pairs-python-frontend 4 of 31 found) and in JS/TS apps (2 of
   18), open redirect and command injection in Python apps, SSRF and path traversal in JS/TS apps. Say in the TSV
   when a case is one of them. Sources, both filtered locally with no API calls, merged and deduplicated (a CVE that
   is an alias of an advisory counts once, under the advisory's id):
   - `CVEProject/cvelistV5` (as topic 11): CVEs with `datePublished` before 2021-01-01 (the oldest are about 2014)
     whose references (`containers.cna` and any `containers.adp`) hold exactly one
     `https://github.com/OWNER/REPO/commit/SHA` URL, with a CWE from section 2 in `problemTypes`, or none but a
     description naming one of section 2's weaknesses (as topic 6's "cwe by text"). Counted on 2026-11-17: about
     1,300 in all languages, of which roughly 45 in Python, 150 in JS/TS and 30 in HTML/CSS repositories, and 150
     whose repository language nobody has looked up yet.
   - GitHub-reviewed advisories (`advisories/github-reviewed/**`) published before 2021 for the PyPI and npm
     ecosystems, with a CWE from section 2 and references in one repository (one commit URL, one pull request or
     several commits, resolved as in topic 5). About 55 PyPI and 205 npm that nobody has read, mostly library
     code: reject those as section 3 says.
   Write the filter in `~/codewatch-research/`, then drop anything `reviewed.py` knows by id or fix SHA. Get each
   repository's language with GraphQL as topic 1 does (100 per query, one at a time, two seconds apart) and keep
   non-archived repositories whose primary language is Python, or JavaScript, TypeScript, Vue, Svelte, HTML or CSS.
   **Python first**: read every Python candidate (and every JS/TS/HTML repository that declares a Python web
   framework, as topic 13 checks) before any JavaScript one; within each group, newest first. Keep apps only:
   - Python: one of topic 8's frameworks (Django, Flask, FastAPI, Starlette, Litestar, Quart, Falcon, Pyramid,
     Bottle) declared anywhere in the tree at the fix commit, as topic 8 checks. Suites as topic 13
     (`cve-pairs-python`, `cve-pairs-python-frontend`, or `cve-pairs-python-nonhttp`); blind ones in the next
     unused `cve-pairs-blind-python-N`, one per batch.
   - JS/TS: apps as topics 2, 3 and 12 describe them (a web server, a front end, Electron, an extension, a bot, an
     agent or MCP server). Suites as topic 12 (`cve-pairs-javascript` or `cve-pairs-javascript-nonhttp`); blind
     ones in the next unused `cve-pairs-blind-javascript-N`, one per batch.
   Old code is fine when its framework still works the same way (Django 1.x views and templates, Express 4,
   jQuery front ends). Reject a fix that only bumps a bundled library, or that touches only minified or generated
   files, as always. A batch may mix Python and JS/TS once the Python candidates run out; the id is the GHSA id or,
   with no advisory, the CVE id (`reviewed.py --split CVE-...`). Say in the JSON's `method` how many candidates of
   each language were left. Files: `benchmarks/cve-candidates-YYYY-MM-DD-oldweb.{tsv,json}`.

15. **PHP web app CVEs from before 2021.** (done 2026-11-18, cve-candidates-2026-11-18-php-old-4.*) Topic 10's
   method for the years it didn't read: CVEs in `CVEProject/cvelistV5` with `datePublished` before 2021-01-01, and
   GitHub-reviewed Packagist advisories published before 2021, filtered exactly as topic 14 (one GitHub commit, a
   section 2 CWE or a description naming one; references in one repository for advisories), dropped when
   `reviewed.py` knows the id or fix SHA. Counted on 2026-11-17: about 530 CVEs in repositories whose primary
   language is PHP that nobody has read, and about 45 Packagist advisories. Keep non-archived PHP repositories and
   apply topic 10's rules: applications, CMSs and their themes and plugins, not libraries; request input as topic 10
   lists it; the size limit for other languages (3 source files, 120 lines); the same weaknesses. codewatch has
   PHP rules now (PLAN.md step 73 on), but this is still ground truth: no scans. Read newest first. Suites:
   `cve-pairs-php`; blind ones in `cve-pairs-blind-php-N`, one per batch, numbered on from the highest already in
   `suites.json` (34 on 2026-11-17). Files: `benchmarks/cve-candidates-YYYY-MM-DD-php-old.{tsv,json}`.

16. **New arrivals (standing; never marked done).** (queued 2026-11-17) Each topic was marked done the day its list
   was read to the bottom, and nothing went back for what was published after. GitHub publishes about 100-140
   advisories a week with a section 2 CWE and one fix commit in one repository (all languages, libraries
   included), and on 2026-11-17 about 190 from November and 150 from October had never been read. Take this topic
   as the exception above says. Sources, both filtered locally with no API calls after a `git pull` of each clone,
   merged and deduplicated (a CVE that is an alias of an advisory counts once, under the advisory's id): GitHub's
   advisory database, reviewed and unreviewed (as topic 1), and `CVEProject/cvelistV5` (as topic 11). Keep entries
   published in the **last 60 days** (NVD often adds the CWE and the fix-commit link days or weeks after a CVE is
   published, so a fixed window that looks back catches them; `reviewed.py` drops what an earlier day read), with
   a CWE from section 2 (or none but a description naming one, as topic 6's "cwe by text") and references in one
   repository: one commit URL, one pull request or several commits, resolved as in topic 5. Drop anything
   `reviewed.py` knows by id or fix SHA. Get each repository's language with GraphQL as topic 1 does and keep
   non-archived repositories whose primary language is Python, JavaScript, TypeScript, Vue, Svelte, HTML, CSS,
   PHP or C# (since 2026-12-19). Then judge each by the topic that owns its kind, with that topic's rules, suites
   and blind suites:
   - Python apps (a framework from topic 8 declared anywhere in the tree), and JS/TS/HTML repositories that
     declare one: topic 13 (`cve-pairs-python`, `cve-pairs-python-frontend`, `cve-pairs-python-nonhttp`; blind in
     the next unused `cve-pairs-blind-python-N`);
   - JS/TS apps: topic 12 (`cve-pairs-javascript`, `cve-pairs-javascript-nonhttp`; blind in the next unused
     `cve-pairs-blind-javascript-N`);
   - PHP apps: topic 10 (`cve-pairs-php`; blind in the next unused `cve-pairs-blind-php-N`);
   - C# web apps: topic 18 (`cve-pairs-csharp`; blind in the next unused `cve-pairs-blind-csharp-N`).
   One blind suite per language per batch. Read the languages interleaved, newest first (since 2026-12-19; it was
   Python first), so that none waits behind another; at most about 60, as any batch. Say in the TSV which language group each came from and in the JSON's `method`
   the window's dates and how many candidates were left per language. Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-new.{tsv,json}`.

17. **Security fixes with no advisory or CVE (silent fixes), Python web apps first.** (done 2026-11-23,
   cve-candidates-2026-11-23-silent-3.*: every phrase searched for every month 2021-01..2026-11 and no framework
   candidate left unread; the 2,186 rows left are repositories that declare no topic-8 framework. New months are
   for the weekly upkeep, not this queue.) (queued 2026-11-20) Topic
   16's daily lists are now mostly libraries, and every earlier source was an advisory or a CVE. Many apps fix a
   vulnerability in an ordinary commit and publish nothing. Source: GitHub's commit search
   (`gh api -X GET search/commits -f q='...'`; 30 searches a minute at most, keep them 2 s apart, as section 7),
   one search per phrase and per month since 2021-01 (a search returns at most 1,000 commits, so slice by
   `committer-date:YYYY-MM-01..YYYY-MM-31`). Phrases, quoted: "xss", "cross-site scripting", "open redirect",
   "path traversal", "directory traversal", "zip slip", "ssrf", "server-side request forgery", "sql injection",
   "command injection", "code injection", "template injection", "ldap injection", "unsafe redirect",
   "escape user input", "security fix". Since 2026-11-22 also these, aimed at the largest measured gap (XSS in
   the templates and front-end JavaScript of Python web apps, 27 of 31 cases missed; PLAN.md open items):
   "innerhtml", "dom xss", "stored xss", "reflected xss", "html injection", "escape html", "escapehtml",
   "mark_safe", "autoescape", "|safe", "sanitize html", "dompurify". Search these first, for every month already
   collected and then with the other phrases as the topic goes back; read their candidates before the rest of a
   batch, and put a fix that changes only templates or JS files in `cve-pairs-python-frontend`. Keep commits whose repository (GraphQL as topic 1, 100 per query, cached)
   is not archived, not a fork, has 200 stars or more, and has Python as its primary language; JS/TS repositories
   that declare a topic 8 framework count too (front ends of Python apps, as topic 13). Then confirm a topic 8
   framework at the fix commit, as topic 8 does. Drop: security tools, scanners, CTFs, labs, write-ups and course
   material (the repository's description or README says so); commits by bots; merges (read the merged branch's
   commits instead and take the one that holds the fix); anything `reviewed.py` knows by SHA. Newest first.
   No advisory vouches for these, so the fix itself has to show the vulnerability. Accept only when the commit
   message, its pull request or a linked issue calls it a security fix (or names the weakness), **and** the
   vulnerable side visibly lets request input (or an agent tool argument, for -nonhttp) reach the sink in the
   project's own code, with section 3's rules and size limits otherwise unchanged. Reject a hardening change with no
   reachable input (a new header, a dependency bump, a stricter setting), and say why in the TSV as usual.
   When the commit message, its pull request or a linked issue names an advisory or CVE ("GHSA-...", "CVE-..."),
   look it up before reading the diff (`gh api repos/OWNER/REPO/security-advisories/GHSA-...`, the advisory
   database, the CVE list): a published one is the case's id, filtered and split like any advisory (drop it if
   `reviewed.py` knows it); only an unpublished one (404) leaves the case under its FIX id, noted in the TSV. Fireshare
   GHSA-j6gq was read as a FIX id though its repository advisory was public, and had to be dropped (PLAN.md step 110).
   Id: `FIX-OWNER-REPO-SHA12` (the repository's owner and name as GitHub spells them, then the fix commit's first
   12 hex characters), used as the advisory id everywhere: `reviewed.py --split FIX-...` splits it, and the suite
   entry's `id` is it, with no `cve` field. CWE: the one the fix shows (section 2's list), named in the TSV. Suites
   as topic 13 (`cve-pairs-python`, `cve-pairs-python-frontend`, `cve-pairs-python-nonhttp`); blind ones in the
   next unused `cve-pairs-blind-python-N`, one per batch. Files: `benchmarks/cve-candidates-YYYY-MM-DD-silent.{tsv,json}`
   (then `-silent-2` and so on the same day). Say in the JSON's `method` which phrases and months were searched
   and how many commits each filter left, so the review can see how much is left.
   **Searches are kept between runs** (the search API's limits make them the slow part; a run is stopped after
   2 hours). Keep every result in the one store `~/codewatch-research/t17_raw.json` (`items`, plus `done`: the
   `phrase|month` keys fully searched), written after every page, and never search a `done` key again. Run the
   collector in the foreground, a month at a time, not as a background job the session waits on. Stop collecting
   after about an hour, or as soon as about 60 unread candidates pass the filters, and read what is there: a batch
   from already-collected months is a full batch. If a run collects but reads nothing, commit nothing; the next run
   carries on from the store.

18. **C# web apps (ASP.NET).** (done 2026-12-20 after 3 batches, 142 read: cve-candidates-2026-12-20-csharp-3.*) codewatch has no C# rules yet: this is
   ground truth for that work, as topic 4 was for PHP, so no scans. Source: GitHub advisories, reviewed and
   unreviewed (as topic 1), and `CVEProject/cvelistV5` (as topic 11), all dates, newest first, whose one fix commit
   (or pull request, resolved as in topic 5) is in a non-archived repository with C# as its primary language. Keep
   applications: a project file referencing `Microsoft.AspNetCore.*` or `Microsoft.NET.Sdk.Web`, or classic ASP.NET
   (`System.Web`, `.aspx`/`.cshtml`/`.ascx` pages, `Global.asax`). Reject libraries (a NuGet package whose
   advisory is in library code; the repository publishes it as a package and the fix is in the package's code),
   desktop and game code, and fixes in vendored code. Request input: action method parameters of a `Controller`/
   `ControllerBase` class (with or without `[FromQuery]`, `[FromBody]`, `[FromForm]`, `[FromRoute]`,
   `[FromHeader]`), Razor Pages handler parameters and `[BindProperty]` properties, minimal-API handler parameters
   (`app.MapGet("/x", (string q) => ...)`), `Request.Query`, `Request.Form`, `Request.Cookies`, `Request.Headers`,
   `Request.RouteValues`, `HttpContext.Request`, and classic `Request.QueryString`, `Request.Form`, `Request["x"]`
   and Web Forms control values (`TextBox.Text`). Sinks: `SqlCommand`/`ExecuteSqlRaw`/`FromSqlRaw`/Dapper with a
   built string, `Process.Start`, `File.*`/`Path.Combine`/`FileStream`, `@Html.Raw`/`HtmlString`/`MarkupString`,
   `Redirect(...)` (not `LocalRedirect`), `HttpClient` URLs, `XmlDocument`/`XmlReader` with a resolver,
   `BinaryFormatter`/`TypeNameHandling` deserialization, Razor compiled from a string. Weaknesses: section 2's.
   Size: the limit for other languages (3 source files, 120 lines; `reviewed.py size` without `--python`); C# test
   projects are usually named `*.Tests`/`*.UnitTests`, which the size check doesn't recognise, so leave their files
   out of the count by hand and say so. Suites: `cve-pairs-csharp`; blind ones in `cve-pairs-blind-csharp-N`, one per
   batch, numbered on from the highest already in `suites.json` (1 on 2026-12-19). Files:
   `benchmarks/cve-candidates-YYYY-MM-DD-csharp.{tsv,json}`. When the list is used up, mark this topic done.

A batch is at most about 60 advisories read. Stop there, or when the maintainer gives a time, even mid-topic.

**Carrying on a topic** doesn't depend on anything an earlier session did. Rebuild the topic's candidate list from
its source, drop everything `reviewed.py` already knows (by id or fix SHA), sort what's left by published date,
newest first (then by id), and read from the top. That's always the next batch: there's no position to remember.
Topic 17 is the exception: its searches are kept in a store (topic 17).
Say in the JSON's `method` how many candidates were left after filtering, so the review can see how much of the
topic remains.

## 3. Accept or reject: the rules (PLAN.md steps 22 and 24)

Accept only when **all** of these hold:
- **Exactly one fix commit** is linked, and it fixes this advisory (not a different one).
- **Small**, not counting tests, docs, changelogs, lockfiles, `package.json` and similar manifests:
  - JavaScript and other languages: at most **3 changed source files** and **120 changed lines**.
  - Python: the same, or up to **5 files and 200 lines** if the vulnerable flow is still clear from the diff
    (step 24). Say in the reason when a case uses that wider limit.
  Measure it with this command; don't estimate:
  ```
  python3 -I benchmarks/reviewed.py size OWNER/REPO SHA            # JavaScript and other languages
  python3 -I benchmarks/reviewed.py size OWNER/REPO SHA --python   # Python's wider limit
  ```
  It skips test, doc and manifest files and ignores whitespace-only changes (re-indented code), then says
  `within` or `OVER`. Copy its last line into the reason. `OVER` means reject, and so does more than one parent
  (a merge commit). Run it only for candidates that pass every other rule, so most never need the API call.
- **Application code**: the bug is in the project's own app code, not in a library or framework it ships or is
  (Django's ORM, urllib3, a sanitizer package, a UI component library).
- **A visible flow**: data from an HTTP request (query, body, path, headers, cookies, uploaded file names) reaches
  a dangerous call (file open/delete, shell, SQL string, `eval`, HTML output, redirect, outbound fetch...) in the
  code the fix touches, and the fix changes that flow (escaping, parameterising, validating, using an argument
  list...).

Reject, and say which reason applies:
- library or framework code; fix too large; several fix commits; the fix mixes in unrelated changes
- stored data with no request path in sight: rendered later from the database, or taken from a job, workflow or
  run context, even when a user first sent it through the API (e.g. Skyvern GHSA-57gg)
- an existing validator, denylist or regex made stricter: a gap no scanner rule can see. But a check *added*
  where the code had none (a same-origin test before a redirect, a containment check before open(), escaping
  before output) is the fix scanners look for: that passes this rule. Example: CowAgent GHSA-2xj7 added the first
  host check before an agent tool fetched a URL. That is an added check, so it passes; the source is a tool
  argument, so it goes in the `-nonhttp` suite.
- a settings flag or default changed (e.g. turning raw HTML off in a Markdown renderer)
- missing authentication or authorization (CWE-862/863/639)
- races: DNS rebinding, TOCTOU
- Tornado, aiohttp, Gradio and Streamlit apps (Quart, Starlette, Flask-RESTful and Flask-AppBuilder count as
  Flask/FastAPI); test-only fixes; CLI-only tools
- the advisory's fix commit doesn't match its description

Decisions the reviews have made, applied the same way every time (each rejected cases you might otherwise accept):
- **The source isn't in the diff**: the vulnerable function gets the value as an argument and the request is read
  in a file the fix doesn't touch. Accept it when you can follow the value from that request read to the sink
  (name the file in `flow`), and put that file's directory in `scope` too, so the scan sees the source (step 180;
  it replaces step 101's rejection, which was about archive values, the next rule). Reject it when you can't
  find where the request is read.
- **Values from inside an uploaded archive** (member names, files or fields parsed out of an import or package):
  reject (Dolibarr GHSA-7pjv step 88, blueking-paas step 110).
- **A redirect to the Referer or `document.referrer`**: only the linking site chose it, so it isn't an open
  redirect. Reject (cg GHSA-w228 step 108, langwatch step 110).
- **A feature whose job is to use what an admin or operator enters** (a node URL an admin adds, a configured
  endpoint): fetching or opening that value isn't the bug. Reject (OpenClaw GHSA-f7fh step 50, VibeNVR step 110).
- **The dangerous call is inside a library** even though the app passes it the request value, and the app's fix
  is a validator in front: library code. Reject (gramps-web-api step 110).
- **A check replaced by a better one**, including after a CodeQL or linter alert, a post-check rewrite, or a
  Windows-only path guard: an existing validator made stricter. Reject (OctoPrint, local-deep-research step 110).
- **A fix commit that names an advisory or CVE**: look that id up before reading the diff and use it (filter,
  split and record under it); see topic 17.

**Not an HTTP request** (repository config read by a bot, desktop/Electron IPC, chat-protocol ids, files on disk):
accept only if it passes every other rule, and set the suite to `cve-pairs-javascript-nonhttp` (or
`cve-pairs-python-nonhttp`). Never put these in the web suites.

Proposed suite for accepted open cases: `cve-pairs-python` (Python views/handlers), `cve-pairs-python-frontend`
(the templates and front-end JS of a Python web app: use it whenever the fix changes only templates or JS files), `cve-pairs-javascript` (Node/JS web apps), or the
`-nonhttp` ones above.

## 4. Blind split

Decide accept/reject first. Then, for each accepted case, run the split **before writing anything about it**:

```
python3 -I benchmarks/reviewed.py --split GHSA-xxxx-xxxx-xxxx
```

- `open`: write the flow in the reason column, as in the examples below.
- `blind`: the reason is exactly `accepted; reason withheld so the case stays blind`. Don't describe its flow,
  files or fix anywhere: not in the reason, the JSON, the commit message or your chat summary. Its suite is the
  highest-numbered existing `cve-pairs-blind-<language>-N` for its language and kind (for example
  `cve-pairs-blind-python-27`, `cve-pairs-blind-python-nonhttp`, `cve-pairs-blind-php-36`); don't start a new one,
  whatever a topic says about "the next unused N" (reviews merged every new one back, step 88).
  `python3 -I benchmarks/reviewed.py | grep blind` shows the ones in use.

Rejected cases are never split. Write their reasons in full.

Before writing an `unsure` row, run the split too. `open`: write the question in full. `blind`: a question would
describe the case, so decide it yourself; if you can't, reject it with the reason `could not decide; the split makes
it blind` and nothing about its flow. The push check refuses a batch with a blind `unsure` row that says more.

When several accepted advisories share one fix commit and any of them is blind, reject the open ones with the
reason `same fix commit as a blind case`: scanning an open case scans its fix, which would expose the blind
one. The push check refuses a batch that keeps them.

## 5. Output

Two files per batch, named `benchmarks/cve-candidates-YYYY-MM-DD-<topic>.tsv` and `.json`.

The TSV has one row per advisory you read, rejections included (that's how the next agent knows to skip it).
Tab-separated, two `#` comment lines, then a header:

```
# <what this batch is>, YYYY-MM-DD. One line per advisory read. Research only: not reviewed or scanned yet.
# Accepted cases are split by int(sha256(id), 16) % 3 == 0 (blind); blind reasons are withheld.
repo	id	cwe	decision	suite	reason
archesproject/arches	GHSA-gmpq-xrxj-xh8m	89	accept	cve-pairs-python	Arches (Django): a request GET parameter reaches string-formatted SQL in get_child_edges; the fix parameterizes the query.
airbnb/knowledge-repo	GHSA-xmw7-848p-p95w	79	reject		escapes at storage; the XSS is rendered later from the database
```

`decision` is `accept`, `reject` or `unsure`. `repo` is `owner/name`. Several CWEs are comma-separated.

The JSON holds the suite entries for accepted cases (blind ones too, because the review session needs them), in
the shape `benchmarks/suites.json` uses:

```json
{"batch": "...", "status": "research only: not reviewed or scanned",
 "accepted": [{"id": "GHSA-...", "suite": "cve-pairs-python",
               "entry": {"id": "GHSA-...", "cve": "CVE-...", "repo": "https://github.com/owner/name.git",
                         "fix": "<full 40-char sha>", "cwe": [89], "license": "MIT",
                         "summary": "<the advisory's title>", "scope": ["path/of/the/changed/dir"]},
               "flow": "<open cases only: request source -> sink -> what the fix changed>",
               "fix_size": "<files and lines you measured>"}]}
```

For blind cases, leave out `flow` and `fix_size`. Every case in `accepted` must also have its `accept` row in the
TSV; the push check refuses a batch where they disagree. `scope` is the directory or directories holding the changed
source files.

## 6. Work in few, large steps

Every turn sends the whole conversation to the model again, so a batch's cost grows with the number of turns.
Measured on 2026-11-03: one long session re-read 107M tokens to take in 1.4M characters, while a fresh batch
re-read 4.8M. So write one script in `~/codewatch-research/` that, for the next 5-10 candidates, fetches each
advisory's summary and its fix commit's diff (source files only, each cut to about 300 lines), and prints them
together. Judge them all from that one output instead of making one tool call per candidate. Keep the 2-second
pause between API calls inside the script.

## 7. GitHub API manners

At most two requests at a time, with a second or two between them. Never send requests in parallel. To look up
many repositories, batch them in GraphQL (100 per query; topic 1 shows how). Bursts have tripped rate limits before. If you
get a 403 or a 429, wait a few minutes; don't retry in a loop.

## 8. Commit

```
git add benchmarks/cve-candidates-YYYY-MM-DD-<topic>.*
git commit -m "Research: <topic> CVE candidates (N read, A accepted: O open, B blind)"
```

Commit to the branch you were started on (`detection-gaps` by hand, `research` in an unattended run; never `main`).
Push only when the maintainer says so; an unattended run's script pushes for you. Your summary to the maintainer
gives the counts and lists open cases by id, plus any `unsure` questions; blind cases appear as a count only.

## 9. Gap notes (the second runner)

A second unattended runner (`tools/research-batch.sh` with `CODEWATCH_RESEARCH_KIND=gaps`) doesn't look for new
cases. It explains the open CVE-pair cases codewatch already misses, and the fixes it still flags, so a Claude
session can write the rules that find the one and stay quiet on the other; it also checks its earlier notes. In that run, ignore the topic queue and section 5's files: write gap notes only.

**Input.** `~/codewatch-research/gaps/misses.tsv` (written by the runner from the last nightly run): one row per
piece of work, `task suite language id repo fix cwe scope detail`, Python first, then JavaScript, then PHP. Take
the rows in that order, about 15 per run, whatever their task, except `survey` and `cluster` rows (they come last):
each is a whole run's work, so take one only as the run's first row, and stop after it. Note only cases in that file
(and, for those two tasks, in `python-missed.tsv` beside it). Never read a blind
suite's entries in `benchmarks/suites.json` or any `benchmarks/results/*blind*` file; never note a blind case.
The `task` column says what to write:
- `missed`: codewatch doesn't find the case before its fix. Write a gap note as below ("What to write for each
  case").
- `still-flagged`: codewatch still flags the case at its fix commit, i.e. a false alarm on fixed code. `detail` is
  what flags it (`rule@line`). Write a still-flagged note (below). A `detail` that starts with `review: ` is a
  hotspot that only review mode reports (often a Semgrep registry or Bandit rule, such as
  `semgrep:python.flask.security...` or `bandit:B608...`): note it the same way, saying in `fix_check` whether the
  fix's check covers the flagged line.
- `recheck`: an earlier note on a case codewatch still misses, a week old or more; `detail` is the case's newest
  note's file. The rules have changed since it was written, so its explanation may no longer hold. Write a recheck
  note (below). Never edit the earlier file.
- `check-quotes`: an earlier gap note on a case codewatch still misses; `detail` is that note's file. Check its
  quotes and write a check-quotes note (below). Never edit the earlier file.

**Reading.** For each case, fetch the fix commit's diff and, where the diff doesn't show them, the files at the fix
commit's parent that hold the source and the sink (`gh api repos/O/R/contents/PATH?ref=SHA^`, raw). This uses
GitHub's ordinary API, not its search: section 7's manners still apply. One script for the next 5 cases, as
section 6 says.

**What to write for each case**, read from the vulnerable side (the fix's parent):
- `source`: where the attacker's value comes in: `file:line` and the code, and the framework API it uses
  (`request.args.get`, a route parameter, `self.request.path_qs` in webapp2, `$_GET`, `req.query`, a JSON-RPC
  method argument).
- `sink`: where it does harm: `file:line`, the code, and the call (`open()`, `redirect()`, `Markup()`, `cursor.execute`,
  `innerHTML =`).
- `between`: every step from source to sink: project functions it passes through (name and file), checks it goes
  through on the way, values stored and read back.
- `fix`: what the fix changed, one line.
- `category`: one of
  - `source` — the input comes from an API codewatch may not know as a source (say which);
  - `sink` — the dangerous call may not be a known sink (say which);
  - `check` — the vulnerable code already had a check, too weak, that codewatch may take for a sanitizer;
  - `functions` — the value crosses project functions or files;
  - `framework` — the framework itself (routing, handlers) may be unknown: webapp2, CherryPy, Tornado, a custom
    dispatcher;
  - `front-end` — browser JavaScript writes the value into the page;
  - `template` — a template renders the value without escaping (`|safe`, `{% autoescape off %}`, `{@html}`,
    `{!! !!}`, `<?= ?>` without escaping);
  - `stored` — the value is stored by one request and used by another;
  - `archive` — the value comes from inside an uploaded file or archive;
  - `not-a-flow` — the flaw isn't a value reaching a call (a missing permission check, a configuration); say why.
  Pick the one that best explains the miss; name a second in `between` if it applies.
- `probe`: the shortest code that has the same shape, 5 to 30 lines, in the case's language and framework, with
  the source and the sink and nothing else (no project names, no copied comments): what a test of the rule would
  scan. Leave it empty for `not-a-flow`.
- `confidence`: `sure` when the diff and the files show source and sink, `unsure` otherwise (say what's missing in
  `between`).

**Still-flagged notes** (task `still-flagged`). The fix should have made the finding go away; say why it didn't.
Read the fix's diff and the files at the fix commit itself (`?ref=SHA`, not its parent). `detail` gives the rule and
line but not the file: look first at that line in each file the fix changed, then in the files under `scope`.
- `task`: `still-flagged`; `flagged`: `detail` as given.
- `flagged_code`: `file:line` and the code at that line at the fix commit.
- `source`: where the flagged value comes from, `file:line` and the code, as for a gap note.
- `fix_check`: the check the fix added, `file:line` and the code, and whether it lies between `source` and the
  flagged line.
- `category`: one of
  - `check-unknown` — the fix's check sits on the flagged path, in a form codewatch may not take as a check: a
    project helper (name it and say what it does), an allowlist membership test, a regex match that returns
    early, a conversion to int or uuid, a resolve-and-compare. Say which form;
  - `check-elsewhere` — the check is in another function or file than the flagged path (a validator called
    earlier, a decorator, a form or serializer field, a model method);
  - `other-flow` — the flagged line is a different flow the fix didn't touch. Say whether it still looks
    exploitable at the fix (a real issue left over) or harmless, and why;
  - `not-this-fix` — the fix changes something other than a value's path (a permission check, a setting).
- `probe`: for `check-unknown` and `check-elsewhere`, the safe look-alike: the shortest code with the source, the
  fix's check in the same form and the sink, 5 to 30 lines, which a rule should leave quiet (no project names).
  Empty otherwise.
- `confidence`: `sure` when you found the flagged line and the check, `unsure` otherwise (say why in `fix_check`).

**Check-quotes notes** (task `check-quotes`). Gap notes are written fast; a rule written from a wrong quote is
wasted. Open the note named in `detail`, find the entry with this `id`, and check it against the fix's diff and
the files at the fix's parent.
- `task`: `check-quotes`; `checks`: the file name from `detail`.
- `source`, `sink`, `between`, `fix`: each `ok` when the file, line and code match (code shortened with `...` is
  fine), or `wrong: ` followed by the corrected text in full.
- `category`: `ok`, or `wrong: ` and the right category with the reason.
- `probe`: `ok` when it has the source and sink of the case in the same shape, or `wrong: ` and a corrected probe.
- `confidence`: `sure` when every field could be checked against the code, `unsure` otherwise (say which not).

**Recheck notes** (task `recheck`). Open the note named in `detail` (and any earlier note on the same `id`), and
read the rules it relies on as they are now: `catalog/codewatch/rules/` (for Python, `python-web.yml`: the rule for
the case's weakness, its sources, sanitizers and sinks, and the shared anchors they use) and `docs/plan-log.md`'s
steps since the note's date that name the case or its rule. Then say whether the note still explains the miss.
- `task`: `recheck`; `checks`: the file name from `detail`.
- `still_holds`: `yes` when the source, sink or check the note blames is still missing or still taken as a
  sanitizer in the rules as they are now; `no` when a later rule covers it (name the rule part, or the plan-log
  step).
- `explanation`: when `still_holds` is `no`, what else now stops the finding, read from the rules: a sanitizer that
  clears the value (quote its pattern), a step the flow needs that no propagator gives, a project function it
  crosses. When `yes`, one line saying which part of the rules is still missing.
- `category`: the gap-note category that fits now (it may be the old one).
- `probe`: `ok` when the old probe still has the case's shape, or a corrected probe.
- `confidence`: `sure` when you found the rule parts you name, `unsure` otherwise (say what you couldn't find).

**Survey notes** (task `survey`). A Claude session names a shape codewatch misses as a lead in
`benchmarks/gap-leads.json` (`id` and `shape`; `detail` repeats the shape). Never edit that file. The survey readies
the rule session: how many cases the shape would win, how it looks in real code, and what a rule must leave alone.
- `task`: `survey`; `id`: the lead's id; no `suite`.
- `cases`: for each case of `~/codewatch-research/gaps/python-missed.tsv` (the Python cases still missed, with the
  notes explaining each), whether it has the shape: read its notes first, its code only when they don't settle it.
  `[{"id": "GHSA-...", "shares": "yes" | "partly" | "no", "where": "file:line and the code" (for yes and partly)}]`;
  list every `yes` and `partly`, and leave out the `no`s.
- `variants`: 3 to 8 real occurrences of the shape: from those cases first, then from well-known open-source
  Python web apps on GitHub (code search, section 7's manners: a few searches, pauses between them).
  `[{"where": "owner/repo path:line", "code": "the lines, shortened", "reaches": "the sink it reaches, or none"}]`.
- `probes`: `{"vulnerable": [...], "safe": [...]}`, each 5 to 30 lines in the case's framework, no project names.
  `vulnerable`: the shape carrying request data to a sink, one per real form you saw. `safe`: the shape in ordinary
  code a rule must leave quiet (a non-text value, a checked value, data that isn't from the request), one per
  common legitimate use you saw.
- `rule_hint`: in one or two lines, what codewatch would need to know (a source, a propagator, a sink), in words,
  not rule syntax.
- `false_alarm_risks`: the common uses of the shape that aren't vulnerable, and how often you saw them.
- `confidence`: `sure` when every `yes` was checked in code, `unsure` otherwise (say which weren't).

**Cluster notes** (task `cluster`, about weekly). Read every case of `python-missed.tsv` through its notes (the
newest recheck or check-quotes note wins over an older note), and group the cases by the one change to codewatch
that would find each: a source, a sink, a propagator, a step through project functions, a framework's routing.
- `task`: `cluster`; `id`: `python-misses`; no `suite`.
- `groups`: `[{"change": "what codewatch would need, in words", "kind": a gap-note category, "cases": ["GHSA-...",
  ...], "notes": ["gap-notes-....json", ...], "effort": "small" | "medium" | "large", "why": "one line"}]`, the
  largest first. A case goes in one group only, the change that best explains its miss; say in `why` when cases
  also need a second change. `small` is one more source, sink or sanitizer form; `large` is following values
  through several project functions or files.
- `unexplained`: the cases whose notes don't settle what they need.
- `in_suite`: how many of each group's cases are in `cve-pairs-python` (the suite the 70% target is measured on),
  as `{"<change>": N}`.
- `confidence`: `sure` when every case was placed from notes that agree with each other, `unsure` otherwise.

**Output.** One file per run, `benchmarks/gap-notes-YYYY-MM-DD-N.json` (N counting up from 1 per day), holding
every note of the run, whatever its task (`task` may be left out on a missed-case note):

```json
{"batch": "gap-notes-2026-11-23-1", "status": "research only: not read yet",
 "method": "<which rows of misses.tsv, what was read, anything skipped and why>",
 "notes": [{"id": "GHSA-...", "suite": "cve-pairs-python", "cwe": [22], "category": "sink",
            "source": "app/views.py:41 name = request.args['name'] (Flask query parameter)",
            "sink": "app/views.py:47 shutil.rmtree(base / name) (rmtree)",
            "between": "joined to the data directory with pathlib's / ; no check",
            "fix": "resolves the path and refuses one outside the data directory",
            "probe": "from flask import request\n...", "confidence": "sure"}]}
```

A still-flagged note, a check-quotes note and a recheck note sit in the same `notes` list, for example
`{"id": "GHSA-...", "suite": "cve-pairs-python", "task": "still-flagged", "flagged": "codewatch:codewatch.python.web.path-traversal@88", ...}`
and `{"id": "GHSA-...", "suite": "cve-pairs-python", "task": "check-quotes", "checks": "gap-notes-2026-11-20-3.json", "source": "ok", ...}`.

`id` and `suite` exactly as in `misses.tsv`; the push check refuses a note about any case that isn't an open
CVE-pair case in that suite, or with a task other than the six above; a survey must name a lead of
`gap-leads.json`, a cluster note must have the id `python-misses`, and every case either lists must be an open
one (a blind case's id anywhere in one is refused). Commit with:

```
git add benchmarks/gap-notes-YYYY-MM-DD-N.json
git commit -m "Gap notes: N cases (S source, K sink, ...; F still-flagged, Q quotes checked, R rechecked)"
```
