#!/bin/bash
# The full verification, meant to run unattended (e.g. overnight from a timer): lint, tests, every suite that isn't
# blind, and the apps listed in ~/.config/codewatch/nightly-apps.txt (one directory per line; # comments), against
# the tip of a branch checked out in its own worktree, so edits in the working copy don't leak into a run.
#
#   benchmarks/nightly.sh [BRANCH]        (default: the branch checked out in this repository)
#
# Writes ~/.cache/codewatch/nightly/YYYY-MM-DD/: summary.txt (what changed since the previous report), suites.txt,
# apps.txt (one finding per line), triage.md (Ollama drafts of the new findings), results/ (the suites' result files), disk.tsv (free space
# every five minutes) and log.txt.
# summary.txt ends with what the research runs did in the last 24 hours. Blind suites are never run.
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
BRANCH=${1:-$(git -C "$REPO" rev-parse --abbrev-ref HEAD)}
BASE=$HOME/.cache/codewatch/nightly
SRC=$BASE/src
OUT=$BASE/$(date +%F)
APPS=$HOME/.config/codewatch/nightly-apps.txt
# The last run that scored the suites: a crashed one has no results to compare with.
PREV=$(ls -d "$BASE"/20??-??-?? 2>/dev/null | grep -v "$OUT" | while read -r d; do
    [ -s "$d/results/cve-pairs-python.json" ] && echo "$d"; done | tail -1)
mkdir -p "$OUT"
exec > "$OUT/log.txt" 2>&1

# Pull requests merge on GitHub, so the local branch falls behind: on 2026-12-01 and -02 the run measured
# 6658d55, three merges old. git won't move a branch that's checked out (as it is in $REPO), so a branch that is only
# behind origin is measured at origin's commit and left where it is (2027-01-02 measured 88f79f0, 30 commits old).
# A branch with unpushed commits is measured as it is, with a warning if origin has commits it lacks.
TIP=$BRANCH
if git -C "$REPO" fetch -q origin 2>/dev/null; then
    if git -C "$REPO" show-ref -q --verify "refs/remotes/origin/$BRANCH"; then
        if git -C "$REPO" merge-base --is-ancestor "$BRANCH" "origin/$BRANCH"; then
            TIP=origin/$BRANCH
        elif ! git -C "$REPO" merge-base --is-ancestor "origin/$BRANCH" "$BRANCH"; then
            echo "WARNING: $BRANCH and origin/$BRANCH have diverged; measuring the local branch"
        fi
    fi
else
    echo "WARNING: git fetch failed; measuring the local $BRANCH as it is"
fi
if [ -d "$SRC" ]; then
    git -C "$SRC" checkout -q --detach "$TIP" || exit 1
else
    git -C "$REPO" worktree add -q --detach "$SRC" "$TIP" || exit 1
fi
cd "$SRC" || exit 1
# The analyzers' own environments aren't in the repository: use this checkout's.
for tool in "$REPO"/tools/*-venv "$REPO"/tools/node_modules; do
    [ -e "$tool" ] && ln -sfn "$tool" "tools/$(basename "$tool")"
done
PY=$REPO/venv/bin/python
if [ ! -x tools/semgrep-venv/bin/semgrep ]; then
    echo "FAILED: no tools/semgrep-venv (run make tools in $REPO)"; exit 1
fi
echo "commit $(git rev-parse --short HEAD) ($BRANCH), started $(date '+%F %T')"
# Free space every five minutes (disk.tsv: time, GB free on /, MB free on /tmp): the run of 2026-11-29 died of a
# full disk and nothing said when it filled or which disk.
echo "time	root_free_gb	tmp_free_mb" > "$OUT/disk.tsv"
( while :; do
    printf '%s\t%s\t%s\n' "$(date +%T)" "$(df -BG --output=avail / | tail -1 | tr -dc 0-9)" \
        "$(df -BM --output=avail /tmp | tail -1 | tr -dc 0-9)" >> "$OUT/disk.tsv"
    sleep 300
  done ) &
SAMPLER=$!
trap 'kill "$SAMPLER" 2>/dev/null' EXIT

"$REPO/venv/bin/ruff" check . > "$OUT/lint.txt" 2>&1; echo "lint: $(tail -1 "$OUT/lint.txt")"
"$REPO/venv/bin/pytest" -q -n auto > "$OUT/tests.txt" 2>&1; echo "tests: $(tail -1 "$OUT/tests.txt")"
# More than a couple of skips means an analyzer is missing and the run would measure nothing.
skipped=$(tail -1 "$OUT/tests.txt" | grep -o '[0-9]* skipped' | cut -d' ' -f1)
if [ "${skipped:-0}" -gt 5 ]; then echo "FAILED: $skipped tests skipped"; exit 1; fi

start=$(date +%s)
# Each fetch and scan's seconds, per analyzer: the "== time" section of the summary.
rm -f "$OUT/timings.tsv"
touch "$OUT/.suites-started"
CODEWATCH_BENCH_TIMINGS="$OUT/timings.tsv" "$PY" benchmarks/devtools.py bench > "$OUT/suites.txt" 2>&1
echo "suites: $(( ($(date +%s) - start) / 60 )) min"
grep -q "Traceback" "$OUT/suites.txt" && echo "WARNING: a scan crashed, see suites.txt"
grep -q "No space left on device" "$OUT/suites.txt" && echo "WARNING: a disk filled up, see disk.tsv"
# Only the result files this run wrote. On 2026-11-29 the suites crashed, the copy took the snapshot committed on
# 2026-11-02 instead, and the gap runner wrote notes for cases that had been found for weeks.
mapfile -t fresh < <(find benchmarks/results -maxdepth 1 \( -name '*.json' -o -name '*.md' \) -newer "$OUT/.suites-started")
if [ "${#fresh[@]}" -gt 0 ]; then
    mkdir -p "$OUT/results" && cp "${fresh[@]}" "$OUT/results/"
else
    echo "WARNING: the suites wrote no results, so this run has none (the gap runner keeps the previous run's)"
fi
rm -f "$OUT/.suites-started"
git checkout -q -- benchmarks/results

if [ -f "$APPS" ]; then
    start=$(date +%s)
    mapfile -t dirs < <(grep -v '^\s*#' "$APPS" | grep -v '^\s*$' | sed "s|^~|$HOME|")
    # Notes are dropped except Semgrep giving up on a file, which drops findings without an error: netbox's 7
    # open redirects in dcim/views.py, there every night for a week, were gone on 2026-12-02 with nothing changed.
    "$PY" benchmarks/devtools.py repos "${dirs[@]}" 2>&1 | awk '!/^-- note/ || /gave up/' > "$OUT/apps-raw.txt"
    awk '/^== /{n=$2; sub(":","",n); next} /^-- /{next} NF>=3 {print n, $1, $2, $3}' "$OUT/apps-raw.txt" \
        | LC_ALL=C sort -u > "$OUT/apps.txt"
    echo "apps: $(( ($(date +%s) - start) / 60 )) min, $(wc -l < "$OUT/apps.txt") findings"
    grep -q "Traceback" "$OUT/apps-raw.txt" && echo "WARNING: a scan crashed, see apps-raw.txt"
    # First-pass drafts of the new findings by Ollama cloud models (triage.md); a Claude session confirms them.
    # Optional: a failure here leaves the report as it is.
    start=$(date +%s)
    triage=$(python3 -I benchmarks/triage.py "$OUT" 2>&1 | tail -1)
    echo "${triage:-triage: no output} ($(( ($(date +%s) - start) / 60 )) min)"
fi

{
    echo "commit $(git rev-parse --short HEAD) ($BRANCH), $(date '+%F %T')"
    cat "$OUT/lint.txt" | tail -1; tail -1 "$OUT/tests.txt"
    grep '^triage:' "$OUT/log.txt" 2>/dev/null
    awk -F'\t' 'NR > 1 && $2 != "" { if (r == "" || $2 + 0 < r) { r = $2; rt = $1 } if (t == "" || $3 + 0 < t) { t = $3; tt = $1 } }
        END { if (r != "") printf "disk: least free %s GB on / at %s, %s MB on /tmp at %s\n", r, rt, t, tt }' "$OUT/disk.tsv"
    grep '^WARNING' "$OUT/log.txt" 2>/dev/null
    echo; echo "== suites"; grep -v '^ ' "$OUT/suites.txt"
    if [ -n "$PREV" ]; then
        echo; echo "== compared with $(basename "$PREV")"
        diff "$PREV/suites.txt" "$OUT/suites.txt" > /dev/null && echo "suites unchanged" \
            || diff "$PREV/suites.txt" "$OUT/suites.txt"
        for f in "$OUT"/results/cve-pairs-*.md; do
            [ -f "$PREV/results/$(basename "$f")" ] || continue
            case "$f" in *-blind-*) continue ;; esac   # never read blind results, even stale copies
            changed=$(diff <(grep -E '^\| (GHSA|CVE|FIX)-' "$PREV/results/$(basename "$f")") \
                           <(grep -E '^\| (GHSA|CVE|FIX)-' "$f"))
            [ -n "$changed" ] && { echo "-- $(basename "$f" .md) cases:"; echo "$changed"; }
        done
        if [ -f "$OUT/apps.txt" ] && [ -f "$PREV/apps.txt" ]; then
            echo "-- new app findings:"; LC_ALL=C comm -13 "$PREV/apps.txt" "$OUT/apps.txt"
            gone=$(LC_ALL=C comm -23 "$PREV/apps.txt" "$OUT/apps.txt")
            echo "-- gone:"; [ -n "$gone" ] && echo "$gone"
            # Semgrep's gave-up note, only for an app that lost findings: about ten apps have one every night.
            awk -v gone="$(cut -d' ' -f1 <<< "$gone" | sort -u | tr '\n' ' ')" \
                'BEGIN {split(gone, g, " "); for (i in g) lost[g[i]] = 1}
                 /^== /{n=$2; sub(":","",n)} /^-- note.*gave up/ && (n in lost) {print "-- " n ": " substr($0, 10)}' \
                "$OUT/apps-raw.txt"
        fi
    fi
    # The unattended research runs (tools/research-batch.sh): a stalled or failing runner shows here.
    echo; echo "== research (last 24 h)"; python3 -I tools/research_report.py
    echo; echo "== gap notes (last 24 h)"
    python3 -I tools/research_report.py --logs "$HOME/.cache/codewatch/research-gaps" --unit codewatch-research-gaps
    if [ -s "$OUT/timings.tsv" ]; then
        echo; echo "== time"
        previous=(); [ -n "$PREV" ] && [ -s "$PREV/timings.tsv" ] && previous=("$PREV/timings.tsv")
        "$PY" benchmarks/devtools.py timings "$OUT/timings.tsv" "${previous[@]}"
        [ -f "$OUT/apps-raw.txt" ] && echo "slowest apps: $(sed -n 's/^== \(.*\): .*, \([0-9]*\)s$/\2s \1/p' \
            "$OUT/apps-raw.txt" | sort -rn | head -5 | paste -sd, - | sed 's/,/, /g')"
    fi
} > "$OUT/summary.txt"
echo "finished $(date '+%F %T')"
