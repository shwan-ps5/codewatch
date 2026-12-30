#!/usr/bin/env bash
# One unattended review session: Claude Code reads the last nightly report, reviews the research and gap-note pull
# requests and merges them once CI passes, following tools/review-prompt.md and CLAUDE.md. It changes no rules, and
# never pushes main or detection-gaps itself or makes a release: it says in its report when those are due.
#
# Runs on the maintainer's machine from the systemd user timer codewatch-review.timer, in the main checkout (for its
# CLAUDE.md, venv and Claude's project memory), but works in worktrees of its own. Needs: claude logged in, and gh
# logged in as shwan-ps5.
# Settings: CODEWATCH_REVIEW_MODEL (default: Claude Code's own setting).
# Output: ~/.cache/codewatch/review/DATE-TIME.md (the report) and .log (errors, and the session to resume).

set -uo pipefail
export PATH="$HOME/.local/bin:$HOME/.npm-global/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
export GIT_TERMINAL_PROMPT=0
REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$HOME/.cache/codewatch/review"
NIGHTLY="$HOME/.cache/codewatch/nightly/$(date +%F)/log.txt"
mkdir -p "$OUT/worktrees"
STAMP=$(date +%F-%H%M)
REPORT="$OUT/$STAMP.md" LOG="$OUT/$STAMP.log"

notify() { notify-send -a codewatch "$1" "$2" 2>>"$LOG" || true; }
fail() { echo "$1" | tee -a "$LOG" "$REPORT" >&2; notify "codewatch review failed" "$1"; exit 1; }

exec 9>"$OUT/lock"
flock -n 9 || { echo "another review session is running; skipping" >>"$LOG"; exit 0; }

# gh's active account can be another one: everything this session does on GitHub goes out as shwan-ps5.
GH_TOKEN=$(gh auth token --user shwan-ps5 2>>"$LOG") || fail "gh isn't logged in as shwan-ps5"
export GH_TOKEN

# Nothing else heavy may run beside the nightly (it loses findings): give a late one up to three hours to finish.
for _ in $(seq 36); do
    systemctl --user is-active -q codewatch-nightly.service || break
    sleep 300
done
systemctl --user is-active -q codewatch-nightly.service && fail "the nightly is still running"
grep -q '^finished' "$NIGHTLY" 2>/dev/null || echo "no finished nightly for today: $NIGHTLY" >>"$LOG"

SESSION=$(cat /proc/sys/kernel/random/uuid)
echo "session $SESSION: cd $REPO && claude --resume $SESSION" >>"$LOG"
cd "$REPO" || fail "no $REPO"
args=(--print --session-id "$SESSION" --name "codewatch review $STAMP" --permission-mode auto --permission-prompts none)
[ -n "${CODEWATCH_REVIEW_MODEL:-}" ] && args+=(--model "$CODEWATCH_REVIEW_MODEL")
timeout 4h claude "${args[@]}" <"$REPO/tools/review-prompt.md" >"$REPORT" 2>>"$LOG" 9>&-
code=$?
[ "$code" -eq 0 ] && [ -s "$REPORT" ] || fail "claude stopped with exit code $code; see $LOG"
notify "codewatch review done" "$(head -c 300 "$REPORT")"
