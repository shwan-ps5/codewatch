#!/bin/bash
# Builds the package into dist/, installs the wheel in a clean venv outside the checkout, and checks a small
# vulnerable Flask app with it: first without the analyzers (the check must fail, not pass quietly), then after
# `codewatch setup` (codewatch's own rules must find the SQL injection). Run by CI and by the release workflow.
set -euo pipefail
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT  # the venvs and analyzers take over a gigabyte
export XDG_DATA_HOME=$WORK/data  # keeps `codewatch setup` away from the runner's own folders

"${PYTHON:-python3}" -m venv "$WORK/build-env"
"$WORK/build-env/bin/pip" install -q build==1.6.1 twine==7.0.0
rm -rf dist && "$WORK/build-env/bin/python" -m build -q -o dist .
"$WORK/build-env/bin/twine" check --strict dist/*

"${PYTHON:-python3}" -m venv "$WORK/env"
"$WORK/env/bin/pip" install -q dist/*.whl
cw=$WORK/env/bin/codewatch

mkdir "$WORK/app" && cd "$WORK/app" && git init -q
cat > app.py <<'PY'
import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name")
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())
PY
git add app.py && git -c user.name=ci -c user.email=ci@example.invalid commit -qm app

expect() {  # expect CODE TEXT -- COMMAND...: the command exits CODE and prints TEXT
  local code=$1 text=$2 out status
  shift 3
  set +e; out=$("$@" 2>&1); status=$?; set -e
  echo "$out"
  [ "$status" = "$code" ] || { echo "::error::$* exited $status, expected $code"; exit 1; }
  grep -qF "$text" <<< "$out" || { echo "::error::$* didn't print: $text"; exit 1; }
}

expect 2 "semgrep can't run" -- "$cw" check --all
expect 0 "codewatch setup: done" -- "$cw" setup
expect 1 "codewatch:codewatch.python.sql-value-formatting" -- "$cw" check --all
echo "The wheel installs, refuses to pass without its analyzers, and finds the injection after codewatch setup."
