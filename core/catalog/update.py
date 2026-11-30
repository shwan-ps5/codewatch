"""Keeping the imported rules current: on demand (button / command) or on a schedule.

An update optionally upgrades the analyzers themselves (new tool versions bring new rules), then re-imports.
"""
import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta

from ..paths import CHECKOUT
from ..tool_setup import install_tools
from . import RUNTIME_DIR, imported_dir, read_json, reload
from .build import build

STATUS_FILE = RUNTIME_DIR / "status.json"
STALE_RUN = timedelta(hours=2)


def update_interval():
    return timedelta(days=float(os.environ.get("CODEWATCH_CATALOG_UPDATE_DAYS", "7")))


def status():
    return read_json(STATUS_FILE, {})


def write_status(**fields):
    STATUS_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATUS_FILE.write_text(json.dumps({**status(), **fields}, indent=1))


def upgrade_tools(log):
    """Re-install the analyzers that are installed, at the versions in tools/*.lock and tools/package-lock.json."""
    return install_tools(log, create_venvs=False, browser=True)


def run_update(upgrade=False, log=print):
    """Re-import into the server's cache directory; catalog/custom/ is never modified."""
    lines = []

    def record(message):
        lines.append(message)
        log(message)

    write_status(state="running", started_at=now(), upgrade=upgrade, pid=os.getpid())
    try:
        if upgrade:
            record("Upgrading analyzers")
            upgrade_tools(record)
        previous = read_json(imported_dir() / "rules.json", [])
        meta = build(RUNTIME_DIR / "imported", log=record, previous=previous)
    except Exception as exc:
        write_status(state="failed", finished_at=now(), log=lines[-200:], error=str(exc)[:2000])
        raise
    reload()
    write_status(state="done", finished_at=now(), log=lines[-200:], rules=meta["rules"],
                 failed_sources=meta["failed_sources"])
    return meta


def now():
    return datetime.now(UTC).isoformat(timespec="seconds")


def running():
    s = status()
    if s.get("state") != "running":
        return False
    started = datetime.fromisoformat(s["started_at"])
    return datetime.now(UTC) - started < STALE_RUN


def due():
    interval = update_interval()
    if interval <= timedelta(0) or running():
        return False
    imported = read_json(imported_dir() / "meta.json", {}).get("imported_at")
    if not imported:
        return True
    return datetime.now(UTC) - datetime.fromisoformat(imported) >= interval


def launch(upgrade=False):
    """Start `manage.py updatecatalog` (as `python -m codewatch`, which an installed package has too) in the
    background."""
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    write_status(state="running", started_at=now(), upgrade=upgrade)
    args = [sys.executable, "-m", "codewatch", "updatecatalog"] + (["--upgrade-tools"] if upgrade else [])
    with open(RUNTIME_DIR / "update.log", "w") as out:
        subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT, start_new_session=True, cwd=CHECKOUT)


def maybe_launch():
    """Called on page loads: start the scheduled update when it's due. Cheap when it isn't."""
    if due():
        launch(upgrade=os.environ.get("CODEWATCH_CATALOG_UPGRADE_TOOLS") == "1")
        return True
    return False
