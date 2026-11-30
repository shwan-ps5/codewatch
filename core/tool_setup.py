"""Installing the analyzers codewatch runs (`codewatch setup`, `make tools`, a catalogue update's tool upgrade).

Always at the versions and hashes in tools/*.lock and tools/package-lock.json, never whatever an index serves today:
new versions come from regenerating those files (make lock) and committing them. Semgrep and checkov get a venv
each, because their pins clash with codewatch's.
"""
import shutil
import subprocess
import sys

from .analyzers.base import TOOLS_DIR
from .paths import INSTALLED, shipped

ISOLATED_ANALYZERS = ["semgrep", "checkov"]


def run_step(args, log, cwd=None):
    log("$ " + " ".join(str(a) for a in args))
    proc = subprocess.run(args, capture_output=True, text=True, check=False, cwd=cwd)
    if proc.returncode:
        log(proc.stderr.strip()[-1500:])
    return proc.returncode == 0


def pip_install_locked(pip, lock, log):
    return run_step([*pip, "install", "-q", "--require-hashes", "-r", str(lock)], log)


def copy_tool_files(target, log):
    """An installed package's tool files (configs, scripts, lock files) into the folder its analyzers go in: the Node
    scripts and configs load their packages from the node_modules beside them."""
    source = shipped("tools")
    if source.resolve() == target.resolve():
        return
    target.mkdir(parents=True, exist_ok=True)
    for path in sorted(source.iterdir()):
        if path.is_file():
            shutil.copy2(path, target / path.name)
    log(f"Copied codewatch's tool files to {target}")


def install_node_tools(target, log, browser):
    if not shutil.which("npm"):
        log("npm not found: install Node.js 20 or later for the JavaScript, CSS and HTML analyzers, then run "
            "codewatch setup again")
        return False
    ok = run_step(["npm", "ci", "--no-fund", "--no-audit"], log, cwd=target)
    if browser:
        ok &= run_step([str(target / "node_modules/.bin/playwright"), "install", "--only-shell", "chromium"], log)
    return ok


def install_tools(log, create_venvs=True, browser=False, target=TOOLS_DIR):
    """Every analyzer into `target`; False if any step failed. create_venvs=False only refreshes the venvs that
    exist. An installed package's own Python analyzers came pinned with it (pyproject.toml), so analyzers.lock is
    only for a checkout's venv."""
    copy_tool_files(target, log)
    ok = INSTALLED or pip_install_locked([sys.executable, "-m", "pip"], target / "analyzers.lock", log)
    for name in ISOLATED_ANALYZERS:
        venv = target / f"{name}-venv"
        pip = venv / "bin" / "pip"
        if create_venvs and not pip.exists():
            ok &= run_step([sys.executable, "-m", "venv", str(venv)], log)
        if pip.exists():
            ok &= pip_install_locked([str(pip)], target / f"{name}.lock", log)
    if (target / "package-lock.json").exists():
        ok &= install_node_tools(target, log, browser)
    return ok
