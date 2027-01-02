"""benchmarks/nightly.sh picks the commit to measure (PLAN.md steps 168 and 232)."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "benchmarks" / "nightly.sh"


def git(cwd, *args):
    command = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-C", str(cwd), *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def commit(repo, name):
    (repo / name).write_text(name)
    git(repo, "add", name)
    git(repo, "commit", "-qm", name)
    return git(repo, "rev-parse", "HEAD")


@pytest.mark.parametrize("state", ["behind", "ahead", "diverged"])
def test_nightly_measures_the_newest_commit_it_safely_can(tmp_path, state):
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    git(upstream, "init", "-q", "-b", "work")
    (upstream / "benchmarks").mkdir()
    shutil.copy(SCRIPT, upstream / "benchmarks" / "nightly.sh")
    git(upstream, "add", ".")
    commit(upstream, "first")
    local = tmp_path / "local"
    git(tmp_path, "clone", "-q", str(upstream), str(local))
    before = git(local, "rev-parse", "HEAD")
    expected = before
    if state != "ahead":
        expected = commit(upstream, "merged-on-github")
    if state != "behind":
        expected = before = commit(local, "unpushed")

    home = tmp_path / "home"
    home.mkdir()
    # There are no analyzers in the clone, so the script stops right after choosing and checking out the commit.
    script = str(local / "benchmarks" / "nightly.sh")
    run = subprocess.run(["bash", script], check=False, env={**os.environ, "HOME": str(home)})
    assert run.returncode == 1
    nightly = home / ".cache" / "codewatch" / "nightly"
    log = next(nightly.glob("20*/log.txt")).read_text()
    assert "FAILED: no tools/semgrep-venv" in log
    assert git(nightly / "src", "rev-parse", "HEAD") == expected
    assert git(local, "rev-parse", "HEAD") == before
    assert ("WARNING" in log) == (state == "diverged")
