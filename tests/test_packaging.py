"""The PyPI package: what a wheel carries (setup.py), where an installed codewatch looks (core/paths.py), and
`codewatch setup` (core/tool_setup.py). CI's package job installs a built wheel and runs a real check."""
import re
import runpy
import tomllib
from fnmatch import fnmatch
from pathlib import Path

from core import paths, tool_setup

ROOT = Path(__file__).resolve().parents[1]
SETUP = runpy.run_path(str(ROOT / "setup.py"), run_name="setup_for_tests")


def test_the_analyzers_are_pinned_at_their_locked_versions():
    lock = (ROOT / "tools" / "analyzers.lock").read_text()
    locked = dict(re.findall(r"^([a-z][a-z0-9-]*)==(\S+)", lock, re.MULTILINE))
    pins = dict(d.split("==") for d in tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
                if "==" in d)
    assert len(pins) == 8
    assert {name: locked.get(name) for name in pins} == pins


def test_a_wheel_carries_every_tool_file_codewatch_reads_and_every_rule():
    bundled = {str(rel) for _, rel in SETUP["bundled_files"](ROOT)}
    read = set(re.findall(r'TOOLS_DIR / "([^"/]+\.[a-z]+)"', "".join(
        p.read_text() for p in (ROOT / "core").rglob("*.py"))))
    read |= {"eslint-quality.config.js", "eslint-typed.config.js", "analyzers.lock", "semgrep.lock", "checkov.lock",
             "package-lock.json"}  # named indirectly
    assert {f"tools/{name}" for name in read} <= bundled
    assert {str(p.relative_to(ROOT)) for p in (ROOT / "catalog").rglob("*") if p.is_file()} <= bundled
    assert not any(fnmatch(name, "tools/research*") or name.endswith(".sh") for name in bundled)


def test_a_checkout_reads_its_own_folders_and_codewatch_tools_moves_them(monkeypatch):
    assert not paths.INSTALLED, "a checkout's core/ has no bundled/ (it is only written into a wheel)"
    assert paths.shipped("catalog") == ROOT / "catalog"
    monkeypatch.delenv("CODEWATCH_TOOLS", raising=False)
    assert paths.tools_dir() == ROOT / "tools"
    monkeypatch.setenv("CODEWATCH_TOOLS", "/opt/tools")
    assert paths.tools_dir() == Path("/opt/tools")


def test_an_installed_package_keeps_tools_and_its_database_in_the_data_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "INSTALLED", True)
    monkeypatch.setattr(paths, "DATA_HOME", tmp_path / "codewatch")
    monkeypatch.delenv("CODEWATCH_TOOLS", raising=False)
    assert paths.tools_dir() == tmp_path / "codewatch" / "tools"
    assert paths.shipped("tools") == paths.BUNDLED / "tools"
    from codewatch import settings

    assert settings.default_database() == tmp_path / "codewatch" / "db.sqlite3"
    assert (tmp_path / "codewatch").is_dir(), "sqlite doesn't create the folder"


def test_setup_copies_the_tool_files_and_installs_each_analyzer_in_its_own_venv(monkeypatch, tmp_path):
    shipped = tmp_path / "bundled-tools"
    shipped.mkdir()
    for name in ["package.json", "package-lock.json", "semgrep.lock", "checkov.lock", "axe-scan.mjs"]:
        (shipped / name).write_text("{}")
    monkeypatch.setattr(tool_setup, "shipped", lambda name: shipped)
    monkeypatch.setattr(tool_setup, "INSTALLED", True)
    steps = []

    def step(args, log, cwd=None):
        steps.append([str(a) for a in args])
        if args[1:3] == ["-m", "venv"]:  # what a real venv leaves behind
            (Path(args[3]) / "bin").mkdir(parents=True)
            (Path(args[3]) / "bin" / "pip").touch()
        return True

    monkeypatch.setattr(tool_setup, "run_step", step)
    target = tmp_path / "tools"
    assert tool_setup.install_tools(lambda message: None, target=target)
    assert (target / "axe-scan.mjs").exists(), "scripts sit beside the node_modules they load"
    pip = [s for s in steps if "pip" in s[0]]
    assert [s[-1] for s in pip] == [str(target / "semgrep.lock"), str(target / "checkov.lock")]
    assert all("--require-hashes" in s for s in pip)
    assert ["npm", "ci", "--no-fund", "--no-audit"] in steps
    assert not any("analyzers.lock" in a for s in steps for a in s), "an installed package's came pinned"
