import ast
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from ..paths import tools_dir

PY = {".py"}
JS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
C = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
CODE = PY | JS | C | {".java", ".go", ".rs", ".cs", ".rb", ".php", ".kt", ".swift"}
# PHP in files Semgrep doesn't parse as PHP by their extension: views (.phtml, CakePHP 2's .ctp), includes, and
# Drupal's .module/.install/.theme, and .tpl views written in PHP (OpenCart 2; a Smarty .tpl has no PHP tag). Semgrep
# scans them as .php copies (multi_tools.analysis_copies).
PHP_VIEWS = {".phtml", ".ctp", ".inc", ".module", ".install", ".theme", ".tpl"}

BLOCKER, CRITICAL, MAJOR, MINOR, INFO = "blocker", "critical", "major", "minor", "info"
BUG, VULNERABILITY, HOTSPOT, CODE_SMELL, ACCESSIBILITY = (
    "bug", "vulnerability", "security_hotspot", "code_smell", "accessibility"
)

TOOL_TIMEOUT = 1800
TOOLS_DIR = tools_dir()


@dataclass
class Finding:
    tool: str
    rule: str
    severity: str
    type: str
    message: str
    path: str
    line: int | None = None
    end_line: int | None = None


@dataclass
class Result:
    findings: list[Finding] = field(default_factory=list)
    metrics: dict[str, float] = field(default_factory=dict)
    covered_lines: dict[str, set[int]] = field(default_factory=dict)
    coverable_lines: dict[str, set[int]] = field(default_factory=dict)
    duplicated_lines: dict[str, set[int]] = field(default_factory=dict)
    # What the analysis couldn't do (a file a tool gave up on), shown with the tool's status.
    notes: list[str] = field(default_factory=list)
    # The files a tool gave up on in some pass (relative paths), for the benchmark's scorer.
    gave_up: list[str] = field(default_factory=list)


@dataclass
class Context:
    root: Path
    files: list[str]
    complexity_threshold: int = 10
    semgrep_config: str = "p/default"
    exclusions: list[str] = field(default_factory=list)
    a11y_urls: list[str] = field(default_factory=list)
    cognitive_threshold: int = 15
    max_literal_repeats: int = 3
    custom_rules: str = ""
    coverage_report: Path | None = None
    coverage_base: Path | None = None
    # Files whose findings are wanted, when not all of them are (a benchmark scores only the lines a fix
    # changed). Per-file passes are narrowed to it, and Semgrep's summary rounds to it and what it imports
    # (Semgrep.summary_targets); other analyses that look across files still read every file.
    focus: list[str] | None = None
    # Every file of the project, when files is only some of them (codewatch check on a commit's files): read for
    # callers, never scanned. None means files is the whole project.
    project_files: list[str] | None = None
    # The developer's own working copy (codewatch-scan): its virtualenv may be run and its packages built. Never
    # for a server-side scan, where the repository is anyone's: both run the repository's code.
    local: bool = False
    # Lockfiles and package manifests for the dependency audits. The default exclusions keep lockfiles from the
    # per-file analyzers (their hashes look like secrets and their entries like duplication), but the audits need
    # them; None means use files (a Context built by hand).
    dependency_files: list[str] | None = None

    def files_with(self, extensions):
        return [f for f in self.files if Path(f).suffix.lower() in extensions]

    def rel(self, path):
        p = Path(path)
        if p.is_absolute():
            try:
                p = p.relative_to(self.root)
            except ValueError:
                return str(p)
        return os.path.normpath(str(p)).removeprefix("./")


class ToolError(RuntimeError):
    pass


def tool_path(name):
    local = Path(sys.executable).parent / name
    return str(local) if local.exists() else shutil.which(name)


def isolated_tool(name):
    """Python analyzers kept in their own venv under tools/ because their pins clash with codewatch's."""
    path = TOOLS_DIR / f"{name}-venv" / "bin" / name
    return str(path) if path.exists() else None


def node_tool(name):
    """Pinned Node analyzers from tools/ (npm ci --prefix tools); never npx, which would honour a scanned repo's .npmrc."""
    path = TOOLS_DIR / "node_modules" / ".bin" / name
    return str(path) if path.exists() else None


def run_killing_group(args, cwd, timeout):
    """subprocess.run with captured text output, except that a timeout kills the tool's children too: semgrep's
    Python wrapper runs semgrep-core, which otherwise keeps running (and holding gigabytes) after the wrapper dies."""
    with subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          start_new_session=hasattr(os, "killpg")) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if hasattr(os, "killpg"):
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
            proc.communicate()
            raise
    return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)


class Analyzer:
    name = ""
    executable = ""
    extensions: set[str] | None = None

    def applies(self, ctx: Context) -> bool:
        return self.extensions is None or bool(ctx.files_with(self.extensions))

    def binary(self):
        return tool_path(self.executable)

    def available(self) -> bool:
        return self.binary() is not None

    def run(self, ctx: Context) -> Result:
        raise NotImplementedError

    def exec(self, args, ctx, ok_codes=(0,), stream="stdout", cwd=None):
        proc = run_killing_group([self.binary(), *args], cwd=cwd or ctx.root, timeout=TOOL_TIMEOUT)
        if proc.returncode not in ok_codes:
            # Some tools (semgrep --json --quiet) report the failure on stdout and leave stderr empty.
            detail = proc.stderr.strip() or proc.stdout.strip()
            raise ToolError(f"{self.name} exited {proc.returncode}: {failure_detail(detail)}")
        return proc.stdout if stream == "stdout" else proc.stderr


def failure_detail(output):
    """A failed tool's message. A JSON report (semgrep) gives its errors' messages: its tail is profiling data."""
    try:
        report = json.loads(output)
    except ValueError:
        return output[-2000:]
    errors = report.get("errors") if isinstance(report, dict) else None
    if not errors:
        return output[-2000:]
    # The start of the first error says what failed; a rule's message can quote a long generated regex after it.
    return "; ".join(str(e.get("message") or e.get("type") or e) if isinstance(e, dict) else str(e)
                     for e in errors)[:2000]


# End-to-end suites too (immich: e2e/src/specs/server/api/oauth.e2e-spec.ts).
TEST_PATH_RE = re.compile(r"(^|/)(tests?|__tests__|specs?|e2e|cypress)/|(^|/)test_[^/]{0,200}\.py$|_test\.py$"
                          r"|[.-](test|spec|e2e-spec|e2e)\.[jt]sx?$")


def python_tree(text):
    """The module's syntax tree, or None for a file Python can't parse (another dialect, a template, a fragment)."""
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError):
        return None


def is_test_file(path):
    return bool(TEST_PATH_RE.search(path))


def by_prefix(code, table, default):
    """First table row whose prefix is the code's whole rule family: "S" matches S602 but not SIM108."""
    for prefix, *mapping in table:
        rest = code[len(prefix):]
        if code.startswith(prefix) and (not rest or rest[0].isdigit() or prefix[-1].isdigit()):
            return tuple(mapping)
    return default
