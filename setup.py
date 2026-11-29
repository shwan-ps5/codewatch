"""Packaging (the metadata is in pyproject.toml). A wheel carries copies of the rule catalogue and the tool files
codewatch reads at run time, in core/bundled/, because an installed package has no checkout around it
(core/paths.py). An editable install reads the checkout's own folders instead."""
from pathlib import Path

# Read at run time, besides the analyzers themselves (which `codewatch setup` installs beside them).
TOOL_FILES = ["package.json", "package-lock.json", "*.lock", "*.config.js", "*.config.json", "*.mjs"]


def bundled_files(root):
    """(source, path under core/bundled/) for everything an installed package needs from the checkout."""
    files = [p for p in sorted((root / "catalog").rglob("*")) if p.is_file()]
    files += [p for pattern in TOOL_FILES for p in sorted((root / "tools").glob(pattern)) if p.is_file()]
    return [(p, p.relative_to(root)) for p in files]


def build_command():
    """build_py, then the bundle (setuptools is imported here so the tests can read bundled_files without it)."""
    from setuptools.command.build_py import build_py

    class BuildWithBundle(build_py):
        def run(self):
            super().run()
            if getattr(self, "editable_mode", False):
                return
            for source, rel in bundled_files(Path(__file__).resolve().parent):
                target = Path(self.build_lib) / "core" / "bundled" / rel
                self.mkpath(str(target.parent))
                self.copy_file(str(source), str(target))

    return BuildWithBundle


if __name__ == "__main__":
    from setuptools import setup

    setup(cmdclass={"build_py": build_command()})
