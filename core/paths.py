"""Where codewatch's own files are.

In a source checkout (or an editable install of one): its catalog/ and tools/ folders, and db.sqlite3 beside them.
An installed package has neither folder, so setup.py copies the rules and the tool files it needs (configs, scripts,
lock files) into core/bundled/ when the wheel is built. What gets installed or stored at run time (the analyzers'
venvs and node_modules, the database) then goes to a data folder, since site-packages may not be writable.
"""
import os
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent
CHECKOUT = PACKAGE.parent
BUNDLED = PACKAGE / "bundled"
INSTALLED = BUNDLED.is_dir()
DATA_HOME = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "codewatch"


def shipped(name):
    """catalog/ or tools/ as codewatch came with it: the checkout's folder, or the package's copy."""
    return (BUNDLED if INSTALLED else CHECKOUT) / name


def tools_dir():
    """Where the analyzers are installed (`codewatch setup`): CODEWATCH_TOOLS, else the checkout's tools/, else the
    data folder."""
    configured = os.environ.get("CODEWATCH_TOOLS")
    if configured:
        return Path(configured)
    return DATA_HOME / "tools" if INSTALLED else CHECKOUT / "tools"
