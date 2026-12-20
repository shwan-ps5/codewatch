"""Django settings rules (catalog/custom/rules/django-settings.yml): baseline misconfigurations a one-line scanner
would find on the deployed site (PLAN.md steps 199 and 202)."""

import pytest

from core import catalog
from core.analyzers.base import Context
from core.analyzers.multi_tools import Semgrep


def settings_findings(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    ctx = Context(root=tmp_path, files=list(files), semgrep_config="", custom_rules=catalog.custom_semgrep_rules())
    return {(f.path, f.line, f.rule) for f in Semgrep().run(ctx).findings if f.rule.startswith("codewatch.django")}


def test_debug_enabled_in_settings(tmp_path):
    """DEBUG = True, or a default of True production inherits when its variable is missing, in settings that
    production loads; development, test and CI settings, a settings package's base module (production overrides
    it, as bakerydemo's does), DEBUG = False and a default of False aren't flagged."""
    if not Semgrep().available():
        pytest.skip("semgrep not installed")
    found = settings_findings(tmp_path, {
        "shop/settings.py": "DEBUG = True\nALLOWED_HOSTS = ['shop.example']\n",
        "blog/settings/base.py": "DEBUG = True\n",
        "blog/settings/production.py": "import os\n\nDEBUG = os.environ.get('DJANGO_DEBUG', True)\n",
        "blog/settings/staging.py": "import environ\n\nenv = environ.Env()\nDEBUG = env.bool('DEBUG', default=True)\n",
        "blog/settings/ci.py": "DEBUG = True\n",
        "blog/settings/dev.py": "from .base import *\n\nDEBUG = True\n",
        "blog/settings/local.py": "DEBUG = True\n",
        "blog/settings/test.py": "DEBUG = True\n",
        "wiki/settings.py": "import os\n\nDEBUG = os.environ.get('DEBUG', False)\n",
        "wiki/settings_prod.py": "DEBUG = False\n",
        "wiki/views.py": "DEBUG = True\n",
    })
    assert found == {
        ("shop/settings.py", 1, "codewatch.django.debug-enabled"),
        ("blog/settings/staging.py", 4, "codewatch.django.debug-enabled"),
        ("blog/settings/production.py", 3, "codewatch.django.debug-enabled"),
    }


def test_weak_password_hasher_first(tmp_path):
    """MD5, SHA-1, crypt or unsalted as the first (hashing) entry of PASSWORD_HASHERS; one kept later in the list
    only to upgrade old hashes, and test or CI settings using MD5 for speed (wger's ci.py), aren't flagged."""
    if not Semgrep().available():
        pytest.skip("semgrep not installed")
    found = settings_findings(tmp_path, {
        "a/settings.py": "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\n",
        "b/settings.py": ("PASSWORD_HASHERS = [\n    'django.contrib.auth.hashers.Argon2PasswordHasher',\n"
                          "    'django.contrib.auth.hashers.SHA1PasswordHasher',\n]\n"),
        "c/settings/test.py": "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\n",
        "c/settings/ci.py": "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\n",
    })
    assert found == {("a/settings.py", 1, "codewatch.django.weak-password-hasher")}
