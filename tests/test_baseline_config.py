"""Baseline misconfigurations a one-line scanner finds on a deployed site, read from the repository: web server
configs, Dockerfiles, PHP settings, Django and Flask settings, seeded admin passwords and served backup files
(PLAN.md steps 199 and 204-206)."""

import pytest

from core import catalog
from core.analyzers.base import Context
from core.analyzers.multi_tools import Semgrep
from core.analyzers.served_files import ServedFiles, served_backup

pytestmark = pytest.mark.skipif(not Semgrep().available(), reason="semgrep not installed")


def findings(tmp_path, files, prefix):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    ctx = Context(root=tmp_path, files=list(files), semgrep_config="", custom_rules=catalog.custom_semgrep_rules())
    return {(f.path, f.line, f.rule.rsplit(".", 1)[1]) for f in Semgrep().run(ctx).findings
            if f.rule.startswith(prefix)}


def test_directory_listing_and_version_disclosure(tmp_path):
    """nginx autoindex on and server_tokens on, Apache Options Indexes, ServerTokens Full and ServerSignature On;
    autoindex off, -Indexes, ServerTokens Prod, commented lines and a .conf outside a web server directory aren't."""
    found = findings(tmp_path, {
        "deploy/nginx.conf": ("server {\n    listen 80;\n    server_tokens on;\n"
                              "    location / { autoindex on; root /var/www; }\n"
                              "    location /a { autoindex off; }\n    # autoindex on;\n}\n"),
        "docker/nginx/conf.d/site.conf": "server {\n  location /files/ {\n    autoindex  on;\n  }\n}\n",
        "public/.htaccess": "Options +Indexes +FollowSymLinks\nServerSignature On\n",
        "apache/httpd.conf": "ServerTokens Full\nOptions -Indexes\nServerTokens Prod\n#Options Indexes\n",
        "etc/supervisor.conf": "autoindex on;\nserver_tokens on;\n",
    }, "codewatch.webserver")
    assert found == {
        ("deploy/nginx.conf", 3, "version-disclosed"),
        ("deploy/nginx.conf", 4, "directory-listing"),
        ("docker/nginx/conf.d/site.conf", 3, "directory-listing"),
        ("public/.htaccess", 1, "directory-listing"),
        ("public/.htaccess", 2, "version-disclosed"),
        ("apache/httpd.conf", 1, "version-disclosed"),
    }


def test_debug_mode_set_in_a_dockerfile(tmp_path):
    """ENV DEBUG=1 or a development environment in a production Dockerfile; production values, DEBUG off, a
    development Dockerfile by name or place, and a build argument passed through aren't."""
    found = findings(tmp_path, {
        "Dockerfile": "FROM python:3.12\nENV DEBUG=1\nENV PYTHONUNBUFFERED=1 FLASK_ENV=development\n",
        "api/Dockerfile": ("FROM node:22\nENV NODE_ENV=production\nENV DJANGO_DEBUG=off\nENV NODE_ENV $NODE_ENV\n"
                           "ENV DEBUG_PORT=9229\n"),
        "web/web.Dockerfile": "FROM mcr.microsoft.com/dotnet/aspnet:9.0\nENV ASPNETCORE_ENVIRONMENT=Development\n",
        "Dockerfile.dev": "FROM python:3.12\nENV DEBUG=1\n",
        ".devcontainer/Dockerfile": "FROM node:22\nENV NODE_ENV=development\n",
    }, "codewatch.docker")
    assert found == {
        ("Dockerfile", 2, "debug-mode-in-image"),
        ("Dockerfile", 3, "debug-mode-in-image"),
        ("web/web.Dockerfile", 2, "debug-mode-in-image"),
    }


def test_php_display_errors_and_root_without_password(tmp_path):
    """display_errors switched on in code (outside a debug check) or in php.ini/.htaccess, and a database login as
    root with an empty password; display off, a debug-only switch, root with a password and tests aren't."""
    found = findings(tmp_path, {
        "public/config.php": ("<?php\nini_set('display_errors', 1);\nerror_reporting(E_ALL);\n"
                              "$db = new mysqli('localhost', 'root', '', 'app');\n"),
        "app/db.php": ("<?php\n$a = mysqli_connect('db', 'root', '');\n$b = new PDO($dsn, 'root', '');\n"
                       "$c = new PDO($dsn, 'root', getenv('DB_PASSWORD'));\n$d = new mysqli('db', 'app', '');\n"),
        "app/boot.php": ("<?php\nini_set('display_errors', '0');\nif ($config['debug']) {\n"
                         "    ini_set('display_errors', '1');\n}\nini_set('display_startup_errors', 'On');\n"),
        "php.ini": "display_errors = On\nlog_errors = On\n;display_errors = On\n",
        "public/.htaccess": "php_flag display_errors on\n",
        "tests/BootTest.php": "<?php\nini_set('display_errors', 1);\n$db = new mysqli('localhost', 'root', '');\n",
    }, "codewatch.php")
    assert found == {
        ("public/config.php", 2, "display-errors-on"),
        ("public/config.php", 4, "root-database-login-without-password"),
        ("app/db.php", 2, "root-database-login-without-password"),
        ("app/db.php", 3, "root-database-login-without-password"),
        ("app/boot.php", 6, "display-errors-on"),
        ("php.ini", 1, "display-errors-in-ini"),
        ("public/.htaccess", 1, "display-errors-in-ini"),
    }


def test_cookie_secure_off_framing_and_password_validators(tmp_path):
    """Session and CSRF cookies without Secure (Django settings, Flask config), X_FRAME_OPTIONS other than DENY or
    SAMEORIGIN and empty password validators, in settings production loads; development settings aren't."""
    files = {
        "proj/settings.py": ("SESSION_COOKIE_SECURE = False\nCSRF_COOKIE_SECURE = False\n"
                             "X_FRAME_OPTIONS = 'ALLOW'\nAUTH_PASSWORD_VALIDATORS = []\n"),
        "site/settings/production.py": ("SESSION_COOKIE_SECURE = True\nX_FRAME_OPTIONS = 'SAMEORIGIN'\n"
                                        "AUTH_PASSWORD_VALIDATORS = [{'NAME': 'x'}]\n"),
        "site/settings/dev.py": ("SESSION_COOKIE_SECURE = False\nCSRF_COOKIE_SECURE = False\n"
                                 "AUTH_PASSWORD_VALIDATORS = []\n"),
        "app.py": ("from flask import Flask\napp = Flask(__name__)\napp.config['SESSION_COOKIE_SECURE'] = False\n"
                   "app.config.update(REMEMBER_COOKIE_SECURE=False)\napp.config['SESSION_COOKIE_SECURE'] = True\n"),
    }
    assert findings(tmp_path, files, "codewatch.") == {
        ("proj/settings.py", 1, "cookie-protection-off"),
        ("proj/settings.py", 2, "cookie-protection-off"),
        ("proj/settings.py", 3, "framing-allowed"),
        ("proj/settings.py", 4, "password-validators-off"),
        ("app.py", 3, "cookie-protection-off"),
        ("app.py", 4, "cookie-protection-off"),
    }


def test_seeded_admin_password(tmp_path):
    """create_superuser or set_password with a password in the code; one from the environment, an empty or
    unusable password, and tests, fixtures and end-to-end setups aren't."""
    found = findings(tmp_path, {
        "seed.py": ("from django.contrib.auth.models import User\n"
                    "User.objects.create_superuser('admin', 'admin@example.com', 'admin')\n"
                    "User.objects.create_superuser(username='ops', email='', password='changeme')\n"  # pragma: allowlist secret (the rule's example)
                    "User.objects.create_superuser('env', '', os.environ['ADMIN_PASSWORD'])\n"),
        "shop/management/commands/demo.py": ("def handle(self):\n    u = User.objects.get(username='demo')\n"
                                             "    u.set_password('demo')\n    u.set_password(password)\n"
                                             "    u.set_password('')\n"),
        "shop/tests/test_admin.py": "User.objects.create_superuser('admin', 'a@b.c', 'admin')\n",
        "e2e/backend.py": "User.objects.create_superuser(username='pw', password='pw')\n",  # pragma: allowlist secret (example)
    }, "codewatch.django")
    assert found == {
        ("seed.py", 2, "seeded-admin-password"),
        ("seed.py", 3, "seeded-admin-password"),
        ("shop/management/commands/demo.py", 3, "seeded-admin-password"),
    }


def test_backups_and_dumps_in_served_directories(tmp_path):
    """A dump, database, .env, backup, editor copy or site archive under a directory served as-is; the same names
    outside one, ordinary downloads, .env.example and test data aren't."""
    files = ["static/backup.sql", "public/config.php.bak", "public/index.php~", "wwwroot/app.db",
             "public_html/site-2024.tar.gz", "media/db_dump.sql.gz", "public/.env", "static/js/.main.js.swp",
             "backups/backup.sql", "db/schema.sql", "public/downloads/manual.zip", "public/.env.example",
             "static/favicon.ico", "tests/fixtures/public/data.sql", "public/vendor.js"]
    assert sorted(f for f in files if served_backup(f)) == [
        "media/db_dump.sql.gz", "public/.env", "public/config.php.bak", "public/index.php~",
        "public_html/site-2024.tar.gz", "static/backup.sql", "static/js/.main.js.swp", "wwwroot/app.db"]
    ctx = Context(root=tmp_path, files=["static/backup.sql", "src/app.py"])
    result = ServedFiles().run(ctx)
    assert [(f.tool, f.rule, f.path, f.type) for f in result.findings] == [
        ("codewatch", "served-backup-file", "static/backup.sql", "security_hotspot")]


def test_registry_dockerfile_rules_are_left_to_checkov(tmp_path):
    """Semgrep sees Dockerfiles for docker-config.yml; a registry rule on them (dockerfile.*) would repeat
    Checkov's own Dockerfile checks, so only codewatch's rule reports there."""
    registry = tmp_path / "registry.yml"
    registry.write_text(
        "rules:\n  - id: dockerfile.security.missing-user.missing-user\n    languages: [generic]\n"
        "    severity: ERROR\n    message: no USER\n    pattern-regex: '(?m)^CMD'\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app/Dockerfile").write_text("FROM python:3.12\nENV DEBUG=1\nCMD python app.py\n")
    ctx = Context(root=tmp_path / "app", files=["Dockerfile"], semgrep_config=str(registry),
                  custom_rules=catalog.custom_semgrep_rules())
    assert {(f.rule, f.line) for f in Semgrep().run(ctx).findings} == {("codewatch.docker.debug-mode-in-image", 2)}
