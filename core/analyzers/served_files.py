"""Files a web server hands to anyone who asks: database dumps, backups and editor leftovers inside a directory the
site serves as-is (static, public, wwwroot...). A one-line scanner requests /backup.sql and /config.php.bak first;
codewatch sees the same files by name in the repository (PLAN.md step 206)."""
import re
from pathlib import PurePosixPath

from .base import CRITICAL, HOTSPOT, Analyzer, Finding, Result, is_test_file

RULE = "served-backup-file"
TOOL = "codewatch"
# Directories served without going through the app: framework static and public roots, and upload folders.
SERVED_DIRS = {"static", "staticfiles", "public", "public_html", "www", "wwwroot", "htdocs", "html", "web", "media",
               "uploads"}
# A dump, database, environment file, backup or editor copy, by name.
BACKUP_NAME_RE = re.compile(r"(?i)(\.(sql|dump|sqlite3?|db|mdb|bak|backup|old|orig|save|swp|swo)(\.(gz|bz2|xz|zst|zip|7z))?$"
                            r"|~$|^\.env(\.(local|prod|production))?$)")
# An archive named as a backup or a copy of the site: backup.zip, site-2024.tar.gz, db_dump.7z, www.rar.
ARCHIVE_SUFFIXES = (".zip", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".7z", ".rar", ".gz")
ARCHIVE_WORDS = ("backup", "bkp", "dump", "database", "db", "site", "www", "htdocs", "public_html", "wwwroot",
                 "source", "src")
# Not served or not a leak: data a static-site generator or a front-end bundle ships on purpose.
NOT_BACKUPS = {".env.example", ".env.sample", ".env.template", ".env.dist"}


def served_backup(path):
    p = PurePosixPath(path)
    return (bool(SERVED_DIRS & {part.lower() for part in p.parts[:-1]}) and p.name.lower() not in NOT_BACKUPS
            and backup_name(p.name.lower()) and not is_test_file(path))


def backup_name(name):
    return bool(BACKUP_NAME_RE.search(name)) or (name.endswith(ARCHIVE_SUFFIXES)
                                                 and any(word in name for word in ARCHIVE_WORDS))


class ServedFiles(Analyzer):
    name = "served-files"

    def available(self):
        return True

    def run(self, ctx):
        result = Result()
        result.findings = [
            Finding(TOOL, RULE, CRITICAL, HOTSPOT,
                    f"{PurePosixPath(f).name} sits in a directory the site serves as-is, so anyone who guesses its "
                    "name can download it. Dumps, databases, .env files and backups hold credentials and user data: "
                    "move it out of the web root (and out of the repository), and change any secret it held.",
                    f, None)
            for f in ctx.files if served_backup(f)]
        return result
