import fnmatch
import json
import re
import tomllib
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml
from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from .base import MAJOR, Analyzer, Finding, Result, ToolError

# JSON keys the lockfile formats share.
DEPENDENCIES, PACKAGES, VERSION = "dependencies", "packages", "version"
OSV_URL = "https://api.osv.dev/v1/vulns/{}"
OSV_SEVERITY = {"CRITICAL": "blocker", "HIGH": "critical", "MODERATE": MAJOR, "MEDIUM": MAJOR, "LOW": "minor"}
REQUIREMENTS_GLOB = "requirements*.txt"


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def manifests(files, root, names_only=False):
    """The Python manifests pip-audit reads; names_only matches by name without reading a pyproject.toml."""
    found = []
    for f in files:
        name = Path(f).name
        if fnmatch.fnmatch(name, REQUIREMENTS_GLOB) or (names_only and name == "pyproject.toml"):
            found.append(f)
        elif name == "pyproject.toml":
            try:
                data = tomllib.loads((root / f).read_text())
            except (OSError, tomllib.TOMLDecodeError):
                continue
            if data.get("project", {}).get(DEPENDENCIES):
                found.append(f)
    return found


def osv_severity(vuln_ids):
    """GitHub-reviewed advisories carry a CRITICAL/HIGH/MODERATE/LOW rating that PYSEC entries lack."""
    for vid in sorted(vuln_ids, key=lambda v: not v.startswith("GHSA")):
        try:
            with urllib.request.urlopen(OSV_URL.format(vid), timeout=10) as resp:
                rating = json.load(resp).get("database_specific", {}).get("severity")
        except (OSError, ValueError):
            continue
        if rating in OSV_SEVERITY:
            return OSV_SEVERITY[rating]
    return MAJOR


class PipAudit(Analyzer):
    """Known CVEs/advisories in Python dependencies, resolved transitively by pip-audit against PyPI + OSV."""

    name = "pip-audit"
    executable = "pip-audit"

    def applies(self, ctx):
        return bool(manifests(ctx.files, ctx.root))

    def audit(self, ctx, manifest):
        """Dependencies with advisories, resolved from the manifest. If pip can't resolve it (a package missing
        for this Python, a private index), the packages installed in the project's own venv are audited instead;
        None if neither works."""
        args = [str(Path(manifest).parent)] if manifest.endswith(".toml") else ["-r", manifest]
        if not ctx.local:
            # Resolving installs the requirements, and building a project or a package from source runs its code:
            # on the server only pinned requirements are checked, as written.
            if manifest.endswith(".toml"):
                return None
            args += ["--no-deps", "--disable-pip"]
        for attempt in ([*args], *(["--path", str(p)] for p in project_site_packages(ctx.root))):
            try:
                out = self.exec([*attempt, "--format", "json", "--progress-spinner", "off"], ctx, ok_codes=(0, 1))
                return json.loads(out)[DEPENDENCIES]
            except (ToolError, ValueError, KeyError):
                continue
        return None

    def run(self, ctx):
        pending, seen, unresolved = [], set(), 0
        for manifest in manifests(ctx.files, ctx.root):
            text = read_manifest(ctx.root / manifest)
            deps = self.audit(ctx, manifest)
            if deps is None:
                unresolved += 1
                continue
            for dep in deps:
                for vuln in dep.get("vulns", []):
                    if (manifest, dep["name"], vuln["id"]) not in seen:
                        seen.add((manifest, dep["name"], vuln["id"]))
                        pending.append((manifest, text, dep, vuln))
        result = Result()
        with ThreadPoolExecutor(max_workers=8) as pool:
            result.findings = list(pool.map(vulnerability_finding, pending))
        result.metrics["vulnerable_dependencies"] = len({normalize(dep["name"]) for _, _, dep, _ in pending})
        result.metrics["dependency_vulnerabilities"] = len(result.findings)
        result.metrics["dependency_critical_vulnerabilities"] = sum(
            f.severity in ("blocker", "critical") for f in result.findings
        )
        result.metrics["dependency_manifests_unresolved"] = unresolved
        return result


def project_site_packages(root):
    return sorted(Path(root).glob("*venv/lib/python3*/site-packages"))


def read_manifest(path):
    """Requirements files are sometimes saved as UTF-16 (PowerShell's default); pip reads those by their BOM."""
    raw = path.read_bytes()
    for bom, encoding in ((b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"), (b"\xef\xbb\xbf", "utf-8-sig")):
        if raw.startswith(bom):
            return raw.decode(encoding, errors="replace")
    return raw.decode("utf-8", errors="replace")


def advisory_summary(vuln):
    """First prose line of an advisory; GitHub advisories start with Markdown headings."""
    lines = (vuln.get("description") or "").splitlines()
    return next((ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")), "")[:300]


def vulnerability_finding(item):
    manifest, text, dep, vuln = item
    ids = [vuln["id"], *vuln.get("aliases", [])]
    cve = next((a for a in ids if a.startswith("CVE-")), vuln["id"])
    line = declaration_line(text, dep["name"])
    fix = ", ".join(vuln.get("fix_versions") or []) or "none available"
    where = "" if line else " (transitive)"
    return Finding("pip-audit", cve, osv_severity(ids), "vulnerability",
                   f"{dep['name']} {dep['version']}{where}: {cve} \u2014 fixed in {fix}. {advisory_summary(vuln)}",
                   manifest, line)


def declaration_line(text, package):
    target = normalize(package)
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"""\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)""", line)
        if m and normalize(m[1]) == target:
            return i
    return None


# --- Lockfiles and manifests (npm, Composer, NuGet), checked against OSV directly -----------------------------

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_BATCH_SIZE = 1000
YARN_VERSION_RE = re.compile(r"""^\s+version:?\s+"?([^"\s]+)"?\s*$""")


def mark(found, package, dev):
    """A package counts as development-only when every place that installs it says so."""
    found[package] = found.get(package, True) and bool(dev)


def lockfile_v2_packages(found, packages):
    """Lockfile versions 2 and 3: `packages`, keyed by node_modules path."""
    for key, entry in packages.items():
        if "node_modules/" in key and not entry.get("link") and entry.get(VERSION):
            name = entry.get("name") or key.rsplit("node_modules/", 1)[1]
            mark(found, (name, entry[VERSION]), entry.get("dev") or entry.get("devOptional"))


def lockfile_v1_packages(found, dependencies):
    """Lockfile version 1: nested `dependencies`."""
    stack = list(dependencies.items())
    while stack:
        name, entry = stack.pop()
        if isinstance(entry, dict) and entry.get(VERSION) and not str(entry[VERSION]).startswith("file:"):
            mark(found, (name, entry[VERSION]), entry.get("dev"))
            stack.extend((entry.get(DEPENDENCIES) or {}).items())


def package_lock_packages(text):
    """{(name, version): development only} from package-lock.json / npm-shrinkwrap.json, lockfile versions 1-3."""
    data = json.loads(text)
    found = {}
    lockfile_v2_packages(found, data.get(PACKAGES) or {})
    if not data.get(PACKAGES):
        lockfile_v1_packages(found, data.get(DEPENDENCIES) or {})
    return found


def yarn_spec_name(spec):
    """`"@scope/pkg@^1.2"` or `pkg@npm:^1.2` -> the package name; None for workspace, patch and link entries."""
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)
    name, rest = (spec[:at], spec[at + 1:]) if at > 0 else ("", "")
    if not name or rest.startswith(("workspace:", "patch:", "link:", "portal:", "file:")):
        return None
    return name


def yarn_entry_names(line):
    """The package names an entry header (`"a@^1", a@^1.2:`) names, or None for any other line."""
    if not line or line[0].isspace() or not line.rstrip().endswith(":") or line.startswith("#"):
        return None
    return [n for n in (yarn_spec_name(s) for s in line.rstrip()[:-1].split(",")) if n]


def yarn_lock_packages(text):
    """{(name, version): False} from yarn.lock, classic (v1) and Berry formats, which don't mark dev packages."""
    found, names = {}, []
    for line in text.splitlines():
        if (header := yarn_entry_names(line)) is not None:
            names = header
        elif names and (match := YARN_VERSION_RE.match(line)):
            found.update(((name, match[1]), False) for name in names)
            names = []
    return found


def pnpm_lock_packages(text):
    """{(name, version): development only} from pnpm-lock.yaml: `/name/1.2.3` (v5), `/name@1.2.3(peer)` (v6) or
    `name@1.2.3` (v9, which no longer marks dev packages)."""
    data = yaml.safe_load(text) or {}
    found = {}
    for raw, entry in (data.get(PACKAGES) or {}).items():
        key = re.split(r"[(_]", str(raw).lstrip("/"), maxsplit=1)[0]  # without the peer suffix
        at = key.rfind("@")
        if at > 0:
            name, version = key[:at], key[at + 1:]
        else:
            name, _, version = key.rpartition("/")
        if name and version and version[0].isdigit():
            mark(found, (name, version), isinstance(entry, dict) and entry.get("dev"))
    return found


def composer_version(version):
    """composer.lock's `v5.4.0` is OSV's `5.4.0`; a branch checkout (`dev-main`, `1.x-dev`) has no release."""
    version = str(version or "")
    version = version[1:] if re.match(r"v\d", version) else version
    return version if re.match(r"\d+(\.\d+)*([-+][\w.]+)?$", version) else None


def composer_lock_packages(text):
    """{(name, version): development only} from composer.lock: `packages` and `packages-dev`."""
    data = json.loads(text)
    found = {}
    for key, dev in ((PACKAGES, False), ("packages-dev", True)):
        for entry in data.get(key) or []:
            if isinstance(entry, dict) and entry.get("name") and (version := composer_version(entry.get(VERSION))):
                mark(found, (entry["name"], version), dev)
    return found


def nuget_lock_packages(text):
    """{(name, version): False} from NuGet's packages.lock.json: every target framework's direct and transitive
    packages, not the solution's own projects."""
    found = {}
    for framework in (json.loads(text).get(DEPENDENCIES) or {}).values():
        for name, entry in (framework or {}).items():
            if isinstance(entry, dict) and entry.get("type") != "Project" and entry.get("resolved"):
                mark(found, (name, entry["resolved"]), False)
    return found


NUGET_VERSION_RE = re.compile(r"^\[?\s*(\d+(?:\.\d+){1,3}(?:-[\w.]+)?)\s*\]?$")


def xml_local(tag):
    """An element's name without the MSBuild namespace old-style project files declare."""
    return tag.rsplit("}", 1)[-1]


def nuget_xml_packages(text):
    """{(name, version): False} for the packages an MSBuild file (.csproj, .fsproj, .vbproj, Directory.Packages.props)
    or a legacy packages.config pins to one version: PackageReference/PackageVersion with Include (or Update) and a
    Version attribute or element, and packages.config's <package id version>. A floating or ranged version
    (`6.*`, `[6,7)`) or an MSBuild property (`$(EfVersion)`) isn't one version, so it's left out; so are the
    packages these pull in, which only a lockfile lists."""
    found = {}
    for element in ElementTree.fromstring(text.encode()).iter():
        name, version = nuget_element_package(element)
        match = NUGET_VERSION_RE.match((version or "").strip())
        if name and match:
            mark(found, (name, match[1]), element.get("developmentDependency") == "true")
    return found


def nuget_element_package(element):
    """(name, version as written) for a package reference element, else (None, None)."""
    kind = xml_local(element.tag)
    if kind in ("PackageReference", "PackageVersion"):
        version = element.get("Version") or next(
            (child.text for child in element if xml_local(child.tag) == "Version"), None)
        return element.get("Include") or element.get("Update"), version
    if kind == "package":
        return element.get("id"), element.get(VERSION)
    return None, None


NUGET = "NuGet"
# File name (lower case) -> (OSV ecosystem, parser).
LOCKFILE_PARSERS = {"package-lock.json": ("npm", package_lock_packages),
                    "npm-shrinkwrap.json": ("npm", package_lock_packages),
                    "yarn.lock": ("npm", yarn_lock_packages), "pnpm-lock.yaml": ("npm", pnpm_lock_packages),
                    "composer.lock": ("Packagist", composer_lock_packages),
                    "packages.lock.json": (NUGET, nuget_lock_packages),
                    "directory.packages.props": (NUGET, nuget_xml_packages),
                    "packages.config": (NUGET, nuget_xml_packages)}
PROJECT_FILE_SUFFIXES = (".csproj", ".fsproj", ".vbproj")


def lockfile_parser(path):
    """(ecosystem, parser) for a lockfile or manifest the OSV audit reads, else None."""
    name = Path(path).name.lower()
    if name in LOCKFILE_PARSERS:
        return LOCKFILE_PARSERS[name]
    return (NUGET, nuget_xml_packages) if name.endswith(PROJECT_FILE_SUFFIXES) else None


def dependency_file(path):
    """A file either dependency audit reads (collect passes these past the lockfile exclusions)."""
    return lockfile_parser(path) is not None or bool(manifests([path], None, names_only=True))


def osv_post(url, body):
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as resp:
        return json.load(resp)


def osv_get(vuln_id):
    with urllib.request.urlopen(OSV_URL.format(vuln_id), timeout=10) as resp:
        return json.load(resp)


def osv_advisories(packages):
    """{(ecosystem, name, version): [vulnerability id]}, in batches."""
    packages = sorted(packages)
    hits = {}
    for start in range(0, len(packages), OSV_BATCH_SIZE):
        chunk = packages[start:start + OSV_BATCH_SIZE]
        body = {"queries": [{"package": {"name": n, "ecosystem": e}, VERSION: v} for e, n, v in chunk]}
        for pkg, result in zip(chunk, osv_post(OSV_BATCH_URL, body).get("results", []), strict=False):
            ids = [v["id"] for v in result.get("vulns") or []]
            if ids:
                hits[pkg] = ids
    return hits


def fixed_versions(vuln, name):
    # NuGet names are case-insensitive: the advisory may spell one differently from the project file.
    return sorted({event["fixed"] for affected in vuln.get("affected", [])
                   if str(affected.get("package", {}).get("name", "")).lower() == name.lower()
                   for rng in affected.get("ranges", []) for event in rng.get("events", []) if "fixed" in event})


def lockfile_line(text, name):
    """Line where the lockfile lists the package, or None."""
    needles = (f'"node_modules/{name}"', f'"{name}@', f"{name}@", f"/{name}@", f"/{name}/", f'"{name}": {{',
               f'"name": "{name}"', f'Include="{name}"', f'Update="{name}"', f'id="{name}"')
    for i, line in enumerate(text.splitlines(), 1):
        if any(n in line for n in needles):
            return i
    return None


def dependency_metrics(locked, advisories, findings):
    return {"vulnerable_dependencies": len({(ecosystem, *pkg) for _, ecosystem, packages in locked.values()
                                            for pkg in packages if (ecosystem, *pkg) in advisories}),
            "dependency_vulnerabilities": len(findings),
            "dependency_critical_vulnerabilities": sum(f.severity in ("blocker", "critical") for f in findings)}


class OsvLockfiles(Analyzer):
    """Known advisories in the exact package versions a lockfile or manifest pins, looked up in OSV: npm, yarn and
    pnpm lockfiles, composer.lock (PHP), and NuGet's packages.lock.json, project files, Directory.Packages.props
    and packages.config (.NET)."""

    name = "osv"

    @staticmethod
    def candidates(ctx):
        files = ctx.files if ctx.dependency_files is None else ctx.dependency_files
        return [f for f in files if lockfile_parser(f)]

    def applies(self, ctx):
        return bool(self.candidates(ctx))

    def available(self):
        return True

    @staticmethod
    def locked(ctx):
        """{lockfile: (its text, ecosystem, {(name, version): development only})} for the files that parse. A .NET
        project with a packages.lock.json beside it is read from the lockfile, which also has the transitive
        packages, not from its project file as well."""
        candidates = {f: parser for f in OsvLockfiles.candidates(ctx) if (parser := lockfile_parser(f))}
        locked_dirs = {Path(f).parent for f in candidates if Path(f).name.lower() == "packages.lock.json"}
        locked = {}
        for f, (ecosystem, parse) in candidates.items():
            if f.lower().endswith(PROJECT_FILE_SUFFIXES) and Path(f).parent in locked_dirs:
                continue
            try:
                text = (ctx.root / f).read_text(errors="replace")
                locked[f] = (text, ecosystem, parse(text))
            except (OSError, ValueError, yaml.YAMLError, ElementTree.ParseError, DefusedXmlException):
                continue
        return locked

    def all_details(self, advisories):
        ids = sorted({i for found in advisories.values() for i in found})
        with ThreadPoolExecutor(max_workers=8) as pool:
            return dict(zip(ids, pool.map(self.details, ids), strict=True))

    def run(self, ctx):
        locked = self.locked(ctx)
        try:
            advisories = osv_advisories({(ecosystem, *pkg) for _, ecosystem, packages in locked.values()
                                         for pkg in packages})
        except (OSError, ValueError) as exc:
            raise ToolError(f"OSV query failed: {exc}") from exc
        details = self.all_details(advisories)
        result = Result()
        for path, (text, ecosystem, packages) in sorted(locked.items()):
            result.findings += [self.finding(path, text, (name, version, dev), details.get(vid) or {"id": vid})
                                for (name, version), dev in sorted(packages.items())
                                for vid in advisories.get((ecosystem, name, version), [])]
        result.metrics |= dependency_metrics(locked, advisories, result.findings)
        return result

    @staticmethod
    def details(vuln_id):
        try:
            return osv_get(vuln_id)
        except (OSError, ValueError):
            return None

    @staticmethod
    def finding(path, text, package, vuln):
        """A development-only package (build tools, test runners) isn't shipped, so its advisory is for review."""
        name, version, dev = package
        ids = [vuln["id"], *vuln.get("aliases", [])]
        cve = next((a for a in ids if a.startswith("CVE-")), vuln["id"])
        rating = vuln.get("database_specific", {}).get("severity")
        fix = ", ".join(fixed_versions(vuln, name)) or "none available"
        summary = vuln.get("summary") or advisory_summary(vuln)
        where = " (development only)" if dev else ""
        return Finding("osv", cve, OSV_SEVERITY.get(rating, MAJOR), "security_hotspot" if dev else "vulnerability",
                       f"{name} {version}{where}: {cve} \u2014 fixed in {fix}. {summary}"[:600], path,
                       lockfile_line(text, name))
