"""ASP.NET configuration rules (catalog/codewatch/rules/dotnet-config.yml): baseline misconfigurations a one-line
scanner would find on the deployed site (PLAN.md steps 199-201)."""

import pytest

from core import catalog
from core.analyzers.base import Context
from core.analyzers.multi_tools import Semgrep
from tests.test_detection import semgrep_vulnerabilities

# Made-up keys in the shape of a machineKey, for the rule to find (not credentials).
VALIDATION_KEY = ("C50B3C89CB21F4F1422FF158A5B42D0E8DB8CB5CDA1742572A487D9401E3400267682B"  # pragma: allowlist secret
                  "202B746511891C1BAF47F8D25C07F6C39A104696DB51F17C529AD3CABE")  # pragma: allowlist secret
DECRYPTION_KEY = "8A9BE8FD67AF6979E7D20198CFEA50DD3D3799C77AF2B72F"  # pragma: allowlist secret
MACHINE_KEY = (f'<machineKey validationKey="{VALIDATION_KEY}" decryptionKey="{DECRYPTION_KEY}" validation="SHA1" '
               'decryption="AES" />')


def test_machine_key_committed_in_a_config_file(tmp_path):
    """A fixed machineKey in web.config (or a transform, or commented out) is a leaked key: anyone with the
    repository can forge ViewState and auth cookies. AutoGenerate, IsolateApps and deployment placeholders aren't
    keys, and other config files' unrelated hex values don't count."""
    if not Semgrep().available():
        pytest.skip("semgrep not installed")
    found = semgrep_vulnerabilities(tmp_path, {
        "Site/Web.config": (
            '<?xml version="1.0" encoding="utf-8"?>\n<configuration>\n  <system.web>\n'
            f'    {MACHINE_KEY}\n  </system.web>\n</configuration>\n'),
        "Site/Web.Release.config": (
            '<configuration xmlns:xdt="http://schemas.microsoft.com/XML-Document-Transform">\n  <system.web>\n'
            '    <machineKey\n      decryption="AES"\n'
            f'      decryptionKey="{DECRYPTION_KEY}"\n'
            '      xdt:Transform="Replace" />\n  </system.web>\n</configuration>\n'),
        "Old/web.config": f'<configuration>\n  <!-- {MACHINE_KEY} -->\n</configuration>\n',
        "Auto/web.config": (
            '<configuration>\n  <system.web>\n'
            '    <machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />\n'
            '  </system.web>\n</configuration>\n'),
        "Deploy/web.config": (
            '<configuration>\n  <system.web>\n'
            '    <machineKey validationKey="#{MachineValidationKey}" decryptionKey="$(MachineDecryptionKey)" />\n'
            '  </system.web>\n</configuration>\n'),
        "Other/app.config": (
            '<configuration>\n  <appSettings>\n'
            f'    <add key="BuildHash" value="{DECRYPTION_KEY}" />\n'
            '  </appSettings>\n</configuration>\n'),
    })
    assert found == {
        ("Site/Web.config", 4, "machinekey-in-config"),
        ("Site/Web.Release.config", 3, "machinekey-in-config"),
        ("Old/web.config", 2, "machinekey-in-config"),
    }


def test_password_in_a_connection_string(tmp_path):
    """A connection string with its password in web.config or appsettings.json is a committed database login;
    Integrated Security, an empty or placeholder password and the development settings files aren't flagged."""
    if not Semgrep().available():
        pytest.skip("semgrep not installed")
    found = semgrep_vulnerabilities(tmp_path, {
        "Site/Web.config": (
            '<configuration>\n  <connectionStrings>\n'
            '    <add name="Default" providerName="System.Data.SqlClient" connectionString="Data Source=sql01;'
            'Initial Catalog=App;User ID=appuser;Password=Winter2026!;" />\n'
            '    <add name="Reports" connectionString="Server=sql02;Database=Rep;Integrated Security=True;" />\n'
            '    <add name="Deploy" connectionString="Server=sql03;User Id=app;Password=#{DbPassword};" />\n'
            '    <add name="Empty" connectionString="Server=sql04;User Id=app;Password=;" />\n'
            '  </connectionStrings>\n</configuration>\n'),
        "Site/Web.Debug.config": (
            '<configuration>\n  <connectionStrings>\n'
            '    <add name="Default" connectionString="Server=.;User Id=sa;Password=dev;" />\n'
            '  </connectionStrings>\n</configuration>\n'),
        "Api/appsettings.json": (
            '{\n  "ConnectionStrings": {\n'
            '    "Default": "Server=db;Database=app;User Id=sa;Pwd=Passw0rd!;",\n'
            '    "Env": "Server=db;Database=app;User Id=sa;Password=${DB_PASSWORD};"\n'
            '  },\n  "Logging": {"LogLevel": {"Default": "Information"}}\n}\n'),
        "Api/appsettings.Production.json": (
            '{"ConnectionStrings": {"Default": "Host=pg;Username=app;Password=pr0d-S3cret"}}\n'),
        "Api/appsettings.Development.json": (
            '{"ConnectionStrings": {"Default": "Server=localhost;User Id=sa;Password=Passw0rd!;"}}\n'),
    })
    assert found == {
        ("Site/Web.config", 3, "password-in-connection-string"),
        ("Api/appsettings.json", 3, "password-in-connection-string"),
        ("Api/appsettings.Production.json", 1, "password-in-connection-string"),
    }


def test_secret_in_app_settings_is_a_hotspot(tmp_path):
    """An appSettings key named for a secret with a real-looking value is a hotspot to check; settings about
    passwords (RequirePassword, PasswordLength), booleans and placeholders aren't."""
    if not Semgrep().available():
        pytest.skip("semgrep not installed")
    files = {
        "web.config": (
            '<configuration>\n  <appSettings>\n'
            '    <add key="SmtpPassword" value="P@ssw0rd123" />\n'
            '    <add key="Payments.SecretKey" value="Pq8vXz2LmN4rT6yW" />\n'
            '    <add key="RequirePassword" value="true" />\n'
            '    <add key="PasswordLength" value="12" />\n'
            '    <add key="ApiKey" value="#{ApiKey}" />\n'
            '    <add key="AuthToken" value="" />\n'
            '  </appSettings>\n</configuration>\n'),
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    ctx = Context(root=tmp_path, files=list(files), semgrep_config="", custom_rules=catalog.custom_semgrep_rules())
    found = {(f.path, f.line, f.rule.rsplit(".", 1)[1], f.type) for f in Semgrep().run(ctx).findings}
    assert found == {
        ("web.config", 3, "secret-in-app-settings", "security_hotspot"),
        ("web.config", 4, "secret-in-app-settings", "security_hotspot"),
    }


def test_debug_trace_and_detailed_errors_in_web_config(tmp_path):
    """customErrors Off, tracing on, compilation debug and IIS detailed errors in web.config (or the release
    transform) are hotspots; Web.Debug.config, RemoteOnly, debug="false" and trace off aren't."""
    if not Semgrep().available():
        pytest.skip("semgrep not installed")
    files = {
        "Site/Web.config": (
            '<configuration>\n  <system.web>\n    <compilation debug="true" targetFramework="4.8" />\n'
            '    <customErrors mode="Off" />\n    <trace enabled="true" pageOutput="true" />\n  </system.web>\n'
            '  <system.webServer>\n    <httpErrors errorMode="Detailed" />\n  </system.webServer>\n'
            '</configuration>\n'),
        "Safe/Web.config": (
            '<configuration>\n  <system.web>\n    <compilation debug="false" />\n'
            '    <customErrors mode="RemoteOnly" defaultRedirect="~/Error" />\n    <trace enabled="false" />\n'
            '  </system.web>\n</configuration>\n'),
        "Safe/Web.Debug.config": (
            '<configuration>\n  <system.web>\n    <compilation debug="true" />\n    <customErrors mode="Off" />\n'
            '  </system.web>\n</configuration>\n'),
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    ctx = Context(root=tmp_path, files=list(files), semgrep_config="", custom_rules=catalog.custom_semgrep_rules())
    found = {(f.path, f.line, f.type) for f in Semgrep().run(ctx).findings
             if f.rule == "codewatch.dotnet.debug-or-errors-shown"}
    assert found == {("Site/Web.config", 3, "security_hotspot"), ("Site/Web.config", 4, "security_hotspot"),
                     ("Site/Web.config", 5, "security_hotspot"), ("Site/Web.config", 8, "security_hotspot")}
