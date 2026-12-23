"""Build uninstall, removal, and install commands from untrusted inventory rows.

Every value on an inventory row (display names, registry uninstall strings,
service names, package IDs) was written by some other installer. Nothing here
hands row text to a shell: a value must match the narrow shape its command
accepts and is then written as a single-quoted PowerShell literal. Anything
else comes back as review-only text for a person to read.
"""

import ntpath
import os
import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from .models import Application

# PowerShell closes a single-quoted string on any of these characters, so all
# of them have to be doubled inside a literal.
_SINGLE_QUOTES = "'" + "".join(map(chr, (0x2018, 0x2019, 0x201A, 0x201B)))
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_GUID = r"\{[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\}"
_MSI_UNINSTALL = re.compile(
    r'"?(?:(?:%SystemRoot%|%windir%|[A-Z]:\\Windows)\\(?:System32|SysWOW64)\\)?'
    r'msiexec(?:\.exe)?"?\s+/[XI]\s*"?(' + _GUID + r')"?'
    r"(?:\s+/(?:qn|qb[!+-]*|quiet|passive|norestart))*\s*",
    re.IGNORECASE,
)
_APPX_FULL_NAME = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9.-]*_[0-9.]+_[A-Za-z0-9]+_[A-Za-z0-9.~-]*_[A-Za-z0-9]{13}"
)
_APPX_PACKAGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~-]*")
_CMDLET_TOKEN = re.compile(
    r"\s*(?:"
    r'"(?P<double>[^"]*)"'
    r"|'(?P<single>(?:[^{q}]|(?P<pair>[{q}])(?P=pair))*)'"
    r"|(?P<bare>[A-Za-z0-9._~-]+)"
    r")(?=\s|$)".replace("{q}", _SINGLE_QUOTES)
)

_WINGET_PART = r'[^.\s\\/:*?"<>|\x00-\x1f]{1,32}'
_WINGET_PACKAGE_ID = re.compile(_WINGET_PART + r"(?:\." + _WINGET_PART + r"){1,7}")
_WINGET_STORE_ID = re.compile(r"9[A-Z0-9]{11}|XP[A-Z0-9]{12}")
_ELLIPSIS = chr(0x2026)
_WINGET_BARE_ID = re.compile(r"[A-Za-z][A-Za-z0-9.+_-]*")
_PIP_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_PIP_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+!_-]*")
_PACKAGE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .+_~()-]*")
# Characters that a .cmd shim or a package manager's own parser gives meaning
# to even when PowerShell passes them through literally.
_UNSAFE_PACKAGE_CHARS = re.compile(r'[\s"&|<>^%;,\\/:*?\x00-\x1f\x7f-\x9f]')

# These rows aren't programs. AppList 1.9 put the service name in winget_id.
_NOT_A_PACKAGE = {
    "Driver", "Scheduled Task", "Service", "Startup", "Windows Feature", "WSL Distro",
}

_STARTUP_FOLDER_SUFFIX = r"\start menu\programs\startup"
_STARTUP_EXTENSIONS = {".lnk", ".bat", ".cmd", ".exe"}


@dataclass(frozen=True)
class ScriptAction:
    """A runnable PowerShell statement, or a note for a person to read."""

    script: str = ""
    note: str = ""
    package_manager: bool = False
    per_user: bool = False


def ps_quote(value: object) -> str:
    """Return value as a single-quoted PowerShell literal."""
    text = re.sub(f"([{_SINGLE_QUOTES}])", r"\1\1", str(value))
    # As a bare argument even a quoted --% makes PowerShell read the rest of
    # the line as plain text, closing quotes included. Parentheses stop that.
    return "('--%')" if text == "--%" else f"'{text}'"


def single_line(value: object) -> str:
    """Collapse control characters and line breaks so text stays on one line."""
    return " ".join(_CONTROL_CHARS.sub(" ", str(value or "")).split())


def _parse_cmdlet(command: str) -> List[str]:
    """Split a recorded cmdlet call into literal tokens, or return [] if it isn't one."""
    text = (command or "").strip()
    if not text or _CONTROL_CHARS.search(text):
        return []
    tokens: List[str] = []
    position = 0
    while position < len(text):
        match = _CMDLET_TOKEN.match(text, position)
        if not match:
            return []
        if match.group("double") is not None:
            tokens.append(match.group("double"))
        elif match.group("single") is not None:
            tokens.append(re.sub(f"([{_SINGLE_QUOTES}])\\1", r"\1", match.group("single")))
        else:
            tokens.append(match.group("bare"))
        position = match.end()
    return tokens


def _cmdlet_operands(command: str, *shape: Optional[str]) -> List[str]:
    """Return the operands of a cmdlet call that matches shape exactly.

    None marks an operand slot; every other entry must appear verbatim.
    """
    tokens = _parse_cmdlet(command)
    if len(tokens) != len(shape):
        return []
    operands = []
    for token, expected in zip(tokens, shape):
        if expected is None:
            if not token:
                return []
            operands.append(token)
        elif token.lower() != expected.lower():
            return []
    return operands


def msi_product_code(command: str) -> str:
    """Return the product code when command is a plain MSI uninstall, else ''."""
    match = _MSI_UNINSTALL.fullmatch((command or "").strip())
    return match.group(1).upper() if match else ""


def appx_package_full_name(command: str) -> str:
    """Return the package full name from a recorded Remove-AppxPackage call, else ''."""
    operands = _cmdlet_operands(command, "Remove-AppxPackage", None) or _cmdlet_operands(
        command, "Remove-AppxPackage", "-Package", None
    )
    if operands and _APPX_FULL_NAME.fullmatch(operands[0]):
        return operands[0]
    return ""


def appx_family_name(full_name: str) -> str:
    """Return the family name in a package full name: name_version_arch_resource_publisher."""
    parts = full_name.split("_")
    return f"{parts[0]}_{parts[4]}" if len(parts) == 5 and parts[0] and parts[4] else ""


def is_winget_package_id(value: str) -> bool:
    """Return True for an ID from the winget source.

    winget also lists programs it can't match under local IDs such as
    ARP\\Machine\\X64\\Name, and older versions cut long IDs short with an
    ellipsis. Neither can be installed or imported.
    """
    text = value or ""
    return (
        bool(_WINGET_PACKAGE_ID.fullmatch(text))
        and not text.startswith("-")
        and _ELLIPSIS not in text
    )


def winget_id_source(value: str) -> str:
    """Return the winget source an ID belongs to: winget, msstore, or ''."""
    if is_winget_package_id(value):
        return "winget"
    return "msstore" if _WINGET_STORE_ID.fullmatch(value or "") else ""


def winget_source(app: Application) -> str:
    """Return the winget source that can install a row: winget, msstore, or ''."""
    return "" if app.app_type in _NOT_A_PACKAGE else winget_id_source(app.winget_id)


def restore_method(app: Application) -> str:
    """Return what a restore bundle uses to put a row back, or '' for by hand.

    A row gets one method, so an app never comes back twice.
    """
    if app.app_type == "Python Package":
        return "pip" if _PIP_NAME.fullmatch(app.name) else ""
    if chocolatey_package(app):
        return "chocolatey"
    return winget_source(app)


def chocolatey_package(app: Application) -> str:
    """Return the Chocolatey package that puts a row back, or ''."""
    name = app.name if app.app_type == "Chocolatey" else app.chocolatey_id
    return name if _package_literal(name) else ""


def _winget_id_literal(app: Application) -> str:
    if not winget_source(app) or _UNSAFE_PACKAGE_CHARS.search(app.winget_id):
        return ""
    return app.winget_id if _WINGET_BARE_ID.fullmatch(app.winget_id) else ps_quote(app.winget_id)


def _package_literal(value: str) -> str:
    """Quote a Chocolatey or Scoop package name, or return '' when it isn't one."""
    if not value or value.startswith("-") or _UNSAFE_PACKAGE_CHARS.search(value):
        return ""
    lowered = value.lower()
    # "all" and *.config name every package or a file, not one package.
    if lowered == "all" or lowered.endswith((".config", ".nupkg", ".json")):
        return ""
    return ps_quote(value)


def _version_argument(version: str) -> str:
    return f" --version {ps_quote(version)}" if _PACKAGE_VERSION.fullmatch(version or "") else ""


def _review(app: Application, reason: str, recorded: str = "") -> ScriptAction:
    return ScriptAction(note=f"REVIEW: {app.name}: {reason}" + (f": {recorded}" if recorded else ""))


def _service_removal(app: Application) -> ScriptAction:
    operands = _cmdlet_operands(
        app.uninstall_command, "Set-Service", "-Name", None, "-StartupType", "Disabled"
    )
    if operands and not re.search(r"[*?/\\]", operands[0]):
        return ScriptAction(
            f"Set-Service -Name {ps_quote(operands[0])} -StartupType Disabled -ErrorAction Stop"
        )
    return _review(app, "the service name can't be used safely", app.uninstall_command)


def _task_removal(app: Application) -> ScriptAction:
    operands = _cmdlet_operands(
        app.uninstall_command, "Disable-ScheduledTask", "-TaskName", None, "-TaskPath", None
    )
    if operands:
        task_name, task_path = operands
        if (
            not re.search(r'[*?/\\:"<>|]', task_name)
            and task_path.startswith("\\")
            and task_path.endswith("\\")
            and not re.search(r'[*?/:"<>|]', task_path)
        ):
            return ScriptAction(
                f"Disable-ScheduledTask -TaskName {ps_quote(task_name)} "
                f"-TaskPath {ps_quote(task_path)} -ErrorAction Stop"
            )
    return _review(app, "the task name or path can't be used safely", app.uninstall_command)


def _startup_removal(app: Application) -> ScriptAction:
    path = app.executable_path
    if app.source == "Startup Folder" and path:
        folder = ntpath.dirname(path)
        stem, extension = ntpath.splitext(ntpath.basename(path))
        if (
            not _CONTROL_CHARS.search(path)
            and ntpath.isabs(path)
            and ntpath.normpath(path) == path
            and ntpath.normcase(folder) == ntpath.normcase(app.install_location)
            and folder.lower().endswith(_STARTUP_FOLDER_SUFFIX)
            and stem == app.name
            and extension.lower() in _STARTUP_EXTENSIONS
        ):
            return ScriptAction(f"Remove-Item -LiteralPath {ps_quote(path)} -Force -ErrorAction Stop")
        return _review(app, "the startup file isn't in a Startup folder", path)
    return _review(
        app,
        "remove this value from the Run key by hand. It starts",
        app.uninstall_command,
    )


def removal_blocked(app: Application) -> bool:
    """Return True for a program Windows won't remove, by its registry entry or because it's part of Windows."""
    return app.signature_kind == "System" or bool(app.uninstall_registry_key) and not app.uninstall_command


def removal_action(app: Application, blocked: bool = False) -> Optional[ScriptAction]:
    """Return the removal or disable entry for a row, or None if it has neither.

    Pass blocked for a redacted copy, which no longer shows removal_blocked.
    """
    app_type = app.app_type
    recorded = app.uninstall_command

    if blocked or removal_blocked(app):
        # winget needs the same recorded command, so it can't remove these either.
        return _review(app, "Windows lists no way to remove this program")
    if app_type == "Store App":
        package = appx_package_full_name(recorded)
        if package:
            return ScriptAction(
                f"Remove-AppxPackage -Package {ps_quote(package)} -ErrorAction Stop", per_user=True
            )
        return _review(app, "no exact Store package name was recorded", recorded)
    if app_type == "Provisioned Package":
        operands = _cmdlet_operands(
            recorded, "Remove-AppxProvisionedPackage", "-Online", "-PackageName", None
        )
        if operands and _APPX_PACKAGE_NAME.fullmatch(operands[0]):
            return ScriptAction(
                f"Remove-AppxProvisionedPackage -Online -PackageName {ps_quote(operands[0])} "
                "-ErrorAction Stop | Out-Null"
            )
        return _review(app, "no exact provisioned package name was recorded", recorded)
    if app_type == "Service":
        return _service_removal(app)
    if app_type == "Scheduled Task":
        return _task_removal(app)
    if app_type == "Startup":
        return _startup_removal(app)
    if app_type in {"Chocolatey", "Scoop"}:
        package = _package_literal(app.name)
        if not package:
            return _review(app, "the package name can't be used safely")
        command = f"choco uninstall {package} -y" if app_type == "Chocolatey" else f"scoop uninstall {package}"
        return ScriptAction(command, package_manager=True, per_user=app_type == "Scoop")
    if app_type == "Python Package":
        if not _PIP_NAME.fullmatch(app.name):
            return _review(app, "the package name can't be used safely")
        return ScriptAction(
            f"py -m pip uninstall -y {ps_quote(app.name)}", package_manager=True, per_user=True
        )

    # A winget row says whose it is only through the key it's installed under.
    per_user = app.architecture == "User" or (
        app_type == "Winget" and not app.uninstall_registry_key.startswith("HKEY_LOCAL_MACHINE")
    )
    # A name alone could remove some other program.
    winget_id = "" if app.winget_match else _winget_id_literal(app)
    version = _version_argument(app.winget_version)
    # winget won't choose between several installs of one package.
    if winget_id and (version or not app.winget_version):
        return ScriptAction(
            f"winget uninstall --id {winget_id}{version} --exact --silent --accept-source-agreements",
            package_manager=True,
            per_user=per_user,
        )
    product_code = msi_product_code(recorded)
    if product_code:
        return ScriptAction(f"Invoke-MsiUninstall {ps_quote(product_code)}", per_user=per_user)
    if recorded:
        return _review(app, "check the program's own uninstall command, then run it yourself", recorded)
    if winget_id:
        return _review(app, f"{app.winget_id} is installed more than once, and winget can't tell which is which")
    return None


def install_action(app: Application, exact_versions: bool = False) -> ScriptAction:
    """Return the package-manager install entry for a row, or a manual note."""
    package = _package_literal(app.chocolatey_id)
    if package:
        return ScriptAction(f"choco install {package} -y", package_manager=True)
    winget_id = _winget_id_literal(app)
    if winget_id:
        version = _version_argument(app.version) if exact_versions else ""
        command = (
            f"winget install --id {winget_id}{version} --exact --source {winget_source(app)} "
            "--accept-package-agreements --accept-source-agreements"
        )
        if app.winget_match:
            return _review(app, f"only the name matches {app.winget_id}. If it's the same program, run", command)
        return ScriptAction(command, package_manager=True)
    if app.app_type == "Python Package" and _PIP_NAME.fullmatch(app.name):
        pinned = f"=={app.version}" if _PIP_VERSION.fullmatch(app.version or "") else ""
        return ScriptAction(f"py -m pip install {ps_quote(app.name + pinned)}", package_manager=True)
    if app.app_type in {"Chocolatey", "Scoop"}:
        package = _package_literal(app.name)
        if package and app.app_type == "Chocolatey":
            return ScriptAction(
                f"choco install {package}{_version_argument(app.version)} -y", package_manager=True
            )
        if package:
            return ScriptAction(f"scoop install {package}", package_manager=True)
    details = f"{app.name} v{app.version}" + (f" ({app.publisher})" if app.publisher else "")
    return ScriptAction(note=f"Manual: {details}")


def windows_path(*parts: str) -> str:
    return os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", *parts)


def system_path(*parts: str) -> str:
    return windows_path("System32", *parts)


def launchable_uninstall(app: Application) -> List[str]:
    """Return the argument list AppList may start itself, or [] for review-only rows.

    Only two shapes qualify: Windows Installer by product code, and a Store
    package by its full name. Both are rebuilt from the validated identifier, so
    none of the recorded command text reaches the new process.
    """
    if app.app_type == "Store App":
        package = appx_package_full_name(app.uninstall_command)
        if package:
            return [
                system_path("WindowsPowerShell", "v1.0", "powershell.exe"),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"Remove-AppxPackage -Package {ps_quote(package)} -ErrorAction Stop",
            ]
        return []
    if app.app_type in {"Startup", "Service", "Scheduled Task", "Provisioned Package"}:
        return []
    product_code = msi_product_code(app.uninstall_command)
    if product_code:
        return [system_path("msiexec.exe"), f"/X{product_code}"]
    return []


# Exit codes that mean the program is gone (1605, 1614) or that Windows wants a
# restart (1641, 3010). Chocolatey passes the same ones on.
_REMOVAL_OK_CODES = "0, 1605, 1614, 1641, 3010"
_INSTALL_OK_CODES = "0, 1641, 3010"

_STEP_FUNCTION = """\
$script:done = 0
$script:skipped = 0
$script:failed = 0

function Invoke-Step {
    param([string]$Label, [scriptblock]$Action, [switch]$PackageManager, [switch]$PerUser)
    $command = $Action.ToString().Trim()
    if ($DryRun) {
        Write-Host "[dry run] ${Label}: $command" -ForegroundColor Yellow
        return
    }
    $reason = ''
    if ($PackageManager -and -not $AllowPackageManagers) { $reason = 'needs -AllowPackageManagers' }
    elseif ($PerUser -and $otherAccount) { $reason = 'may belong to the signed-in account, so run it from there' }
    if ($reason) {
        Write-Host "[skipped] ${Label} ($reason): $command" -ForegroundColor Yellow
        $script:skipped++
        return
    }
    Write-Host "[run] ${Label}: $command" -ForegroundColor Cyan
    # Python runs a pip.py from the current folder before the real one.
    Push-Location -LiteralPath ([Environment]::SystemDirectory)
    try {
        $global:LASTEXITCODE = 0
        & $Action
        if ($LASTEXITCODE -notin %OK_CODES%) { throw "exit code $LASTEXITCODE" }
        $script:done++
    } catch {
        Write-Warning "Failed: ${Label}: $($_.Exception.Message)"
        $script:failed++
    } finally {
        Pop-Location
    }
}
"""

_REMOVAL_FUNCTIONS = """\
function Invoke-MsiUninstall([string]$ProductCode) {
    $msiexec = Join-Path $env:SystemRoot 'System32\\msiexec.exe'
    $process = Start-Process $msiexec -ArgumentList "/x $ProductCode /passive /norestart" -Wait -PassThru
    $global:LASTEXITCODE = $process.ExitCode
}

# If you gave another account's password to get administrator rights, this
# window can't see what the signed-in person installed for themselves.
$otherAccount = $false
if (-not $DryRun) {
    $session = (Get-Process -Id $PID).SessionId
    $desktop = Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$session" |
        Select-Object -First 1
    if ($desktop) {
        $signedIn = (Invoke-CimMethod -InputObject $desktop -MethodName GetOwnerSid).Sid
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $otherAccount = [bool]$signedIn -and $signedIn -ne $me
    }
}
"""


def build_script(
    header: Sequence[str],
    sections: Sequence[Tuple[str, Sequence[Tuple[str, ScriptAction]]]],
    *,
    removal: bool = False,
) -> str:
    """Return a PowerShell script that only prints its steps until it's told to run them."""
    lines = ["#Requires -RunAsAdministrator"] if removal else []
    lines.extend(f"# {single_line(line)}".rstrip() for line in header)
    lines.append("param([switch]$Run" + (", [switch]$AllowPackageManagers)" if removal else ")"))
    lines.extend(["", "$DryRun = $true", "if ($Run) { $DryRun = $false }"])
    if not removal:
        # Every step here is a package manager, so -Run is the only switch.
        lines.append("$AllowPackageManagers = $true")
    codes = _REMOVAL_OK_CODES if removal else _INSTALL_OK_CODES
    lines.append(_STEP_FUNCTION.replace("%OK_CODES%", codes))
    if removal:
        lines.append(_REMOVAL_FUNCTIONS)
    for title, steps in sections:
        if title:
            lines.append(f"# {single_line(title)}")
        for label, action in steps:
            if not action.script:
                lines.append(f"# {single_line(action.note)}")
                continue
            switches = " -PackageManager" if action.package_manager else ""
            switches += " -PerUser" if action.per_user else ""
            lines.append(
                f"Invoke-Step -Label {ps_quote(single_line(label))}{switches} -Action {{ {action.script} }}"
            )
        lines.append("")
    lines.extend([
        "if ($DryRun) { Write-Host 'Nothing was changed. Add -Run to do it.' -ForegroundColor Green }",
        "else { Write-Host \"Done: $script:done, skipped: $script:skipped, failed: $script:failed\" }",
        "if ($script:failed) { exit 1 }",
    ])
    return "\n".join(lines) + "\n"
