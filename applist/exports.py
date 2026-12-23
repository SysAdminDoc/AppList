"""Export writers for all supported output formats."""

import csv
import copy
import json
import os
import re
import shutil
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import APP_NAME, APP_VERSION, JSON_SCHEMA_VERSION
from .commands import winget_source
from .models import Application, ScanDiagnostic, application_identity


def _diagnostic_dicts(diagnostics: Optional[List[ScanDiagnostic]]) -> List[Dict[str, Any]]:
    return [diagnostic.to_dict() for diagnostic in diagnostics or []]


def _has_reportable_diagnostics(diagnostics: Optional[List[ScanDiagnostic]]) -> bool:
    return any(
        diagnostic.status in {"skipped", "warning", "failed"} or diagnostic.warnings
        for diagnostic in diagnostics or []
    )


def _redact_text(value: Any) -> str:
    """Remove local account, profile, and host tokens from export text."""
    text = str(value or "")
    username = os.environ.get("USERNAME", "")
    userprofile = os.environ.get("USERPROFILE", "")
    hostname = os.environ.get("COMPUTERNAME", "")

    if userprofile:
        text = re.sub(re.escape(userprofile), "<REDACTED_PATH>", text, flags=re.IGNORECASE)
    if username and len(username) > 2:
        text = re.sub(re.escape(username), "<REDACTED_USER>", text, flags=re.IGNORECASE)
    if hostname and len(hostname) > 2:
        text = re.sub(re.escape(hostname), "<REDACTED_HOST>", text, flags=re.IGNORECASE)
    return text


def redact_diagnostics(
    diagnostics: Optional[List[ScanDiagnostic]],
) -> List[ScanDiagnostic]:
    """Return diagnostic copies without host, account, or profile fragments."""
    redacted: List[ScanDiagnostic] = []
    for diagnostic in diagnostics or []:
        copy_of_diagnostic = copy.copy(diagnostic)
        copy_of_diagnostic.source = _redact_text(diagnostic.source)
        # Warning payloads often contain command lines and subprocess output;
        # preserving their wording would recreate the very metadata redaction
        # is intended to protect.
        copy_of_diagnostic.warnings = ["Redacted warning" for _ in diagnostic.warnings]
        redacted.append(copy_of_diagnostic)
    return redacted


def redact_applications(apps: List[Application]) -> List[Application]:
    """Return copies of applications with privacy-sensitive fields redacted."""
    redacted = []
    for app in apps:
        r = copy.copy(app)
        for field_name in (
            "name",
            "publisher",
            "version",
            "install_date",
            "last_used_date",
            "estimated_size",
            "source",
            "architecture",
            "app_type",
            "winget_id",
            "upgrade_available",
            "pin_status",
            "consistency_status",
            "measured_size",
            "bloatware",
            "startup_impact",
        ):
            setattr(r, field_name, _redact_text(getattr(r, field_name, "")))
        r.install_location = _redact_text(r.install_location)
        r.executable_path = _redact_text(r.executable_path)
        r.uninstall_registry_key = ""
        r.uninstall_command = ""
        r.sha256_hash = ""
        r.virustotal_url = ""
        r.identity_key = ""
        redacted.append(r)
    return redacted


def _prepare_export_apps(apps: List[Application], redacted: bool) -> List[Application]:
    return redact_applications(apps) if redacted else apps


def _prepare_export_diagnostics(
    diagnostics: Optional[List[ScanDiagnostic]],
    redacted: bool,
) -> Optional[List[ScanDiagnostic]]:
    return redact_diagnostics(diagnostics) if redacted else diagnostics


def _export_machine_label(redacted: bool) -> str:
    return "Redacted" if redacted else os.environ.get("COMPUTERNAME", "Unknown")


def _export_user_label(redacted: bool) -> str:
    return "Redacted" if redacted else os.environ.get("USERNAME", "Unknown")


def _write_text_diagnostics(f, diagnostics: Optional[List[ScanDiagnostic]]):
    if not _has_reportable_diagnostics(diagnostics):
        return
    f.write("Scan Diagnostics\n")
    f.write("-" * 80 + "\n")
    for diagnostic in diagnostics or []:
        if diagnostic.status not in {"skipped", "warning", "failed"} and not diagnostic.warnings:
            continue
        f.write(
            f"{diagnostic.source}: {diagnostic.status}; "
            f"rows={diagnostic.row_count}; duration={diagnostic.duration_seconds:.3f}s\n"
        )
        for warning in diagnostic.warnings:
            f.write(f"  Warning: {warning}\n")
    f.write("\n")


def write_txt_export(
    apps: List[Application],
    filepath: str,
    diagnostics: Optional[List[ScanDiagnostic]] = None,
    *,
    redacted: bool = False,
):
    """Write applications to a TXT report."""
    apps = _prepare_export_apps(apps, redacted)
    diagnostics = _prepare_export_diagnostics(diagnostics, redacted)
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write("=" * 100 + "\n")
        f.write(f"  {APP_NAME} - Application Inventory Report\n")
        f.write(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"  Total Applications: {len(apps)}\n")
        f.write("=" * 100 + "\n\n")
        _write_text_diagnostics(f, diagnostics)

        for i, app in enumerate(apps, 1):
            f.write(f"[{i:04d}] {app.name}\n")
            f.write("-" * 80 + "\n")
            if app.publisher:
                f.write(f"       Publisher:        {app.publisher}\n")
            if app.version:
                f.write(f"       Version:          {app.version}\n")
            if app.install_date:
                f.write(f"       Install Date:     {app.install_date}\n")
            if app.last_used_date:
                f.write(f"       Last Used:        {app.last_used_date}\n")
            if app.install_location:
                f.write(f"       Install Location: {app.install_location}\n")
            if app.executable_path:
                f.write(f"       Executable:       {app.executable_path}\n")
            if app.uninstall_registry_key:
                f.write(f"       Registry Key:     {app.uninstall_registry_key}\n")
            if app.uninstall_command:
                f.write(f"       Uninstall Cmd:    {app.uninstall_command}\n")
            if app.estimated_size:
                f.write(f"       Size:             {app.estimated_size}\n")
            if app.sha256_hash:
                f.write(f"       SHA-256:          {app.sha256_hash}\n")
            if app.virustotal_url:
                f.write(f"       VirusTotal:       {app.virustotal_url}\n")
            if app.consistency_status:
                f.write(f"       Consistency:      {app.consistency_status}\n")
            if app.measured_size:
                f.write(f"       Measured Size:    {app.measured_size}\n")
            if app.bloatware:
                f.write(f"       Bloatware:        {app.bloatware}\n")
            f.write(f"       Type:             {app.app_type}\n")
            f.write(f"       Source:           {app.source}\n")
            f.write("\n")

        f.write("=" * 100 + "\n")
        f.write("  End of Report\n")
        f.write("=" * 100 + "\n")


def write_csv_export(apps: List[Application], filepath: str, *, redacted: bool = False):
    """Write applications to CSV."""
    apps = _prepare_export_apps(apps, redacted)
    with open(filepath, 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow([
            "Application Name",
            "Identity Key",
            "Publisher",
            "Version",
            "Install Date",
            "Last Used",
            "Install Location",
            "Executable Path",
            "Registry Key",
            "Uninstall Command",
            "Estimated Size",
            "Source",
            "Architecture",
            "Type",
            "Winget ID",
            "Update Available",
            "Pin Status",
            "SHA-256",
            "VirusTotal URL",
            "Consistency",
            "Measured Size",
            "Bloatware",
            "Startup Impact",
        ])
        for app in apps:
            writer.writerow(app.to_export_row())


def get_markdown_groups(apps: List[Application]) -> List[Tuple[str, List[Application]]]:
    """Group applications for Markdown export without dropping unknown types."""
    group_titles = {
        "Desktop": "Desktop Apps",
        "Store App": "Store / UWP Apps",
        "Provisioned Package": "Provisioned Packages",
        "Desktop (Unregistered)": "Unregistered (Program Files)",
        "Chocolatey": "Chocolatey Packages",
        "Scoop": "Scoop Apps",
        "Python Package": "Python Packages (pip)",
        "Service": "Windows Services",
        "Scheduled Task": "Scheduled Tasks",
    }
    group_order = [
        "Desktop",
        "Store App",
        "Provisioned Package",
        "Desktop (Unregistered)",
        "Chocolatey",
        "Scoop",
        "Python Package",
        "Service",
        "Scheduled Task",
    ]
    groups: Dict[str, List[Application]] = {}
    for app in apps:
        groups.setdefault(app.app_type or "Unknown", []).append(app)

    ordered_types = [app_type for app_type in group_order if app_type in groups]
    ordered_types.extend(
        sorted(app_type for app_type in groups if app_type not in group_titles)
    )
    return [(group_titles.get(app_type, app_type), groups[app_type]) for app_type in ordered_types]


def write_markdown_export(
    apps: List[Application],
    filepath: str,
    diagnostics: Optional[List[ScanDiagnostic]] = None,
    *,
    redacted: bool = False,
):
    """Write applications to a Markdown report grouped by type."""
    apps = _prepare_export_apps(apps, redacted)
    diagnostics = _prepare_export_diagnostics(diagnostics, redacted)
    hostname = _export_machine_label(redacted)
    username = _export_user_label(redacted)

    def _md_row(i: int, app: Application) -> str:
        name = app.name.replace("|", "\\|")
        pub = app.publisher.replace("|", "\\|")
        wid = app.winget_id if app.winget_id else ""
        vt_link = f"[Report]({app.virustotal_url})" if app.virustotal_url else ""
        consistency = app.consistency_status.replace("|", "\\|")
        return (
            f"| {i} | {name} | {pub} | {app.version} | {app.install_date} | "
            f"{app.last_used_date} | {app.estimated_size} | {wid} | {app.sha256_hash} | {vt_link} | {consistency} |\n"
        )

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(f"# Application Inventory — {hostname}\n\n")
        f.write(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  \n")
        f.write(f"**Machine:** `{hostname}` / `{username}`  \n")
        f.write(f"**Total:** {len(apps)} applications  \n\n")
        f.write("---\n\n")
        if _has_reportable_diagnostics(diagnostics):
            f.write("## Scan Diagnostics\n\n")
            f.write("| Source | Status | Rows | Duration | Warnings |\n")
            f.write("|--------|--------|------|----------|----------|\n")
            for diagnostic in diagnostics or []:
                if diagnostic.status not in {"skipped", "warning", "failed"} and not diagnostic.warnings:
                    continue
                warnings = "<br>".join(w.replace("|", "\\|") for w in diagnostic.warnings)
                f.write(
                    f"| {diagnostic.source} | {diagnostic.status} | {diagnostic.row_count} | "
                    f"{diagnostic.duration_seconds:.3f}s | {warnings} |\n"
                )
            f.write("\n")

        for group_name, group in get_markdown_groups(apps):
            if not group:
                continue
            f.write(f"## {group_name} ({len(group)})\n\n")
            f.write("| # | Name | Publisher | Version | Install Date | Last Used | Size | Winget ID | SHA-256 | VirusTotal | Consistency |\n")
            f.write("|---|------|-----------|---------|--------------|-----------|------|-----------|---------|------------|-------------|\n")
            for i, app in enumerate(group, 1):
                f.write(_md_row(i, app))
            f.write("\n")


def write_json_export(
    apps: List[Application],
    filepath: str,
    diagnostics: Optional[List[ScanDiagnostic]] = None,
    *,
    redacted: bool = False,
):
    """Write applications to AppList JSON."""
    apps = _prepare_export_apps(apps, redacted)
    diagnostics = _prepare_export_diagnostics(diagnostics, redacted)
    hostname = _export_machine_label(redacted)
    export_data = {
        "schema": f"AppList/{JSON_SCHEMA_VERSION}",
        "generated": datetime.now().isoformat(),
        "machine": hostname,
        "redacted": redacted,
        "total": len(apps),
        "applications": [app.to_dict() for app in apps],
    }
    if _has_reportable_diagnostics(diagnostics):
        export_data["diagnostics"] = _diagnostic_dicts(diagnostics)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(export_data, f, indent=2, ensure_ascii=False)


_WINGET_SOURCE_DETAILS = {
    "winget": {
        "Argument": "https://cdn.winget.microsoft.com/cache",
        "Identifier": "Microsoft.Winget.Source_8wekyb3d8bbwe",
        "Name": "winget",
        "Type": "Microsoft.PreIndexed.Package",
    },
    "msstore": {
        "Argument": "https://storeedgefd.dsx.mp.microsoft.com/v9.0",
        "Identifier": "StoreEdgeFD",
        "Name": "msstore",
        "Type": "Microsoft.Rest",
    },
}
# winget stops the whole import at the first package it can't find without this.
WINGET_IMPORT_OPTIONS = "--ignore-unavailable --accept-package-agreements --accept-source-agreements"
_WINGET_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .+_~()-]*")
_WINGET_DATE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", re.IGNORECASE
)


def count_without_winget_package(apps: List[Application]) -> int:
    """Return how many rows a winget import file leaves out."""
    return sum(1 for app in apps if not winget_source(app))


def write_winget_export(
    apps: List[Application],
    filepath: str,
    *,
    redacted: bool = False,
    exact_versions: bool = False,
) -> int:
    """Write matched apps as a winget import file and return the package count.

    winget installs the newest version of each package unless exact_versions
    asks for the recorded one.
    """
    apps = _prepare_export_apps(apps, redacted)
    matched: Dict[str, List[Application]] = {}
    for app in apps:
        if winget_source(app):
            matched.setdefault(app.winget_id.casefold(), []).append(app)
    if not matched:
        raise ValueError("No applications with winget IDs are available to export.")

    packages: Dict[str, List[Dict[str, str]]] = {}
    for rows in matched.values():
        package = {"PackageIdentifier": rows[0].winget_id}
        recorded = {row.version for row in rows}
        # Rows that disagree can't say which version to ask for.
        if exact_versions and len(recorded) == 1 and _WINGET_VERSION.fullmatch(rows[0].version or ""):
            package["Version"] = rows[0].version
        packages.setdefault(winget_source(rows[0]), []).append(package)

    export_data = {
        "$schema": "https://aka.ms/winget-packages.schema.2.0.json",
        "CreationDate": datetime.now().astimezone().isoformat(timespec="milliseconds"),
        "WinGetVersion": "1.0.0",
        "Sources": [
            {"SourceDetails": details, "Packages": packages[source]}
            for source, details in _WINGET_SOURCE_DETAILS.items()
            if source in packages
        ],
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(export_data, f, indent=2, ensure_ascii=False)
    return len(matched)


def write_pip_requirements_export(apps: List[Application], filepath: str, *, redacted: bool = False) -> int:
    """Write pip packages as a requirements.txt (package==version per line)."""
    apps = _prepare_export_apps(apps, redacted)
    pip_apps = [a for a in apps if a.app_type == "Python Package"]
    if not pip_apps:
        raise ValueError("No Python (pip) packages are available to export.")

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(f"# Generated by {APP_NAME} v{APP_VERSION}\n")
        f.write(f"# {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        for app in sorted(pip_apps, key=lambda a: a.name.lower()):
            if app.version:
                f.write(f"{app.name}=={app.version}\n")
            else:
                f.write(f"{app.name}\n")
    return len(pip_apps)


def write_choco_export(apps: List[Application], filepath: str, *, redacted: bool = False) -> int:
    """Write Chocolatey packages as a packages.config XML file."""
    import xml.etree.ElementTree as ET

    apps = _prepare_export_apps(apps, redacted)
    choco_apps = [a for a in apps if a.app_type == "Chocolatey"]
    if not choco_apps:
        raise ValueError("No Chocolatey packages are available to export.")

    root = ET.Element("packages")
    for app in sorted(choco_apps, key=lambda a: a.name.lower()):
        attrs = {"id": app.name}
        if app.version:
            attrs["version"] = app.version
        ET.SubElement(root, "package", **attrs)

    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    with open(filepath, "wb") as f:
        tree.write(f, encoding="utf-8", xml_declaration=True)
    return len(choco_apps)


def write_powershell_export(apps: List[Application], filepath: str, *, redacted: bool = False) -> int:
    """Write a PowerShell script with install one-liners for each app."""
    apps = _prepare_export_apps(apps, redacted)
    lines = [
        f"# {APP_NAME} v{APP_VERSION} - PowerShell Install Script",
        f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"# Applications: {len(apps)}",
        "",
    ]
    count = 0
    for app in sorted(apps, key=lambda a: a.name.lower()):
        if app.winget_id:
            ver = f" --version {app.version}" if app.version else ""
            lines.append(f"winget install --id {app.winget_id}{ver} --accept-package-agreements --accept-source-agreements")
            count += 1
        elif app.app_type == "Python Package":
            ver = f"=={app.version}" if app.version else ""
            lines.append(f"py -m pip install '{app.name}{ver}'")
            count += 1
        elif app.app_type == "Chocolatey":
            ver = f" --version {app.version}" if app.version else ""
            lines.append(f"choco install '{app.name}'{ver} -y")
            count += 1
        elif app.app_type == "Scoop":
            lines.append(f"scoop install '{app.name}'")
            count += 1
        else:
            lines.append(f"# Manual: {app.name} v{app.version} ({app.publisher})" if app.publisher else f"# Manual: {app.name} v{app.version}")
    if count == 0:
        raise ValueError("No applications have package-manager install commands.")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return count


def _removal_command_for(app: Application) -> Optional[str]:
    """Return a per-source removal/disable command for an application, or None."""
    app_type = app.app_type
    if app_type == "Store App":
        return app.uninstall_command or f'Get-AppxPackage "*{app.name.replace("[Store] ", "")}*" | Remove-AppxPackage'
    if app_type == "Provisioned Package":
        return app.uninstall_command  # Remove-AppxProvisionedPackage ...
    if app_type in {"Service", "Scheduled Task"}:
        return app.uninstall_command  # Set-Service ... Disabled / Disable-ScheduledTask ...
    if app_type == "Startup":
        if app.source and "Folder" in app.source and app.executable_path:
            return f'Remove-Item -LiteralPath "{app.executable_path}" -Force  # startup shortcut'
        return f'# Startup (registry Run): remove value "{app.name}" from the Run key manually'
    if app_type == "Chocolatey":
        return f'choco uninstall "{app.name}" -y'
    if app_type == "Scoop":
        return f'scoop uninstall "{app.name}"'
    if app_type == "Python Package":
        return f'py -m pip uninstall -y "{app.name}"'
    if app.winget_id:
        return f'winget uninstall --id {app.winget_id} --silent --accept-source-agreements'
    if app.uninstall_command:
        return app.uninstall_command
    return None


def write_removal_script_export(apps: List[Application], filepath: str, *, redacted: bool = False) -> int:
    """Write a per-source removal/disable PowerShell script (folded in from
    SoftwareScannerGUI). Defaults to a dry run — set $DryRun = $false to arm it.
    """
    apps = _prepare_export_apps(apps, redacted)
    grouped: Dict[str, List[str]] = {}
    count = 0
    for app in sorted(apps, key=lambda a: (a.app_type, a.name.lower())):
        command = _removal_command_for(app)
        if not command:
            continue
        grouped.setdefault(app.app_type, [])
        label = app.name.replace("`", "'")
        grouped[app.app_type].append((label, command))
        if not command.lstrip().startswith("#"):
            count += 1

    if count == 0:
        raise ValueError("No applications have a removal command available.")

    lines = [
        "#Requires -RunAsAdministrator",
        f"# {APP_NAME} v{APP_VERSION} - Removal / Disable Script",
        f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "#",
        "# SAFETY: this script is a DRY RUN by default. Review every line, then",
        "#         set $DryRun = $false to actually remove/disable the items.",
        "#         Services and scheduled tasks are DISABLED, not deleted.",
        "",
        "$DryRun = $true",
        "$ErrorActionPreference = 'Continue'",
        "$removed = 0; $failed = 0",
        "",
        "function Invoke-Removal([string]$Label, [string]$Command) {",
        "    if ($DryRun) { Write-Host \"[dry-run] $Label -> $Command\" -ForegroundColor Yellow; return }",
        "    Write-Host \"[remove] $Label\" -ForegroundColor Cyan",
        "    try { Invoke-Expression $Command; $script:removed++ }",
        "    catch { Write-Warning \"Failed: $Label -> $($_.Exception.Message)\"; $script:failed++ }",
        "}",
        "",
    ]
    for app_type in sorted(grouped):
        lines.append(f"# ── {app_type} ──")
        for label, command in grouped[app_type]:
            if command.lstrip().startswith("#"):
                lines.append(command)
            else:
                safe_label = label.replace('"', "'")
                safe_command = command.replace("'", "''")
                lines.append(f"Invoke-Removal -Label \"{safe_label}\" -Command '{safe_command}'")
        lines.append("")

    lines.append('Write-Host "Done. Removed/disabled: $removed, Failed: $failed" -ForegroundColor Green')
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return count


def _restore_command_lines(files: Dict[str, str]) -> List[str]:
    lines = [
        "# AppList restore commands",
        "# Review unmatched-skipped.md before running.",
        "",
    ]
    if "winget" in files:
        lines.append(f'winget import -i ".\\winget-packages.json" {WINGET_IMPORT_OPTIONS}')
    if "pip" in files:
        lines.append('py -m pip install -r ".\\requirements.txt"')
    if "chocolatey" in files:
        lines.append('choco install ".\\packages.config" -y')
    if len(lines) == 3:
        lines.append("# No package-manager restore commands were generated for this bundle.")
    return lines


def _write_unmatched_report(apps: List[Application], filepath: str, files: Dict[str, str]):
    unmatched = [
        app for app in apps
        if not (
            ("winget" in files and winget_source(app))
            or ("pip" in files and app.app_type == "Python Package")
            or ("chocolatey" in files and app.app_type == "Chocolatey")
        )
    ]

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("# Unmatched and Skipped Applications\n\n")
        f.write("These rows were captured in the AppList inventory but do not have an automatic package-manager restore command in this bundle.\n\n")
        if not unmatched:
            f.write("All captured applications have a package-manager restore path in this bundle.\n")
            return
        f.write("| Name | Publisher | Version | Source | Install Location |\n")
        f.write("|------|-----------|---------|--------|------------------|\n")
        for app in sorted(unmatched, key=lambda a: a.name.lower()):
            name = app.name.replace("|", "\\|")
            publisher = app.publisher.replace("|", "\\|")
            version = app.version.replace("|", "\\|")
            source = app.source.replace("|", "\\|")
            install_location = app.install_location.replace("|", "\\|")
            f.write(
                f"| {name} | {publisher} | {version} | {source} | {install_location} |\n"
            )


def write_restore_bundle_export(
    apps: List[Application],
    output_path: str,
    diagnostics: Optional[List[ScanDiagnostic]] = None,
    *,
    overwrite: bool = False,
    redacted: bool = False,
    exact_versions: bool = False,
) -> Dict[str, Any]:
    """Write a migration-ready restore bundle folder or zip and return its manifest."""
    apps = _prepare_export_apps(apps, redacted)
    diagnostics = _prepare_export_diagnostics(diagnostics, redacted)
    target = Path(output_path).expanduser()
    as_zip = target.suffix.lower() == ".zip"
    bundle_name = target.stem if as_zip else target.name
    if not bundle_name:
        bundle_name = f"AppList_Restore_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    if not as_zip and target.exists() and any(target.iterdir()) and not overwrite:
        raise ValueError(
            f"Destination folder already contains files: {target}\n"
            "Use a new path or enable overwrite to replace it."
        )

    staging_dir = tempfile.TemporaryDirectory()
    root = Path(staging_dir.name) / bundle_name
    root.mkdir(parents=True, exist_ok=True)

    files: Dict[str, str] = {}
    skipped: Dict[str, str] = {}

    def add_file(key: str, filename: str, writer):
        path = root / filename
        try:
            writer(str(path))
            files[key] = filename
        except ValueError as e:
            skipped[key] = str(e)

    write_json_export(apps, str(root / "applist.json"), diagnostics, redacted=redacted)
    files["applist_json"] = "applist.json"
    write_markdown_export(apps, str(root / "report.md"), diagnostics, redacted=redacted)
    files["markdown_report"] = "report.md"
    write_html_export(apps, str(root / "dashboard.html"), diagnostics, redacted=redacted)
    files["html_dashboard"] = "dashboard.html"

    add_file(
        "winget",
        "winget-packages.json",
        lambda path: write_winget_export(apps, path, redacted=redacted, exact_versions=exact_versions),
    )
    add_file("pip", "requirements.txt", lambda path: write_pip_requirements_export(apps, path, redacted=redacted))
    add_file("chocolatey", "packages.config", lambda path: write_choco_export(apps, path, redacted=redacted))

    restore_commands = _restore_command_lines(files)
    (root / "restore-commands.ps1").write_text("\n".join(restore_commands) + "\n", encoding="utf-8")
    files["restore_commands"] = "restore-commands.ps1"
    _write_unmatched_report(apps, str(root / "unmatched-skipped.md"), files)
    files["unmatched_report"] = "unmatched-skipped.md"

    manifest = {
        "schema": f"AppListRestoreBundle/{APP_VERSION}",
        "generated": datetime.now().isoformat(),
        "redacted": redacted,
        "application_count": len(apps),
        "files": files,
        "skipped": skipped,
        "diagnostics": _diagnostic_dicts(diagnostics) if _has_reportable_diagnostics(diagnostics) else [],
    }
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    files["manifest"] = "manifest.json"

    if as_zip:
        target.parent.mkdir(parents=True, exist_ok=True)
        zip_tmp = target.with_suffix(".zip.tmp")
        try:
            with zipfile.ZipFile(zip_tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for path in root.rglob("*"):
                    if path.is_file():
                        zf.write(path, path.relative_to(root))
            if target.exists():
                target.unlink()
            zip_tmp.rename(target)
        except BaseException:
            zip_tmp.unlink(missing_ok=True)
            raise
    else:
        if target.exists():
            shutil.rmtree(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(str(root), str(target))

    staging_dir.cleanup()
    return manifest


def _redact_export_record(record: Dict[str, Any]) -> Dict[str, Any]:
    sanitized = dict(record)
    for field_name in (
        "name",
        "publisher",
        "version",
        "install_date",
        "last_used_date",
        "estimated_size",
        "source",
        "architecture",
        "app_type",
        "winget_id",
        "upgrade_available",
        "pin_status",
        "consistency_status",
        "measured_size",
        "bloatware",
        "startup_impact",
    ):
        if field_name in sanitized:
            sanitized[field_name] = _redact_text(sanitized[field_name])
    for field_name in ("install_location", "executable_path"):
        sanitized[field_name] = _redact_text(sanitized.get(field_name, ""))
    for field_name in (
        "uninstall_registry_key",
        "uninstall_command",
        "sha256_hash",
        "virustotal_url",
        "identity_key",
    ):
        sanitized[field_name] = ""
    return sanitized


def diff_json_snapshots(
    old_path: str,
    new_path: str,
    *,
    redacted: bool = False,
) -> Dict[str, Any]:
    """Compare two AppList JSON snapshots and return Added/Removed/VersionChanged report."""
    with open(old_path, encoding="utf-8") as f:
        old_data = json.load(f)
    with open(new_path, encoding="utf-8") as f:
        new_data = json.load(f)

    def index_snapshot(records: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        indexed: Dict[str, Dict[str, Any]] = {}
        duplicate_counts: Dict[str, int] = {}
        for record in records:
            identity = application_identity(record)
            normalized = dict(record)
            normalized.setdefault("identity_key", identity)
            key = identity
            if key in indexed:
                duplicate_counts[identity] = duplicate_counts.get(identity, 0) + 1
                key = f"{identity}:duplicate:{duplicate_counts[identity]}"
            indexed[key] = normalized
        return indexed

    old_records = old_data.get("applications", [])
    new_records = new_data.get("applications", [])
    old_apps = index_snapshot(old_records)
    new_apps = index_snapshot(new_records)

    added = []
    removed = []
    version_changed = []

    for identity, app in new_apps.items():
        if identity not in old_apps:
            added.append(app)
        else:
            old_ver = old_apps[identity].get("version", "")
            new_ver = app.get("version", "")
            if old_ver != new_ver and (old_ver or new_ver):
                version_changed.append({
                    "name": app.get("name", ""),
                    "identity_key": identity,
                    "publisher": app.get("publisher", ""),
                    "old_version": old_ver,
                    "new_version": new_ver,
                    "app_type": app.get("app_type", ""),
                    "source": app.get("source", ""),
                })

    for identity, app in old_apps.items():
        if identity not in new_apps:
            removed.append(app)

    result = {
        "schema": f"AppList-Diff/{APP_VERSION}",
        "generated": datetime.now().isoformat(),
        "old_snapshot": {
            "file": old_path,
            "machine": old_data.get("machine", ""),
            "generated": old_data.get("generated", ""),
            "total": old_data.get("total", len(old_records)),
        },
        "new_snapshot": {
            "file": new_path,
            "machine": new_data.get("machine", ""),
            "generated": new_data.get("generated", ""),
            "total": new_data.get("total", len(new_records)),
        },
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "version_changed": len(version_changed),
        },
        "added": sorted(added, key=lambda a: (a.get("name", "").lower(), a.get("identity_key", ""))),
        "removed": sorted(removed, key=lambda a: (a.get("name", "").lower(), a.get("identity_key", ""))),
        "version_changed": sorted(version_changed, key=lambda a: (a.get("name", "").lower(), a.get("identity_key", ""))),
    }
    if redacted:
        for snapshot in (result["old_snapshot"], result["new_snapshot"]):
            snapshot["file"] = "<REDACTED_PATH>"
            snapshot["machine"] = "Redacted"
        result["added"] = [_redact_export_record(record) for record in result["added"]]
        result["removed"] = [_redact_export_record(record) for record in result["removed"]]
        result["version_changed"] = [
            {**record, "identity_key": ""} for record in result["version_changed"]
        ]
        result["redacted"] = True
    return result


def write_diff_report(diff: Dict[str, Any], filepath: Optional[str] = None) -> str:
    """Write a diff report to file or return as string."""
    lines = []
    lines.append("AppList Diff Report")
    lines.append(f"Generated: {diff['generated']}")
    lines.append("")
    lines.append(f"Old: {diff['old_snapshot']['file']} ({diff['old_snapshot']['machine']}, "
                 f"{diff['old_snapshot']['total']} apps, {diff['old_snapshot']['generated']})")
    lines.append(f"New: {diff['new_snapshot']['file']} ({diff['new_snapshot']['machine']}, "
                 f"{diff['new_snapshot']['total']} apps, {diff['new_snapshot']['generated']})")
    lines.append("")
    lines.append(f"Summary: +{diff['summary']['added']} added, "
                 f"-{diff['summary']['removed']} removed, "
                 f"~{diff['summary']['version_changed']} version changed")
    lines.append("=" * 80)

    if diff["added"]:
        lines.append("")
        lines.append(f"ADDED ({len(diff['added'])})")
        lines.append("-" * 40)
        for app in diff["added"]:
            pub = f" ({app.get('publisher', '')})" if app.get("publisher") else ""
            ver = f" v{app.get('version', '')}" if app.get("version") else ""
            lines.append(f"  + {app['name']}{ver}{pub}")

    if diff["removed"]:
        lines.append("")
        lines.append(f"REMOVED ({len(diff['removed'])})")
        lines.append("-" * 40)
        for app in diff["removed"]:
            pub = f" ({app.get('publisher', '')})" if app.get("publisher") else ""
            ver = f" v{app.get('version', '')}" if app.get("version") else ""
            lines.append(f"  - {app['name']}{ver}{pub}")

    if diff["version_changed"]:
        lines.append("")
        lines.append(f"VERSION CHANGED ({len(diff['version_changed'])})")
        lines.append("-" * 40)
        for app in diff["version_changed"]:
            lines.append(f"  ~ {app['name']}: {app['old_version']} -> {app['new_version']}")

    report = "\n".join(lines) + "\n"

    if filepath:
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(report)

    return report


def _check_winget_packages(content: str, restore_commands: str) -> Tuple[List[str], List[str]]:
    """Return the errors and warnings that decide whether winget can import a file."""
    name = "winget-packages.json"
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, TypeError) as e:
        return [f"Malformed {name}: {e}"], []
    sources = data.get("Sources", []) if isinstance(data, dict) else None
    if not isinstance(sources, list) or not all(isinstance(source, dict) for source in sources):
        return [f"Malformed {name}: it doesn't hold a list of sources"], []

    errors: List[str] = []
    warnings: List[str] = []
    if "$schema" not in data:
        warnings.append(f"{name} missing $schema field")

    created = data.get("CreationDate")
    if created is not None and not _WINGET_DATE.fullmatch(str(created)):
        repaired = f"{created}+00:00"
        if _WINGET_DATE.fullmatch(repaired):
            errors.append(
                f"winget refuses {name} because its CreationDate has no time zone. To repair it, "
                f"open the file in Notepad, change \"{created}\" to \"{repaired}\" and save. "
                f"Then run: winget import -i {name} {WINGET_IMPORT_OPTIONS}"
            )
        else:
            errors.append(
                f"winget refuses {name} because its CreationDate isn't a date it can read. "
                "Use this form: 2026-12-22T21:00:00-05:00"
            )

    packages = [
        package
        for source in sources
        for package in (source.get("Packages") or [])
        if isinstance(package, dict)
    ]
    if not packages:
        warnings.append(f"{name} has no packages")
    if any("PackageVersion" in package for package in packages):
        warnings.append(
            f"{name} keeps versions where winget doesn't read them, so the newest versions get installed"
        )
    local_ids = sum(
        str(package.get("PackageIdentifier", "")).upper().startswith(("ARP\\", "MSIX\\"))
        for package in packages
    )
    if local_ids:
        warnings.append(
            f"{local_ids} of {len(packages)} entries in {name} name programs that only the old PC "
            "knows. Reinstall those by hand"
        )
    if packages and "winget import" in restore_commands and "--ignore-unavailable" not in restore_commands:
        warnings.append(
            "restore-commands.ps1 stops at the first package winget can't find. "
            "Add --ignore-unavailable to its winget import line"
        )
    return errors, warnings


def validate_restore_bundle(bundle_path: str) -> Dict[str, Any]:
    """Validate a restore bundle directory or zip and return a structured report.

    Returns a dict with 'valid' (bool), 'errors' (list), and 'warnings' (list).
    """
    target = Path(bundle_path).expanduser()
    errors: List[str] = []
    warnings: List[str] = []

    if target.suffix.lower() == ".zip":
        if not target.is_file():
            return {"valid": False, "errors": [f"Bundle zip not found: {target}"], "warnings": []}
        try:
            zf = zipfile.ZipFile(target, "r")
        except zipfile.BadZipFile:
            return {"valid": False, "errors": [f"Not a valid zip file: {target}"], "warnings": []}
    else:
        zf = None
        if not target.is_dir():
            return {"valid": False, "errors": [f"Bundle directory not found: {target}"], "warnings": []}

    try:
        if zf is not None:
            names = set(zf.namelist())
            read = lambda name: zf.read(name).decode("utf-8") if name in names else None
        else:
            names = {p.name for p in target.iterdir() if p.is_file()}
            read = lambda name: (target / name).read_text(encoding="utf-8") if name in names else None

        if "manifest.json" not in names:
            errors.append("Missing manifest.json")
            return {"valid": False, "errors": errors, "warnings": warnings}

        try:
            manifest = json.loads(read("manifest.json"))
        except (json.JSONDecodeError, TypeError) as e:
            errors.append(f"Malformed manifest.json: {e}")
            return {"valid": False, "errors": errors, "warnings": warnings}

        declared_files = manifest.get("files", {})
        for key, filename in declared_files.items():
            if filename not in names:
                errors.append(f"Manifest declares '{key}' as '{filename}' but file is missing")

        if "applist.json" in names:
            try:
                applist_data = json.loads(read("applist.json"))
                if not isinstance(applist_data.get("applications"), list):
                    errors.append("applist.json missing 'applications' array")
            except (json.JSONDecodeError, TypeError) as e:
                errors.append(f"Malformed applist.json: {e}")
        else:
            errors.append("Missing applist.json (core inventory)")

        if "winget-packages.json" in names:
            winget_errors, winget_warnings = _check_winget_packages(
                read("winget-packages.json"), read("restore-commands.ps1") or ""
            )
            errors.extend(winget_errors)
            warnings.extend(winget_warnings)

        if "requirements.txt" in names:
            pip_content = read("requirements.txt")
            if pip_content is not None:
                pip_lines = [l.strip() for l in pip_content.splitlines() if l.strip() and not l.startswith("#")]
                if not pip_lines:
                    warnings.append("requirements.txt is empty")

        if "packages.config" in names:
            choco_content = read("packages.config")
            if choco_content is not None and "<package " not in choco_content:
                warnings.append("packages.config contains no <package> entries")

        if "restore-commands.ps1" not in names:
            warnings.append("Missing restore-commands.ps1")

        skipped = manifest.get("skipped", {})
        if skipped:
            for key, reason in skipped.items():
                warnings.append(f"Bundle skipped '{key}': {reason}")

        return {
            "valid": len(errors) == 0,
            "errors": errors,
            "warnings": warnings,
        }
    finally:
        if zf is not None:
            zf.close()


def write_html_export(
    apps: List[Application],
    filepath: str,
    diagnostics: Optional[List[ScanDiagnostic]] = None,
    *,
    redacted: bool = False,
):
    """Write a self-contained HTML dashboard with sortable, searchable table."""
    import html as html_mod
    apps = _prepare_export_apps(apps, redacted)
    diagnostics = _prepare_export_diagnostics(diagnostics, redacted)
    hostname = _export_machine_label(redacted)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Build table rows
    rows_html = []
    for app in apps:
        pin = html_mod.escape(app.pin_status) if app.pin_status else ""
        upgrade = html_mod.escape(app.upgrade_available) if app.upgrade_available else ""
        vt_link = (
            f'<a href="{html_mod.escape(app.virustotal_url)}" target="_blank" rel="noopener">Report</a>'
            if app.virustotal_url else ""
        )
        ghost_cls = ' class="ghost"' if app.ghost else (' class="update"' if app.upgrade_available else "")
        rows_html.append(
            f"<tr{ghost_cls}>"
            f"<td>{html_mod.escape(app.name)}</td>"
            f"<td>{html_mod.escape(app.publisher)}</td>"
            f"<td>{html_mod.escape(app.version)}</td>"
            f"<td>{html_mod.escape(app.install_date)}</td>"
            f"<td>{html_mod.escape(app.last_used_date)}</td>"
            f"<td>{html_mod.escape(app.app_type)}</td>"
            f"<td>{html_mod.escape(app.source)}</td>"
            f"<td>{html_mod.escape(app.estimated_size)}</td>"
            f"<td>{html_mod.escape(app.winget_id)}</td>"
            f"<td>{html_mod.escape(app.sha256_hash)}</td>"
            f"<td>{vt_link}</td>"
            f"<td>{upgrade}</td>"
            f"<td>{pin}</td>"
            f"<td>{html_mod.escape(app.consistency_status)}</td>"
            f"<td>{html_mod.escape(app.architecture)}</td>"
            f"<td>{html_mod.escape(app.install_location)}</td>"
            f"<td>{html_mod.escape(app.measured_size)}</td>"
            f"<td>{html_mod.escape(app.bloatware)}</td>"
            f"</tr>"
        )
    table_body = "\n".join(rows_html)

    type_counts: Dict[str, int] = {}
    for app in apps:
        type_counts[app.app_type] = type_counts.get(app.app_type, 0) + 1
    stat_cards = "".join(
        f'<div class="stat-card"><div class="stat-value">{count}</div>'
        f'<div class="stat-label">{html_mod.escape(app_type)}</div></div>'
        for app_type, count in sorted(type_counts.items(), key=lambda x: -x[1])
    )
    diagnostics_html = ""
    if _has_reportable_diagnostics(diagnostics):
        diagnostic_rows = []
        for diagnostic in diagnostics or []:
            if diagnostic.status not in {"skipped", "warning", "failed"} and not diagnostic.warnings:
                continue
            warnings = "<br>".join(html_mod.escape(warning) for warning in diagnostic.warnings)
            diagnostic_rows.append(
                "<tr>"
                f"<td>{html_mod.escape(diagnostic.source)}</td>"
                f"<td>{html_mod.escape(diagnostic.status)}</td>"
                f"<td>{diagnostic.row_count}</td>"
                f"<td>{diagnostic.duration_seconds:.3f}s</td>"
                f"<td>{warnings}</td>"
                "</tr>"
            )
        diagnostics_html = (
            '<section class="diagnostics">'
            "<h2>Scan Diagnostics</h2>"
            "<table><thead><tr><th>Source</th><th>Status</th><th>Rows</th>"
            "<th>Duration</th><th>Warnings</th></tr></thead><tbody>"
            + "\n".join(diagnostic_rows)
            + "</tbody></table></section>"
        )

    total = len(apps)
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AppList - {html_mod.escape(hostname)}</title>
<style>
:root {{
  --bg: #1e1e2e; --surface: #313244; --overlay: #45475a;
  --text: #cdd6f4; --subtext: #a6adc8; --blue: #89b4fa;
  --green: #a6e3a1; --yellow: #f9e2af; --red: #f38ba8;
  --mauve: #cba6f7; --border: #585b70;
}}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); }}
.header {{ background: var(--surface); padding: 24px 32px; border-bottom: 1px solid var(--border); }}
.header h1 {{ font-size: 22px; font-weight: 700; }}
.header .meta {{ color: var(--subtext); font-size: 13px; margin-top: 4px; }}
.stats {{ display: flex; gap: 12px; padding: 18px 32px; flex-wrap: wrap; }}
.stat-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 14px 20px; min-width: 120px; }}
.stat-value {{ font-size: 24px; font-weight: 700; color: var(--blue); }}
.stat-label {{ font-size: 12px; color: var(--subtext); margin-top: 2px; }}
.toolbar {{ padding: 8px 32px 12px; display: flex; gap: 12px; align-items: center; }}
.toolbar input {{ background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 8px 14px; border-radius: 6px; font-size: 14px; width: 320px; outline: none; }}
.toolbar input:focus {{ border-color: var(--blue); }}
.toolbar .count {{ color: var(--subtext); font-size: 13px; margin-left: auto; }}
.table-wrap {{ padding: 0 32px 32px; overflow-x: auto; }}
.diagnostics {{ margin: 0 32px 18px; padding: 16px; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; }}
.diagnostics h2 {{ font-size: 16px; margin-bottom: 10px; color: var(--yellow); }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th {{ background: var(--surface); position: sticky; top: 0; cursor: pointer; user-select: none;
      padding: 10px 12px; text-align: left; border-bottom: 2px solid var(--border); white-space: nowrap; }}
th:hover {{ background: var(--overlay); }}
th.sorted-asc::after {{ content: ' \\25B2'; font-size: 10px; }}
th.sorted-desc::after {{ content: ' \\25BC'; font-size: 10px; }}
td {{ padding: 8px 12px; border-bottom: 1px solid var(--border); white-space: nowrap; max-width: 320px; overflow: hidden; text-overflow: ellipsis; }}
tr:hover td {{ background: var(--overlay); }}
tr.ghost td {{ color: var(--yellow); }}
tr.update td {{ color: var(--blue); }}
a {{ color: var(--blue); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<div class="header">
  <h1>AppList &mdash; Application Inventory</h1>
  <div class="meta">Machine: {html_mod.escape(hostname)} &middot; Generated: {html_mod.escape(timestamp)} &middot; Total: {total} applications</div>
</div>
<div class="stats">
  <div class="stat-card"><div class="stat-value">{total}</div><div class="stat-label">Total</div></div>
  {stat_cards}
</div>
<div class="toolbar">
  <input id="search" type="text" placeholder="Search applications..." oninput="filterTable()">
  <span class="count" id="count">Showing {total} of {total}</span>
</div>
{diagnostics_html}
<div class="table-wrap">
<table id="appTable">
<thead><tr>
  <th onclick="sortTable(0)">Application</th>
  <th onclick="sortTable(1)">Publisher</th>
  <th onclick="sortTable(2)">Version</th>
  <th onclick="sortTable(3)">Installed</th>
  <th onclick="sortTable(4)">Last Used</th>
  <th onclick="sortTable(5)">Type</th>
  <th onclick="sortTable(6)">Source</th>
  <th onclick="sortTable(7)">Size</th>
  <th onclick="sortTable(8)">Winget ID</th>
  <th onclick="sortTable(9)">SHA-256</th>
  <th onclick="sortTable(10)">VirusTotal</th>
  <th onclick="sortTable(11)">Upgrade</th>
  <th onclick="sortTable(12)">Pin</th>
  <th onclick="sortTable(13)">Consistency</th>
  <th onclick="sortTable(14)">Arch</th>
  <th onclick="sortTable(15)">Location</th>
  <th onclick="sortTable(16)">Measured Size</th>
  <th onclick="sortTable(17)">Bloatware</th>
</tr></thead>
<tbody>
{table_body}
</tbody>
</table>
</div>
<script>
let sortCol=-1, sortAsc=true;
function sortTable(col) {{
  const table = document.getElementById('appTable');
  const tbody = table.tBodies[0];
  const rows = Array.from(tbody.rows);
  const ths = table.tHead.rows[0].cells;
  for (let th of ths) th.className = '';
  if (sortCol === col) {{ sortAsc = !sortAsc; }} else {{ sortCol = col; sortAsc = true; }}
  ths[col].className = sortAsc ? 'sorted-asc' : 'sorted-desc';
  rows.sort((a, b) => {{
    let va = a.cells[col].textContent.toLowerCase();
    let vb = b.cells[col].textContent.toLowerCase();
    return sortAsc ? va.localeCompare(vb) : vb.localeCompare(va);
  }});
  rows.forEach(r => tbody.appendChild(r));
}}
function filterTable() {{
  const q = document.getElementById('search').value.toLowerCase();
  const rows = document.getElementById('appTable').tBodies[0].rows;
  let visible = 0;
  for (let row of rows) {{
    const text = row.textContent.toLowerCase();
    const show = !q || text.includes(q);
    row.style.display = show ? '' : 'none';
    if (show) visible++;
  }}
  document.getElementById('count').textContent = 'Showing ' + visible + ' of ' + {total};
}}
</script>
</body>
</html>"""

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html_content)
