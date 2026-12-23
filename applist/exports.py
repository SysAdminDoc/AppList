"""Export writers for all supported output formats."""

import csv
import copy
import json
import os
import re
import shutil
import tempfile
import uuid
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import APP_NAME, APP_VERSION, JSON_SCHEMA_VERSION
from .bundles import (
    BUNDLE_SCHEMA,
    WINGET_IMPORT_OPTIONS,
    count_restore_methods,
    validate_restore_bundle,  # noqa: F401 (callers import it from here)
    write_manifest,
)
from .commands import (
    appx_package_full_name,
    ScriptAction,
    build_script,
    chocolatey_package,
    install_action,
    removal_action,
    removal_blocked,
    restore_method,
    winget_source,
)
from .constants import SCAN_SOURCES
from .models import Application, ScanDiagnostic, application_identity


def _diagnostic_dicts(diagnostics: Optional[List[ScanDiagnostic]]) -> List[Dict[str, Any]]:
    return [diagnostic.to_dict() for diagnostic in diagnostics or []]


def _has_reportable_diagnostics(diagnostics: Optional[List[ScanDiagnostic]]) -> bool:
    return any(
        diagnostic.status in {"skipped", "warning", "failed"} or diagnostic.warnings
        for diagnostic in diagnostics or []
    )


# What each restore file is made from.
_INSTALL_SOURCES = ("winget", "chocolatey", "scoop", "pip")
RESTORE_SOURCES = {
    "winget": ("winget",),
    "pip": ("pip",),
    "choco": ("chocolatey",),
    "ps1": _INSTALL_SOURCES,
    "bundle": tuple(SCAN_SOURCES),
}


def _incomplete_sources(diagnostics: Optional[List[ScanDiagnostic]], keys: Sequence[str]) -> List[ScanDiagnostic]:
    names = {SCAN_SOURCES[key] for key in keys}
    return [d for d in diagnostics or [] if d.incomplete and (d.key in keys or d.source in names)]


def _gap_warnings(diagnostics: Optional[List[ScanDiagnostic]], keys: Sequence[str]) -> List[str]:
    """Return a warning for each of the sources in keys that the scan couldn't read completely."""
    return [
        f"WARNING: The scan couldn't fully read {SCAN_SOURCES.get(d.key, d.source)}, so apps may be missing here."
        + (f" {d.coverage_reason}." if d.coverage_reason else "")
        for d in _incomplete_sources(diagnostics, keys)
    ]


def describe_gaps(diagnostics: Optional[List[ScanDiagnostic]], export_format: str) -> str:
    """Say in a sentence which sources an export may have too little from, or return ''."""
    sources = _incomplete_sources(diagnostics, RESTORE_SOURCES.get(export_format, ()))
    names = [SCAN_SOURCES.get(d.key, d.source) for d in sources]
    if not names:
        return ""
    if len(names) > 4:
        names[3:] = [f"{len(names) - 3} more sources"]
    named = f"{', '.join(names[:-1])} and {names[-1]}" if len(names) > 1 else names[0]
    return f"The scan couldn't fully read {named}, so apps may be missing."


def _nothing_to_export(problem: str, warnings: Sequence[str]) -> ValueError:
    return ValueError("\n".join((problem, *warnings)))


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


# Fields that hold what other people typed. AppList fills in the rest itself,
# from fixed words such as "User" that can match an account name.
_FREE_TEXT_FIELDS = (
    "name", "publisher", "version", "winget_id", "winget_version", "chocolatey_id", "service_name", "package_family",
    "entry_path", "upgrade_available", "install_location", "executable_path",
)


def redact_applications(apps: List[Application]) -> List[Application]:
    """Return copies of applications with privacy-sensitive fields redacted."""
    redacted = []
    for app in apps:
        r = copy.copy(app)
        for field_name in _FREE_TEXT_FIELDS:
            setattr(r, field_name, _redact_text(getattr(r, field_name, "")))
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
                f.write(f"       Last Used:        {app.last_used}\n")
            if app.install_location:
                f.write(f"       Install Location: {app.install_location}\n")
            if app.executable_path:
                f.write(f"       Executable:       {app.executable_path}\n")
            if app.service_name:
                kind = "Feature" if app.app_type == "Windows Feature" else "Service"
                f.write(f"       {kind} Name:     {app.service_name}\n")
            if app.package_family:
                f.write(f"       Package Family:   {app.package_family}\n")
            if app.signature_kind:
                f.write(f"       Signature Kind:   {app.signature_kind}\n")
            if app.entry_path:
                f.write(f"       Entry Path:       {app.entry_path}\n")
            if app.state:
                f.write(f"       State:            {app.state}\n")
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
            "Service Name",
            "Package Family",
            "Signature Kind",
            "Entry Path",
            "Last Used Source",
            "State",
            "Startup Hint",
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
            f"{app.last_used} | {app.estimated_size} | {wid} | {app.sha256_hash} | {vt_link} | {consistency} | {app.state} |\n"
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
            f.write("| # | Name | Publisher | Version | Install Date | Last Used | Size | Winget ID | SHA-256 | VirusTotal | Consistency | State |\n")
            f.write("|---|------|-----------|---------|--------------|-----------|------|-----------|---------|------------|-------------|-------|\n")
            for i, app in enumerate(group, 1):
                f.write(_md_row(i, app))
            f.write("\n")


def build_snapshot(
    apps: List[Application],
    diagnostics: Optional[List[ScanDiagnostic]] = None,
    *,
    redacted: bool = False,
) -> Dict[str, Any]:
    """Return what AppList JSON holds for these applications."""
    apps = _prepare_export_apps(apps, redacted)
    diagnostics = _prepare_export_diagnostics(diagnostics, redacted)
    hostname = _export_machine_label(redacted)
    snapshot = {
        "schema": f"AppList/{JSON_SCHEMA_VERSION}",
        "generated": datetime.now().isoformat(),
        "machine": hostname,
        "redacted": redacted,
        "total": len(apps),
        "applications": [app.to_dict() for app in apps],
    }
    if _has_reportable_diagnostics(diagnostics):
        snapshot["diagnostics"] = _diagnostic_dicts(diagnostics)
    return snapshot


def write_json_export(
    apps: List[Application],
    filepath: str,
    diagnostics: Optional[List[ScanDiagnostic]] = None,
    *,
    redacted: bool = False,
):
    """Write applications to AppList JSON."""
    snapshot = build_snapshot(apps, diagnostics, redacted=redacted)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2, ensure_ascii=False)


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
_WINGET_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .+_~()-]*")


def count_without_winget_package(apps: List[Application], redacted: bool = False) -> int:
    """Return how many rows a winget import file leaves out."""
    # Redacting a name can break the package ID that holds it.
    return sum(1 for app in _prepare_export_apps(apps, redacted) if not winget_source(app))


def write_winget_export(
    apps: List[Application],
    filepath: str,
    diagnostics: Optional[List[ScanDiagnostic]] = None,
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
    warnings = _gap_warnings(diagnostics, RESTORE_SOURCES["winget"])
    if not matched:
        raise _nothing_to_export("No applications with winget IDs are available to export.", warnings)

    packages: Dict[str, List[Dict[str, str]]] = {}
    for rows in matched.values():
        package = {"PackageIdentifier": rows[0].winget_id}
        recorded = {row.version for row in rows}
        # Rows that disagree can't say which version to ask for.
        if exact_versions and len(recorded) == 1 and _WINGET_VERSION.fullmatch(rows[0].version or ""):
            package["Version"] = rows[0].version
        packages.setdefault(winget_source(rows[0]), []).append(package)

    export_data = {
        # winget skips fields it doesn't know, and JSON has no comments.
        **({"Warning": " ".join(warnings)} if warnings else {}),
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


def write_pip_requirements_export(
    apps: List[Application], filepath: str, diagnostics: Optional[List[ScanDiagnostic]] = None, *, redacted: bool = False
) -> int:
    """Write pip packages as a requirements.txt (package==version per line)."""
    apps = _prepare_export_apps(apps, redacted)
    pip_apps = [app for app in apps if restore_method(app) == "pip"]
    warnings = _gap_warnings(diagnostics, RESTORE_SOURCES["pip"])
    if not pip_apps:
        raise _nothing_to_export("No Python (pip) packages are available to export.", warnings)

    with open(filepath, "w", encoding="utf-8") as f:
        f.writelines(f"# {warning}\n" for warning in warnings)
        f.write(f"# Generated by {APP_NAME} v{APP_VERSION}\n")
        f.write(f"# {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        for app in sorted(pip_apps, key=lambda a: a.name.lower()):
            if app.version:
                f.write(f"{app.name}=={app.version}\n")
            else:
                f.write(f"{app.name}\n")
    return len(pip_apps)


def write_choco_export(
    apps: List[Application], filepath: str, diagnostics: Optional[List[ScanDiagnostic]] = None, *, redacted: bool = False
) -> int:
    """Write Chocolatey packages as a packages.config XML file."""
    import xml.etree.ElementTree as ET

    packages: Dict[str, Dict[str, str]] = {}
    for app in _prepare_export_apps(apps, redacted):
        package = chocolatey_package(app)
        if package and app.app_type == "Chocolatey":
            packages[package.casefold()] = {"id": package, **({"version": app.version} if app.version else {})}
        elif package:
            # The program's own version isn't always the package's.
            packages.setdefault(package.casefold(), {"id": package})
    warnings = _gap_warnings(diagnostics, RESTORE_SOURCES["choco"])
    if not packages:
        raise _nothing_to_export("No Chocolatey packages are available to export.", warnings)

    root = ET.Element("packages")
    for warning in warnings:
        root.append(ET.Comment(f" {warning} "))
    for _, attrs in sorted(packages.items()):
        ET.SubElement(root, "package", **attrs)

    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    with open(filepath, "wb") as f:
        tree.write(f, encoding="utf-8", xml_declaration=True)
    return len(packages)


def _script_header(title: str, *notes: str, warnings: Sequence[str] = ()) -> List[str]:
    return [
        *warnings,
        f"{APP_NAME} v{APP_VERSION} - {title}",
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "This is a dry run: it only prints what it would do. Read it first, then",
        "run it with -Run, or change $DryRun below to $false.",
        *notes,
    ]


def _write_script(filepath: str, script: str):
    # Windows PowerShell reads a script without a byte order mark in the PC's
    # old code page, which garbles names and can break their quoting.
    with open(filepath, "w", encoding="utf-8-sig") as f:
        f.write(script)


def write_powershell_export(
    apps: List[Application],
    filepath: str,
    diagnostics: Optional[List[ScanDiagnostic]] = None,
    *,
    redacted: bool = False,
    exact_versions: bool = False,
) -> int:
    """Write a PowerShell script that installs each app with its package manager."""
    apps = _prepare_export_apps(apps, redacted)
    packages = {chocolatey_package(app).casefold() for app in apps if app.app_type == "Chocolatey"} - {""}
    steps = []
    for app in sorted(apps, key=lambda a: a.name.lower()):
        if app.chocolatey_id.casefold() in packages:
            action = ScriptAction(note=f"{app.name} comes with the Chocolatey package {app.chocolatey_id}")
        else:
            action = install_action(app, exact_versions)
        steps.append((app.name, action))
    count = sum(1 for _, action in steps if action.script)
    warnings = _gap_warnings(diagnostics, RESTORE_SOURCES["ps1"])
    if count == 0 and not any(winget_source(app) for app in apps):
        raise _nothing_to_export("No applications have package-manager install commands.", warnings)
    header = _script_header(
        "Install Script",
        f"Applications: {len(apps)}",
        "REVIEW lines never run. Check that the package is the same program first.",
        warnings=warnings,
    )
    _write_script(filepath, build_script(header, [("", steps)]))
    return count


def write_removal_script_export(apps: List[Application], filepath: str, *, redacted: bool = False) -> int:
    """Write a dry-run PowerShell script that removes or disables each app.

    Returns how many entries the script can run. The rest are comments for a
    person to review.
    """
    # Redaction takes out the registry key that says a program can't be removed.
    blocked = [removal_blocked(app) for app in apps]
    apps = _prepare_export_apps(apps, redacted)
    grouped: Dict[str, List[Tuple[str, ScriptAction]]] = {}
    for app, is_blocked in sorted(zip(apps, blocked), key=lambda row: (row[0].app_type, row[0].name.lower())):
        action = removal_action(app, is_blocked)
        if action:
            grouped.setdefault(app.app_type, []).append((app.name, action))
    if not grouped:
        raise ValueError("No applications have a removal command available.")

    header = _script_header(
        "Removal / Disable Script",
        "winget, Chocolatey, Scoop and pip steps also need -AllowPackageManagers.",
        "Services and scheduled tasks are disabled, not deleted.",
        "REVIEW lines never run. They hold text that other programs wrote.",
    )
    _write_script(filepath, build_script(header, sorted(grouped.items()), removal=True))
    return sum(1 for steps in grouped.values() for _, action in steps if action.script)


def _restore_script(files: Dict[str, str], warnings: Sequence[str] = ()) -> str:
    commands = {
        "winget": f"winget import --import-file (Join-Path $PSScriptRoot 'winget-packages.json') {WINGET_IMPORT_OPTIONS}",
        "pip": "py -m pip install -r (Join-Path $PSScriptRoot 'requirements.txt')",
        "chocolatey": "choco install (Join-Path $PSScriptRoot 'packages.config') -y",
    }
    steps = [
        (files[key], ScriptAction(command)) for key, command in commands.items() if key in files
    ] or [("", ScriptAction(note="No package manager can restore anything in this bundle."))]
    header = _script_header(
        "Restore Commands", "unmatched-skipped.md lists what you have to install by hand.", warnings=warnings
    )
    return build_script(header, [("", steps)])


def _write_unmatched_report(apps: List[Application], filepath: str, warnings: Sequence[str] = ()):
    unmatched = [app for app in apps if not restore_method(app)]
    by_name = [app for app in apps if app.winget_match and restore_method(app) in {"winget", "msstore"}]

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("# Unmatched and Skipped Applications\n\n")
        f.writelines(f"> {warning}\n\n" for warning in warnings)
        f.write("These rows were captured in the AppList inventory but do not have an automatic package-manager restore command in this bundle.\n\n")
        if not unmatched and warnings:
            f.write("There are none among the apps it found, but the scan couldn't read everything.\n")
        elif not unmatched:
            f.write("All captured applications have a package-manager restore path in this bundle.\n")
        else:
            f.write("| Name | Publisher | Version | Source | Install Location |\n")
            f.write("|------|-----------|---------|--------|------------------|\n")
        for app in sorted(unmatched, key=lambda a: a.name.lower()):
            name = app.name.replace("|", "\\|")
            publisher = app.publisher.replace("|", "\\|")
            version = app.version.replace("|", "\\|")
            source = app.source.replace("|", "\\|")
            location = app.location.replace("|", "\\|")
            f.write(
                f"| {name} | {publisher} | {version} | {source} | {location} |\n"
            )
        if by_name:
            f.write("\n## Matched by Name Only\n\n")
            f.write(
                "winget-packages.json installs these, but only their names tie them to the package. "
                "Take out any that turn out to be a different program.\n\n"
            )
            f.write("| Name | Winget Package |\n|------|----------------|\n")
            for app in sorted(by_name, key=lambda a: a.name.lower()):
                name = app.name.replace("|", "\\|")
                f.write(f"| {name} | {app.winget_id} |\n")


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

    with tempfile.TemporaryDirectory() as staging_dir:
        root = Path(staging_dir) / bundle_name
        root.mkdir(parents=True, exist_ok=True)
        manifest = _write_bundle_files(root, apps, diagnostics, redacted, exact_versions)
        target.parent.mkdir(parents=True, exist_ok=True)
        if as_zip:
            _replace_with_zip(root, target)
        else:
            _replace_with_folder(root, target)
    return manifest


def _write_bundle_files(
    root: Path,
    apps: List[Application],
    diagnostics: Optional[List[ScanDiagnostic]],
    redacted: bool,
    exact_versions: bool,
) -> Dict[str, Any]:
    files: Dict[str, str] = {}
    skipped: Dict[str, str] = {}

    def add_file(key: str, filename: str, writer):
        try:
            writer(str(root / filename))
            files[key] = filename
        except ValueError as e:
            skipped[key] = str(e)

    def restored_by(*methods: str) -> List[Application]:
        return [app for app in apps if restore_method(app) in methods]

    write_json_export(apps, str(root / "applist.json"), diagnostics, redacted=redacted)
    files["applist_json"] = "applist.json"
    write_markdown_export(apps, str(root / "report.md"), diagnostics, redacted=redacted)
    files["markdown_report"] = "report.md"
    write_html_export(apps, str(root / "dashboard.html"), diagnostics, redacted=redacted)
    files["html_dashboard"] = "dashboard.html"

    add_file(
        "winget",
        "winget-packages.json",
        lambda path: write_winget_export(
            restored_by("winget", "msstore"), path, diagnostics, redacted=redacted, exact_versions=exact_versions
        ),
    )
    add_file("pip", "requirements.txt",
             lambda path: write_pip_requirements_export(restored_by("pip"), path, diagnostics, redacted=redacted))
    add_file("chocolatey", "packages.config",
             lambda path: write_choco_export(restored_by("chocolatey"), path, diagnostics, redacted=redacted))

    _write_script(
        str(root / "restore-commands.ps1"),
        _restore_script(files, _gap_warnings(diagnostics, ("winget", "pip", "chocolatey"))),
    )
    files["restore_commands"] = "restore-commands.ps1"
    _write_unmatched_report(
        apps, str(root / "unmatched-skipped.md"), _gap_warnings(diagnostics, RESTORE_SOURCES["bundle"])
    )
    files["unmatched_report"] = "unmatched-skipped.md"

    return write_manifest(root, {
        "schema": BUNDLE_SCHEMA,
        "app_version": APP_VERSION,
        "generated": datetime.now().isoformat(),
        "redacted": redacted,
        "application_count": len(apps),
        "coverage": count_restore_methods(apps),
        "skipped": skipped,
        "diagnostics": _diagnostic_dicts(diagnostics) if _has_reportable_diagnostics(diagnostics) else [],
    }, files)


def _replace_with_zip(root: Path, target: Path):
    zip_tmp = target.with_suffix(".zip.tmp")
    try:
        with zipfile.ZipFile(zip_tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(root.iterdir()):
                zf.write(path, path.name)
        os.replace(zip_tmp, target)
    except BaseException:
        zip_tmp.unlink(missing_ok=True)
        raise


def _replace_with_folder(root: Path, target: Path):
    """Put the finished bundle in place, keeping the old folder until the new one is complete."""
    # A folder from tempfile would keep other people out of the bundle.
    workspace = target.parent / f".applist-{uuid.uuid4().hex}"
    new, old = workspace / "new", workspace / "old"
    try:
        shutil.copytree(root, new)
        if target.exists():
            os.replace(target, old)
        try:
            os.replace(new, target)
        except OSError:
            if old.exists():
                os.replace(old, target)
            raise
    except OSError as e:
        if old.exists():
            raise OSError(f"Another program is using {target}. Your old bundle is safe in {old}.") from e
        shutil.rmtree(workspace, ignore_errors=True)
        raise
    shutil.rmtree(workspace, ignore_errors=True)


def _redact_export_record(record: Dict[str, Any]) -> Dict[str, Any]:
    sanitized = dict(record)
    for field_name in _FREE_TEXT_FIELDS:
        if field_name in sanitized:
            sanitized[field_name] = _redact_text(sanitized[field_name])
    for field_name in (
        "uninstall_registry_key",
        "uninstall_command",
        "sha256_hash",
        "virustotal_url",
        "identity_key",
    ):
        sanitized[field_name] = ""
    return sanitized


def load_snapshot(path: str) -> Dict[str, Any]:
    """Read an AppList JSON export, or raise ValueError when the file is something else."""
    with open(path, encoding="utf-8-sig") as f:
        data = json.load(f)
    records = data.get("applications") if isinstance(data, dict) else None
    if not isinstance(records, list) or not all(isinstance(record, dict) for record in records):
        raise ValueError(f"{os.path.basename(path)} isn't an AppList JSON export.")
    return data


def _scan_gaps(snapshot: Dict[str, Any]) -> Tuple[str, Dict[str, str]]:
    """Return why a snapshot's scan stopped early, and each source it has no rows from."""
    problem = ""
    missing = {}
    for diagnostic in snapshot.get("diagnostics") or []:
        source, status = diagnostic.get("source", ""), diagnostic.get("status", "")
        if source == "Scan":
            problem = " ".join(diagnostic.get("warnings") or []) or f"The scan was {status}."
        elif source in SCAN_SOURCES.values():
            if status in {"skipped", "cancelled", "failed"}:
                missing[source] = status
            elif status == "warning" and not diagnostic.get("row_count"):
                missing[source] = "failed"
    return problem, missing


def _pair_updates(
    removed: List[Dict[str, Any]],
    added: List[Dict[str, Any]],
    old_records: List[Dict[str, Any]],
    new_records: List[Dict[str, Any]],
) -> List[Tuple[Dict[str, Any], Dict[str, Any], str]]:
    """Take programs out of removed and added that only changed their key, as an MSI update does.

    A pair has to be the only candidate in each whole snapshot. Versions
    installed side by side are more than one, so they stay apart.
    """
    def text(record: Dict[str, Any], *fields: str) -> Tuple[str, ...]:
        return tuple(" ".join(str(record.get(name) or "").split()).casefold() for name in fields)

    def by_code(record, *fields):
        return text(record, "upgrade_code", *fields) if record.get("upgrade_code") else None

    def by_service(record):
        # AppList 1.9 listed the copy a service gets for each sign-in, such as "CDPUserSvc_1f3a9".
        if record.get("app_type") != "Service":
            return None
        name = str(record.get("service_name") or record.get("winget_id") or "")
        return (re.sub(r"_[0-9a-f]+$", "", name.casefold()),) if name else None

    def by_family(record):
        # AppList 1.9 knew a Store package only by its folder and full name, which hold its version.
        if record.get("app_type") != "Store App":
            return None
        package = (
            record.get("package_family")
            or appx_package_full_name(record.get("uninstall_command") or "")
            or os.path.basename(record.get("install_location") or "")
        )
        parts = package.casefold().split("_")
        return (parts[0], parts[-1]) if len(parts) > 1 else None

    def by_entry(record):
        # AppList 1.9 gave a task its folder as an install location, and a Run value nothing of its own.
        name = str(record.get("name") or "")
        if record.get("app_type") == "Scheduled Task":
            return (str(record.get("entry_path") or f"{record.get('install_location') or ''}{name}").casefold(),)
        if record.get("app_type") == "Startup":
            return (str(record.get("source") or ""), str(record.get("executable_path") or name).casefold())
        return None

    def by_name(record):
        # Tasks and services have no version, and two of them can share a name.
        return text(record, "name", "publisher", "source", "architecture") if record.get("version") else None

    pairs = []
    for reason, key_of in (
        ("upgrade code", lambda record: by_code(record, "source")),
        # A 32-bit program can become a 64-bit one in an update.
        ("upgrade code", by_code),
        ("service name", by_service),
        ("package family", by_family),
        ("entry path", by_entry),
        ("name and publisher", by_name),
    ):
        old_counts, new_counts = (Counter(map(key_of, records)) for records in (old_records, new_records))
        candidates = {key_of(record): record for record in added}
        for old in list(removed):
            key = key_of(old)
            if key in candidates and key is not None and old_counts[key] == new_counts[key] == 1:
                new = candidates[key]
                removed.remove(old)
                added.remove(new)
                pairs.append((old, new, reason))
    return pairs


def diff_json_snapshots(
    old_path: str,
    new_path: str,
    *,
    redacted: bool = False,
) -> Dict[str, Any]:
    """Compare two AppList JSON files and return Added/Removed/VersionChanged report."""
    return diff_snapshots(
        load_snapshot(old_path), load_snapshot(new_path), old_path, new_path, redacted=redacted
    )


def diff_snapshots(
    old_data: Dict[str, Any],
    new_data: Dict[str, Any],
    old_label: str,
    new_label: str,
    *,
    redacted: bool = False,
) -> Dict[str, Any]:
    """Compare two snapshots. The labels say in the report where each came from."""
    def index_snapshot(records: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        indexed: Dict[str, Dict[str, Any]] = {}
        duplicate_counts: Dict[str, int] = {}
        for record in records:
            identity = application_identity(record)
            key = identity
            if key in indexed:
                duplicate_counts[identity] = duplicate_counts.get(identity, 0) + 1
                key = f"{identity}:duplicate:{duplicate_counts[identity]}"
            indexed[key] = {**record, "identity_key": key}
        return indexed

    old_records = old_data["applications"]
    new_records = new_data["applications"]
    old_apps = index_snapshot(old_records)
    new_apps = index_snapshot(new_records)

    added = [app for identity, app in new_apps.items() if identity not in old_apps]
    removed = [app for identity, app in old_apps.items() if identity not in new_apps]
    pairs = [(old_apps[identity], app, "identity") for identity, app in new_apps.items() if identity in old_apps]
    pairs += _pair_updates(removed, added, old_records, new_records)

    # A pair with one version was only reinstalled, so there's nothing to report.
    version_changed = []
    for old, app, reason in pairs:
        old_ver, new_ver = old.get("version", ""), app.get("version", "")
        if old_ver != new_ver and (old_ver or new_ver):
            version_changed.append({
                "name": app.get("name", ""),
                "identity_key": app["identity_key"],
                "old_identity_key": old["identity_key"],
                "matched_by": reason,
                "publisher": app.get("publisher", ""),
                "old_version": old_ver,
                "new_version": new_ver,
                "app_type": app.get("app_type", ""),
                "source": app.get("source", ""),
            })

    old_problem, old_missing = _scan_gaps(old_data)
    new_problem, new_missing = _scan_gaps(new_data)
    # A source neither side has rows from can't make a difference.
    neither = old_missing.keys() & new_missing.keys()

    result = {
        "schema": f"AppList-Diff/{APP_VERSION}",
        "generated": datetime.now().isoformat(),
        "old_snapshot": {
            "file": old_label,
            "machine": old_data.get("machine", ""),
            "generated": old_data.get("generated", ""),
            "total": old_data.get("total", len(old_records)),
            "problem": old_problem,
            "missing_sources": {source: why for source, why in old_missing.items() if source not in neither},
        },
        "new_snapshot": {
            "file": new_label,
            "machine": new_data.get("machine", ""),
            "generated": new_data.get("generated", ""),
            "total": new_data.get("total", len(new_records)),
            "problem": new_problem,
            "missing_sources": {source: why for source, why in new_missing.items() if source not in neither},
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
            snapshot["problem"] = _redact_text(snapshot["problem"])
        result["added"] = [_redact_export_record(record) for record in result["added"]]
        result["removed"] = [_redact_export_record(record) for record in result["removed"]]
        result["version_changed"] = [
            {
                **{field_name: _redact_text(value) for field_name, value in record.items()},
                "identity_key": "",
                "old_identity_key": "",
            }
            for record in result["version_changed"]
        ]
        result["redacted"] = True
    return result


def write_diff_report(diff: Dict[str, Any], filepath: Optional[str] = None) -> str:
    """Write a diff report to file or return as string."""
    lines = []
    lines.append("AppList Diff Report")
    lines.append(f"Generated: {diff['generated']}")
    lines.append("")
    for title, snapshot, effect in (
        ("Old", diff["old_snapshot"], "added"), ("New", diff["new_snapshot"], "removed"),
    ):
        lines.append(f"{title}: {snapshot['file']} ({snapshot['machine']}, "
                     f"{snapshot['total']} apps, {snapshot['generated']})")
        if snapshot["problem"]:
            lines.append(f"     PARTIAL: {snapshot['problem']}")
        if snapshot["missing_sources"]:
            sources = ", ".join(f"{source} ({why})" for source, why in snapshot["missing_sources"].items())
            lines.append(f"     Has nothing from: {sources}")
            lines.append(f"     Apps from there can show as {effect} without having changed.")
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
            reason = "" if app["matched_by"] == "identity" else f" (same {app['matched_by']})"
            lines.append(f"  ~ {app['name']}: {app['old_version']} -> {app['new_version']}{reason}")

    report = "\n".join(lines) + "\n"

    if filepath:
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(report)

    return report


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
            f"<td>{html_mod.escape(app.last_used)}</td>"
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
            f"<td>{html_mod.escape(app.location)}</td>"
            f"<td>{html_mod.escape(app.measured_size)}</td>"
            f"<td>{html_mod.escape(app.bloatware)}</td>"
            f"<td>{html_mod.escape(app.state)}</td>"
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
  <th onclick="sortTable(18)">State</th>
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
