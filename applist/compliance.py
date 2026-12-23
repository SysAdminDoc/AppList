"""Check what is installed against a list of required apps."""

import codecs
import json
import os
import platform
import re
from typing import Dict, List, Optional, Sequence, Tuple, Union

from .commands import winget_source
from .constants import APP_TYPES, ROW_SOURCES, SCAN_SOURCE_ALIASES
from .models import Application

# A plain name or ID, or an entry with the fields below.
Requirement = Union[str, Dict[str, str]]

FIELDS = ("name", "id", "publisher", "min_version", "max_version", "source", "scope", "architecture")
SCOPES = ("machine", "user")
# What a row's architecture answers to. The registry only says 64-bit or 32-bit.
_ARCHITECTURES = {
    "x64": {"x64", "64-bit"},
    "arm64": {"arm64", "64-bit"},
    "x86": {"x86", "32-bit"},
    "arm": {"arm", "32-bit"},
    "neutral": {"neutral"},
    "64-bit": {"64-bit"} if platform.machine().upper() == "ARM64" else {"64-bit", "x64"},
    "32-bit": {"32-bit", "x86"},
}
_ROW_SOURCES = {source.casefold(): source for sources in ROW_SOURCES.values() for source in sources}
_VERSION = re.compile(r"v?([0-9]{1,18}(?:[._-][0-9]{1,18})*)(?![._-]?[0-9])(.*)", re.IGNORECASE | re.DOTALL)
_PRE_RELEASE = re.compile(r"[\s._-]*((alpha|beta|rc|pre|preview|dev|nightly|canary)(?![a-z])|[ab][0-9])", re.IGNORECASE)


def read_requirements(raw: bytes, is_json: bool) -> List[Requirement]:
    """Read a required-apps file. Raises ValueError when it can't be used as written."""
    if is_json:
        data = json.loads(raw)
        entries = data.get("required") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            raise ValueError('it needs a list of apps, by itself or under "required"')
        for number, entry in enumerate(entries, 1):
            problem = _find_mistake(entry)
            if problem:
                raise ValueError(f"entry {number}{_quoted_label(entry)} {problem}")
    else:
        # Windows PowerShell writes UTF-16 when a command's output goes to a file.
        utf_16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
        lines = (line.strip() for line in raw.decode("utf-16" if utf_16 else "utf-8-sig").splitlines())
        entries = [line for line in lines if line and not line.startswith("#")]
    if not entries:
        raise ValueError("it lists no apps")
    return [entry.strip() if isinstance(entry, str) else entry for entry in entries]


def _quoted_label(entry: object) -> str:
    label = _label(entry) if isinstance(entry, (str, dict)) else ""
    return f' ("{label}")' if label and isinstance(label, str) else ""


def _find_mistake(entry: object) -> str:
    """Say what is wrong with an entry of a JSON file, or ''."""
    if isinstance(entry, str):
        return "" if entry.strip() else "is empty"
    if not isinstance(entry, dict):
        return "has to be a name or an object with fields"
    for field, value in entry.items():
        if field not in FIELDS:
            return f'has an unknown field "{field}". Use: {", ".join(FIELDS)}'
        if not isinstance(value, str) or not value.strip():
            return f'needs text in quotes for "{field}"'
    if not entry.keys() & {"name", "id"}:
        return 'needs a "name" or an "id"'

    limits = {}
    for field in entry.keys() & {"min_version", "max_version"}:
        found = _VERSION.fullmatch(entry[field].strip())
        if not found or found.group(2):
            return f'has a "{field}" that isn\'t a version: "{entry[field]}". Use numbers and dots, such as 24.0.1'
        limits[field] = _version_key(entry[field])
    if len(limits) == 2 and limits["min_version"] > limits["max_version"]:
        return f'has a "min_version" ({entry["min_version"]}) above its "max_version" ({entry["max_version"]})'

    for field, allowed in (
        ("source", [*SCAN_SOURCE_ALIASES, *_ROW_SOURCES.values()]), ("scope", SCOPES), ("architecture", _ARCHITECTURES),
    ):
        if field in entry and entry[field].strip().casefold() not in {value.casefold() for value in allowed}:
            return f'has an unknown {field} "{entry[field]}". Use one of: {", ".join(sorted(allowed, key=str.casefold))}'
    return ""


def _label(entry: Requirement) -> str:
    return entry if isinstance(entry, str) else entry.get("name") or entry.get("id") or ""


def _version_key(version: str) -> Optional[Tuple[Tuple[int, ...], int]]:
    """Return something versions can be compared by, or None when this one can't be."""
    found = _VERSION.fullmatch(version.strip())
    if not found:
        return None
    numbers = [int(number) for number in re.split(r"[._-]", found.group(1))]
    while numbers and not numbers[-1]:
        numbers.pop()  # 24.0 and 24.0.0 are the same version
    rest = found.group(2)
    # 1.0-beta comes before 1.0, and 1.0.2k after 1.0.2. "26.06 (x64)" is just 26.06.
    rank = -1 if _PRE_RELEASE.match(rest) else int(rest[:1].isalpha())
    return tuple(numbers), rank


def _fits(pattern: str, value: str) -> bool:
    """Compare without case, where * in the pattern stands for anything."""
    parts = (re.escape(part) for part in pattern.strip().casefold().split("*"))
    return bool(value) and re.fullmatch(".*".join(parts), value.strip().casefold(), re.DOTALL) is not None


def install_scope(app: Application) -> str:
    """Return "machine" when everyone has the program, "user" when one person does, or '' when nothing says."""
    key = (app.uninstall_registry_key or app.entry_path).upper()
    if key.startswith("HKEY_CURRENT_USER"):
        return "user"
    if key.startswith("HKEY_LOCAL_MACHINE"):
        return "machine"
    if app.app_type in {APP_TYPES["Store"], APP_TYPES["WSL Distro"]}:
        return "user"
    if app.app_type in {APP_TYPES[name] for name in ("Driver", "Service", "Windows Feature", "Provisioned Package")}:
        return "machine"
    folder, profile = (
        os.path.normcase(os.path.normpath(os.path.expandvars(path))) if path else ""
        for path in (app.location, os.environ.get("USERPROFILE", ""))
    )
    if not os.path.splitdrive(folder)[0]:
        return ""
    return "user" if profile and f"{folder}\\".startswith(f"{profile}\\") else "machine"


def _row_sources(app: Application) -> List[str]:
    """Return where the row was found, then the package managers that also know it."""
    sources = [app.source]
    if app.chocolatey_id:
        sources.append("Chocolatey")
    if winget_source(app) and not app.winget_match:
        sources.append("winget")
    return [source for source in dict.fromkeys(sources) if source]


def _identify(entry: Requirement, app: Application) -> str:
    """Say what ties the app to the entry, or '' when it's a different app."""
    winget_id = f"winget ID is {app.winget_id}" + (" (name match)" if app.winget_match else "")
    kind = "feature" if app.app_type == "Windows Feature" else "service"
    ids = (
        (app.winget_id, winget_id), (app.service_name, f"{kind} name is {app.service_name}"),
        (app.chocolatey_id, f"Chocolatey package is {app.chocolatey_id}"),
        (app.package_family, f"package family is {app.package_family}"),
    )
    if isinstance(entry, str):
        wanted = [(entry, ((app.name, "name matches"), *ids))]
    else:
        wanted = [(entry[field], values) for field, values in (("name", ((app.name, "name matches"),)), ("id", ids)) if field in entry]
    found = [next((what for value, what in values if _fits(pattern, value)), "") for pattern, values in wanted]
    return ", ".join(found) if all(found) else ""


def _check(entry: Requirement, app: Application) -> Tuple[List[str], List[str]]:
    """Return which of the entry's conditions the app meets, and which it doesn't."""
    met: List[str] = []
    unmet: List[str] = []
    if isinstance(entry, str):
        return met, unmet

    def note(meets: bool, field: str, actual: str):
        shown = actual or "not recorded"
        (met if meets else unmet).append(f"{field} is {shown}" + ("" if meets else f", not {entry[field]}"))

    if "publisher" in entry:
        note(_fits(entry["publisher"], app.publisher), "publisher", app.publisher)
    installed = _version_key(app.version)
    for field, within, beyond in (("min_version", "at least", "older than"), ("max_version", "at most", "newer than")):
        if field not in entry:
            continue
        limit = _version_key(entry[field])
        if installed is None:
            unmet.append(f'version "{app.version}" can\'t be compared' if app.version else "version is not recorded")
        elif installed < limit if field == "min_version" else installed > limit:
            unmet.append(f"version {app.version} is {beyond} {entry[field]}")
        else:
            met.append(f"version {app.version} is {within} {entry[field]}")
    if "source" in entry:
        wanted = entry["source"].strip().casefold()
        accepted = {_ROW_SOURCES.get(wanted, "")}.union(*(ROW_SOURCES[name] for name in SCAN_SOURCE_ALIASES.get(wanted, ())))
        sources = _row_sources(app)
        note(not accepted.isdisjoint(sources), "source", " and ".join(sources))
    if "scope" in entry:
        scope = install_scope(app)
        note(scope == entry["scope"].strip().casefold(), "scope", scope)
    if "architecture" in entry:
        answers = _ARCHITECTURES.get(app.architecture.casefold(), set())
        note(entry["architecture"].strip().casefold() in answers, "architecture", app.architecture if answers else "")
    return met, unmet


def check_requirements(requirements: Sequence[Requirement], applications: Sequence[Application]) -> Dict[str, object]:
    """Return the compliance report. One install that meets an entry is enough for it to pass."""
    results = []
    for entry in requirements:
        matches = []
        for app in applications:
            identified = _identify(entry, app)
            if not identified:
                continue
            met, unmet = _check(entry, app)
            matches.append({
                "name": app.name, "publisher": app.publisher, "version": app.version, "type": app.app_type,
                "source": app.source, "scope": install_scope(app), "architecture": app.architecture,
                "winget_id": app.winget_id, "meets": not unmet, "reason": "; ".join(unmet or [identified, *met]),
            })
        passed = [match for match in matches if match["meets"]]
        if passed:
            status, reason = "present", passed[0]["reason"]
        elif matches:
            status, reason = "not_compliant", "installed, but " + matches[0]["reason"]
        else:
            status, reason = "missing", "nothing installed matches it"
        results.append({
            "requirement": entry, "label": _label(entry), "status": status, "reason": reason, "matches": matches,
        })

    def labels(status: str) -> List[str]:
        return sorted(result["label"] for result in results if result["status"] == status)

    return {
        "total_required": len(results),
        "present": labels("present"),
        "missing": labels("missing"),
        "not_compliant": labels("not_compliant"),
        "compliant": all(result["status"] == "present" for result in results),
        "installs": {
            result["label"]: [
                {field: match[field] for field in ("name", "version", "source", "architecture")}
                for match in result["matches"] if match["meets"]
            ]
            for result in sorted(results, key=lambda result: result["label"]) if result["status"] == "present"
        },
        "results": results,
    }


def describe_report(report: Dict[str, object]) -> str:
    """Return the report as text, with every match and the reason it passed or didn't."""
    lines = [f"Compliance Report: {len(report['present'])}/{report['total_required']} requirements met"]
    for status, title, mark in (("missing", "MISSING", "-"), ("not_compliant", "NOT COMPLIANT", "x"), ("present", "PRESENT", "+")):
        results = sorted((r for r in report["results"] if r["status"] == status), key=lambda result: result["label"])
        if results:
            lines += ["", f"{title} ({len(results)}):"]
        for result in results:
            versions = ", ".join(m["version"] for m in result["matches"] if m["meets"] and m["version"])
            lines.append(f"  {mark} {result['label']}" + (f" ({versions})" if versions else ""))
            if not result["matches"]:
                lines.append(f"      {result['reason']}")
            for match in result["matches"]:
                app = match["name"] if match["version"] in match["name"] else f"{match['name']} {match['version']}"
                lines.append(f"      {'pass' if match['meets'] else 'fail'}: {app} [{match['source']}]: {match['reason']}")
    return "\n".join(lines)
