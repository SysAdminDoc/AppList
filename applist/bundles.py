"""Describe and check restore bundles.

A bundle gets copied around, often to another PC, before anyone runs it. The
manifest lists every file with its size and SHA-256 so damage and careless
edits show up. It isn't a signature: whoever can change a file can also
rewrite the manifest.
"""

import hashlib
import json
import lzma
import os
import re
import stat
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple

from .commands import chocolatey_package, restore_method, winget_id_source
from .models import Application

BUNDLE_SCHEMA = "AppListRestoreBundle/2.0"
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_BUNDLE_BYTES = 256 * 1024 * 1024
_NO_HASH = "0" * 64

# winget stops the whole import at the first package it can't find without this.
WINGET_IMPORT_OPTIONS = "--ignore-unavailable --accept-package-agreements --accept-source-agreements"
_WINGET_DATE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", re.IGNORECASE
)
_RESERVED_NAME = re.compile(r"(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9\xb9\xb2\xb3])", re.IGNORECASE)
# What zipfile raises on a damaged file. RuntimeError is how it asks for a password.
_ZIP_ERRORS = (
    zipfile.BadZipFile, zlib.error, lzma.LZMAError, struct.error, EOFError, OSError, RuntimeError, ValueError,
)
_LINK_TAGS = {stat.IO_REPARSE_TAG_SYMLINK, stat.IO_REPARSE_TAG_MOUNT_POINT}
_METHOD_LABELS = {
    "winget": "with winget",
    "msstore": "from the Microsoft Store",
    "chocolatey": "with Chocolatey",
    "pip": "with pip",
}


def count_restore_methods(apps: List[Application]) -> Dict[str, int]:
    """Count apps by what brings them back: a package manager, or by_hand."""
    return dict(sorted(Counter(restore_method(app) or "by_hand" for app in apps).items()))


def describe_coverage(coverage: Mapping[str, int]) -> str:
    """Say in a sentence or two how many apps a bundle can restore."""
    by_hand = coverage.get("by_hand", 0)
    total = sum(coverage.values())
    ways = [f"{coverage[key]} {label}" for key, label in _METHOD_LABELS.items() if coverage.get(key)]
    text = f"This bundle restores {total - by_hand} of {total} apps" + (f": {', '.join(ways)}." if ways else ".")
    if by_hand:
        text += f" unmatched-skipped.md lists the other {by_hand}."
    return text


def write_manifest(root: Path, manifest: Dict[str, Any], files: Mapping[str, str]) -> Dict[str, Any]:
    """Write manifest.json listing every file, itself included, and return its data.

    The manifest can't hold its own finished checksum, so that one is taken
    while the checksum field still holds zeros.
    """
    entries = {}
    for key, name in files.items():
        content = (root / name).read_bytes()
        entries[key] = {"path": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}
    own = {"path": "manifest.json", "size": 0, "sha256": _NO_HASH}
    manifest = {**manifest, "files": {**entries, "manifest": own}}

    def encoded() -> bytes:
        return json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")

    # Writing the size can add digits, which changes the size.
    while own["size"] != len(encoded()):
        own["size"] = len(encoded())
    own["sha256"] = hashlib.sha256(encoded()).hexdigest()
    (root / "manifest.json").write_bytes(encoded())
    return manifest


def _unsafe_path(name: str) -> bool:
    """Return True for a name that could land outside the folder it's extracted to."""
    return any(
        part in {"", ".", ".."}
        or part[-1] in ". "
        or bool(re.search(r'[\\:*?"<>|\x00-\x1f]', part))
        or bool(_RESERVED_NAME.fullmatch(part.split(".")[0].rstrip()))
        for part in name.split("/")
    )


def _has_second_name(extra: bytes) -> bool:
    """Return True for a zip entry with a Unicode Path field, which some programs use as the real name."""
    while len(extra) >= 4:
        kind, size = struct.unpack_from("<HH", extra)
        if kind == 0x7075:
            return True
        extra = extra[4 + size:]
    return False


def _read_zip(target: Path) -> Tuple[Dict[str, bytes], List[str]]:
    files: Dict[str, bytes] = {}
    errors: List[str] = []
    seen = set()
    total = 0
    with zipfile.ZipFile(target) as archive:
        for info in archive.infolist():
            # zipfile tidies up info.filename. This is what the archive really says.
            name = info.orig_filename
            is_folder = name.endswith("/")
            bare_name = name[:-1] if is_folder else name
            if _unsafe_path(bare_name) or _has_second_name(info.extra):
                errors.append(f"Unsafe file name in the zip: {name!r}")
                continue
            if bare_name.casefold() in seen:
                errors.append(f"The zip holds {name} more than once")
                continue
            seen.add(bare_name.casefold())
            if stat.S_ISLNK(info.external_attr >> 16):
                errors.append(f"{name} is a link, not a file")
                continue
            if is_folder:
                continue
            total += info.file_size
            if info.file_size > MAX_FILE_BYTES or total > MAX_BUNDLE_BYTES:
                errors.append(f"{name} is too large for a restore bundle")
                continue
            try:
                files[name] = archive.read(info)
            except _ZIP_ERRORS as e:
                errors.append(f"{name} can't be read from the zip: {e}")
    return files, errors


def _read_folder(target: Path) -> Tuple[Dict[str, bytes], List[str]]:
    files: Dict[str, bytes] = {}
    errors: List[str] = []
    total = 0
    pending = [target]
    while pending:
        for path in sorted(pending.pop().iterdir()):
            name = path.relative_to(target).as_posix()
            details = path.lstat()
            if details.st_reparse_tag in _LINK_TAGS:
                errors.append(f"{name} is a link, not a file")
            elif stat.S_ISDIR(details.st_mode):
                pending.append(path)
            else:
                total += details.st_size
                if details.st_size > MAX_FILE_BYTES or total > MAX_BUNDLE_BYTES:
                    errors.append(f"{name} is too large for a restore bundle")
                    continue
                files[name] = path.read_bytes()
    return files, errors


def _check_files(entries: Mapping[str, Any], files: Mapping[str, bytes]) -> List[str]:
    """Compare what the manifest lists with the files that are really there."""
    errors: List[str] = []
    listed = set()
    for key, entry in entries.items():
        name = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(name, str) or _unsafe_path(name):
            errors.append(f"manifest.json has an unsafe or missing path for '{key}'")
            continue
        if name in listed:
            errors.append(f"manifest.json lists {name} more than once")
        listed.add(name)
        content = files.get(name)
        if content is None:
            errors.append(f"Manifest declares '{key}' as '{name}' but file is missing")
            continue
        recorded = str(entry.get("sha256"))
        if name == "manifest.json" and re.fullmatch(r"[0-9a-f]{64}", recorded):
            content = content.replace(recorded.encode("utf-8"), _NO_HASH.encode("ascii"), 1)
        if entry.get("size") != len(content) or recorded != hashlib.sha256(content).hexdigest():
            errors.append(f"{name} was changed or damaged after the bundle was made")
    if "manifest.json" not in listed:
        errors.append("manifest.json doesn't list itself")
    unexpected = sorted(set(files) - listed - {"manifest.json"})
    errors.extend(f"{name} isn't part of this bundle" for name in unexpected)
    return errors


def _winget_file_packages(data: Mapping[str, Any]) -> List[Dict[str, Any]]:
    return [
        package
        for source in data.get("Sources", [])
        for package in (source.get("Packages") or [])
        if isinstance(package, dict)
    ]


def _check_winget_packages(content: str, restore_commands: str, zipped: bool) -> Tuple[List[str], List[str]]:
    """Return the errors and warnings that decide whether winget can import a file."""
    name = "winget-packages.json"
    try:
        data = json.loads(content)
    except (RecursionError, ValueError) as e:
        return [f"Malformed {name}: {e}"], []
    sources = data.get("Sources", []) if isinstance(data, dict) else None
    if not isinstance(sources, list) or not all(
        isinstance(source, dict) and isinstance(source.get("Packages") or [], list) for source in sources
    ):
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
                f"{'extract the zip, then ' if zipped else ''}open the file in Notepad, change \"{created}\" to \"{repaired}\" and save. "
                f"Then run: winget import -i {name} {WINGET_IMPORT_OPTIONS}"
            )
        else:
            errors.append(
                f"winget refuses {name} because its CreationDate isn't a date it can read. "
                "Use this form: 2026-12-22T21:00:00-05:00"
            )

    packages = _winget_file_packages(data)
    if not packages:
        warnings.append(f"{name} has no packages")
    if any("PackageVersion" in package for package in packages):
        warnings.append(
            f"{name} keeps versions where winget doesn't read them, so the newest versions get installed"
        )
    unusable = sum(not winget_id_source(str(package.get("PackageIdentifier", ""))) for package in packages)
    if unusable:
        warnings.append(
            f"{unusable} of {len(packages)} entries in {name} name programs that only the old PC "
            "knows. Reinstall those by hand"
        )
    if packages and "winget import" in restore_commands and "--ignore-unavailable" not in restore_commands:
        warnings.append(
            "restore-commands.ps1 stops at the first package winget can't find. "
            "Add --ignore-unavailable to its winget import line"
        )
    return errors, warnings


def _restore_file_ids(name: str, text: str) -> set:
    """Return the packages a restore file asks for. Raises ValueError or TypeError if it's malformed."""
    if name == "winget-packages.json":
        packages = _winget_file_packages(json.loads(text))
        return {str(package.get("PackageIdentifier", "")).casefold() for package in packages}
    if name == "packages.config":
        try:
            packages = ET.fromstring(text.encode("utf-8")).iter("package")
        except ET.ParseError as e:
            raise ValueError(f"Malformed packages.config: {e}") from None
        return {package.get("id", "").casefold() for package in packages}
    lines = (line.strip() for line in text.splitlines())
    return {line.split("==")[0].casefold() for line in lines if line and not line.startswith("#")}


def _check_against_inventory(
    apps: List[Application], manifest: Mapping[str, Any], texts: Mapping[str, str]
) -> List[str]:
    """Check that the restore files hold exactly the apps that applist.json calls for."""
    files = {
        "winget-packages.json": {"winget", "msstore"},
        "requirements.txt": {"pip"},
        "packages.config": {"chocolatey"},
    }
    errors: List[str] = []
    for name, methods in files.items():
        expected = {
            (app.winget_id if "winget" in methods else chocolatey_package(app) or app.name).casefold()
            for app in apps if restore_method(app) in methods
        }
        try:
            found = _restore_file_ids(name, texts[name]) if name in texts else set()
        except (AttributeError, RecursionError, TypeError, ValueError) as e:
            if name != "winget-packages.json":  # That one has its own check.
                errors.append(str(e))
            continue
        for difference, problem in ((expected - found, "leaves out"), (found - expected, "adds")):
            if difference:
                shown = ", ".join(sorted(difference)[:5]) + (", ..." if len(difference) > 5 else "")
                errors.append(f"{name} {problem} {len(difference)} apps compared with applist.json: {shown}")
    if manifest.get("coverage") != count_restore_methods(apps):
        errors.append("manifest.json counts the apps it can restore differently from applist.json")
    return errors


def validate_restore_bundle(bundle_path: str) -> Dict[str, Any]:
    """Check a restore bundle folder or zip without extracting or running anything.

    Returns 'valid' (bool), 'errors' and 'warnings' (lists), and 'coverage', the
    number of apps per restore method when the inventory can be read.
    """
    target = Path(bundle_path).expanduser()
    errors: List[str] = []
    warnings: List[str] = []
    coverage: Dict[str, int] = {}

    def report() -> Dict[str, Any]:
        return {"valid": not errors, "errors": errors, "warnings": warnings, "coverage": coverage}

    try:
        if target.suffix.lower() == ".zip":
            if not target.is_file():
                errors.append(f"Bundle zip not found: {target}")
                return report()
            files, unreadable = _read_zip(target)
        else:
            if not target.is_dir():
                errors.append(f"Bundle directory not found: {target}")
                return report()
            files, unreadable = _read_folder(target)
    except OSError as e:
        errors.append(f"Can't read the bundle: {e}")
        return report()
    except _ZIP_ERRORS:
        errors.append(f"Not a valid zip file: {target}")
        return report()

    texts: Dict[str, str] = {}
    for name, content in files.items():
        try:
            texts[name] = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            errors.append(f"{name} isn't a UTF-8 text file")

    try:
        manifest = json.loads(texts.get("manifest.json", ""))
        entries = manifest.get("files", {})
        skipped = manifest.get("skipped") or {}
        if not isinstance(entries, dict) or not isinstance(skipped, dict):
            raise ValueError("'files' and 'skipped' have to be objects")
    except (AttributeError, RecursionError, ValueError) as e:
        errors.append(f"Malformed manifest.json: {e}" if "manifest.json" in files else "Missing manifest.json")
        errors.extend(unreadable)
        return report()

    apps = None
    if "applist.json" in texts:
        try:
            rows = json.loads(texts["applist.json"]).get("applications")
            if isinstance(rows, list):
                needed = ("name", "app_type", "winget_id", "chocolatey_id")
                apps = [Application(**{key: str(row.get(key) or "") for key in needed}) for row in rows]
                coverage = count_restore_methods(apps)
            else:
                errors.append("applist.json missing 'applications' array")
        except (AttributeError, RecursionError, ValueError) as e:
            errors.append(f"Malformed applist.json: {e}")
    elif "applist.json" not in files:
        errors.append("Missing applist.json (core inventory)")

    if "winget-packages.json" in texts:
        winget_errors, winget_warnings = _check_winget_packages(
            texts["winget-packages.json"], texts.get("restore-commands.ps1", ""), target.is_file()
        )
        errors.extend(winget_errors)
        warnings.extend(winget_warnings)
    if "requirements.txt" in texts and not re.search(r"^\s*[^#\s]", texts["requirements.txt"], re.MULTILINE):
        warnings.append("requirements.txt is empty")
    if "packages.config" in texts and "<package " not in texts["packages.config"]:
        warnings.append("packages.config contains no <package> entries")
    if "restore-commands.ps1" not in files:
        warnings.append("Missing restore-commands.ps1")

    recorded_count = manifest.get("application_count")
    if apps is not None and recorded_count is not None and recorded_count != len(apps):
        errors.append(f"manifest.json says {recorded_count} apps, but applist.json holds {len(apps)}")

    if manifest.get("schema") == BUNDLE_SCHEMA or any(isinstance(entry, dict) for entry in entries.values()):
        if apps is not None:
            errors.extend(_check_against_inventory(apps, manifest, texts))
        errors.extend(_check_files(entries, files))
    else:
        # v1.9.1 and earlier listed names only.
        errors.extend(
            f"Manifest declares '{key}' as '{name}' but file is missing"
            for key, name in entries.items() if str(name) not in files
        )
        warnings.append("An older AppList made this bundle without checksums, so nobody can tell if it was changed")
    errors.extend(unreadable)
    warnings.extend(f"Bundle skipped '{key}': {reason}" for key, reason in skipped.items())
    return report()
