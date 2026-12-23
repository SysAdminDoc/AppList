"""Application data model."""

import hashlib
import os
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional


def _identity_normalize(value: Any) -> str:
    """Normalize identity evidence without exposing the evidence itself."""
    text = str(value or "").strip()
    return re.sub(r"\s+", " ", text).casefold()


def _identity_path(value: Any) -> str:
    """Normalize a Windows path before hashing it into an identity."""
    text = str(value or "").strip()
    if not text:
        return ""
    return os.path.normcase(os.path.normpath(text))


def build_application_identity(
    *,
    name: Any = "",
    publisher: Any = "",
    version: Any = "",
    source: Any = "",
    architecture: Any = "",
    app_type: Any = "",
    install_location: Any = "",
    executable_path: Any = "",
    uninstall_registry_key: Any = "",
    uninstall_command: Any = "",
    winget_id: Any = "",
    service_name: Any = "",
    package_family: Any = "",
    entry_path: Any = "",
    identity_key: Any = "",
) -> str:
    """Return a stable, privacy-safe identity key for an application record.

    Native identifiers and installation evidence are preferred over display
    names. The evidence is hashed so registry keys and local paths do not leak
    into machine-readable exports.
    """
    existing = str(identity_key or "").strip()
    if existing:
        return existing

    source_value = _identity_normalize(source or app_type or "unknown")
    if uninstall_registry_key:
        evidence = f"registry:{_identity_normalize(uninstall_registry_key)}"
    elif entry_path:
        evidence = f"entry:{_identity_normalize(entry_path)}"
    elif package_family:
        # The folder and the full package name both change with every update.
        evidence = f"package:{_identity_normalize(package_family)}|{_identity_normalize(architecture)}"
    elif winget_id or service_name:
        # AppList 1.9 kept a service's name in winget_id, and its exports have to compare equal.
        evidence = f"winget:{_identity_normalize(winget_id or service_name)}"
    elif install_location:
        evidence = f"location:{_identity_path(install_location)}"
    elif executable_path:
        evidence = f"executable:{_identity_path(executable_path)}"
    elif uninstall_command:
        evidence = f"command:{_identity_normalize(uninstall_command)}"
    else:
        evidence = "|".join(
            (
                "record",
                _identity_normalize(name),
                _identity_normalize(publisher),
                _identity_normalize(architecture),
            )
        )

    payload = f"{source_value}|{evidence}".encode("utf-8", errors="replace")
    return f"app:{hashlib.sha256(payload).hexdigest()}"


def application_identity(record: Mapping[str, Any]) -> str:
    """Resolve identity for current or legacy JSON application dictionaries."""
    return build_application_identity(**{
        field_name: record.get(field_name, "")
        for field_name in (
            "name",
            "publisher",
            "version",
            "source",
            "architecture",
            "app_type",
            "install_location",
            "executable_path",
            "uninstall_registry_key",
            "uninstall_command",
            "winget_id",
            "service_name",
            "package_family",
            "entry_path",
            "identity_key",
        )
    })


@dataclass
class ScanDiagnostic:
    """What one source or later step of a scan did, and how much of its scope that covers."""
    source: str
    status: str
    row_count: int = 0
    duration_seconds: float = 0.0
    warnings: List[str] = field(default_factory=list)
    key: str = ""  # the source's name on the command line, or the step's own
    scope: str = ""  # whose software it looks at
    started: str = ""  # UTC, like ended. Both empty when it never ran
    ended: str = ""
    coverage_reason: str = ""  # why its rows are, or aren't, everything in its scope
    commands: List[Dict[str, object]] = field(default_factory=list)  # programs it ran, without their arguments
    last_good: Optional[Dict[str, object]] = None  # from the scan ledger: when it last worked, with how many rows
    dropped: bool = False  # it found less than half of that
    method: str = ""  # which way of asking worked, for a source that has more than one

    @property
    def incomplete(self) -> bool:
        """True when apps this source knows may be missing from the scan."""
        return (
            self.dropped
            or self.status in {"failed", "cancelled"}
            or self.status == "warning" and not self.row_count
            or any(command["outcome"] == "timed out" for command in self.commands)
        )

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


SCAN_CANCELLED = "The scan was cancelled"


@dataclass
class ScanResult:
    """What one scan found, and why it stopped early if it did."""
    applications: List["Application"]
    diagnostics: List[ScanDiagnostic]
    problem: str = ""  # "The scan was cancelled", or "" when every source got its turn
    finished: datetime = field(default_factory=datetime.now)
    started: str = ""  # UTC, like ended
    ended: str = ""

    @property
    def complete(self) -> bool:
        return not self.problem

    @property
    def status(self) -> str:
        if self.complete:
            return "complete"
        return "cancelled" if self.problem == SCAN_CANCELLED else "failed"


@dataclass
class Application:
    """Represents an installed application with all metadata."""
    name: str
    identity_key: str = ""
    publisher: str = ""
    version: str = ""
    install_date: str = ""
    last_used_date: str = ""
    last_used_source: str = ""  # the Windows record last_used_date comes from: "UserAssist" or "Prefetch"
    install_location: str = ""
    executable_path: str = ""
    uninstall_registry_key: str = ""
    uninstall_command: str = ""
    upgrade_code: str = ""  # what an MSI keeps when an update gives it a new product code
    estimated_size: str = ""
    source: str = ""
    architecture: str = ""
    app_type: str = "Desktop"
    winget_id: str = ""
    winget_match: str = ""  # "name" when only the display name ties winget_id to this row
    winget_version: str = ""  # picks this install when winget_id covers several, or "?" when nothing does
    chocolatey_id: str = ""  # the Chocolatey package that installed this program
    service_name: str = ""  # what Windows calls a service or feature, behind its display name
    package_family: str = ""  # what a Store package keeps when an update gives it a new full name
    entry_path: str = ""  # where Windows keeps a scheduled task, a Run value or a Startup shortcut
    signature_kind: str = ""  # who vouches for a Store package: "Store", "System", "Developer", "Enterprise"
    upgrade_available: str = ""  # "Update Available" if newer version exists in winget, else ""
    ghost: bool = False  # True if install_location doesn't exist on disk
    pin_status: str = ""  # "Pinned", "Gating X.Y.*", "Blocking" — from winget pin list
    sha256_hash: str = ""
    virustotal_url: str = ""
    consistency_status: str = ""
    measured_size: str = ""
    bloatware: str = ""
    state: str = ""  # "Enabled" or "Disabled" for a startup item, as switched in Task Manager or Settings
    startup_hint: str = ""  # "Often heavy" for a startup item whose name is on AppList's list, not a measurement

    def __post_init__(self):
        self.identity_key = build_application_identity(
            name=self.name,
            publisher=self.publisher,
            version=self.version,
            source=self.source,
            architecture=self.architecture,
            app_type=self.app_type,
            install_location=self.install_location,
            executable_path=self.executable_path,
            uninstall_registry_key=self.uninstall_registry_key,
            uninstall_command=self.uninstall_command,
            winget_id=self.winget_id,
            service_name=self.service_name,
            package_family=self.package_family,
            entry_path=self.entry_path,
            identity_key=self.identity_key,
        )

    @property
    def last_used(self) -> str:
        """The last-used date with the record it comes from."""
        return f"{self.last_used_date} ({self.last_used_source})" if self.last_used_source else self.last_used_date

    @property
    def location(self) -> str:
        """Where a row can be found: its own folder, or where Windows keeps its entry."""
        return self.install_location or self.entry_path

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)

    def to_export_row(self) -> List[str]:
        return [
            self.name,
            self.identity_key,
            self.publisher,
            self.version,
            self.install_date,
            self.last_used_date,
            self.install_location,
            self.executable_path,
            self.uninstall_registry_key,
            self.uninstall_command,
            self.estimated_size,
            self.source,
            self.architecture,
            self.app_type,
            self.winget_id,
            self.upgrade_available,
            self.pin_status,
            self.sha256_hash,
            self.virustotal_url,
            self.consistency_status,
            self.measured_size,
            self.bloatware,
            self.service_name,
            self.package_family,
            self.signature_kind,
            self.entry_path,
            self.last_used_source,
            self.state,
            self.startup_hint,
        ]
