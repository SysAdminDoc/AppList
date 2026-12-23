"""Application scanner engine — discovers installed software from multiple sources."""

import codecs
import hashlib
import json
import os
import queue
import re
import shutil
import struct
import subprocess
import sys
import threading
import winreg
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import monotonic
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import winget
from .fileinfo import known_folder, read_version_info
from .ledger import exit_code_text, hide_secrets, is_administrator, utc_stamp
from .models import SCAN_CANCELLED, Application, ScanDiagnostic, ScanResult, build_application_identity
from .commands import NOT_A_PACKAGE, appx_family_name, ps_quote, system_path, winget_id_source, winget_source
from .drivers import read_drivers
from .services import read_service_states, resolve_text
from .constants import (
    ADMIN_ONLY_SOURCES,
    BLOATWARE_TYPES,
    FEATURES_SCRIPT,
    LIST_OR_FAIL,
    READ_FULLY,
    REGISTRY_PATHS,
    ROW_SOURCES,
    SCAN_SCOPES,
    SCAN_SOURCES,
    SCAN_STEPS,
    OEM_BLOATWARE_PUBLISHERS,
    OEM_BLOATWARE_NAME_PATTERNS,
    STORE_ARCHITECTURES,
    STORE_SCRIPT,
    SERVICE_PER_SIGN_IN_COPY,
    SERVICE_PER_USER,
    SERVICE_PROGRAM,
    SERVICE_START_MODES,
    TASK_STATES,
    SERVICES_PATH,
    OFTEN_HEAVY_AT_STARTUP,
)

try:
    from windowsprefetch import Prefetch
except ImportError:
    Prefetch = None  # type: ignore[assignment]


FILETIME_EPOCH = datetime(1601, 1, 1)
# Uninstallers and runtime installers, which sit beside a program without being it.
_SETUP_PROGRAMS = ("unins", "vcredist", "vc_redist")
# What Windows calls a Store app it started: package family name, then the app's own ID.
_STORE_APP_ID = re.compile(r"[^\\/!]+_[0-9a-z]{13}![^\\/]+", re.IGNORECASE)
_PREFETCH_NAME_LENGTH = 29  # Prefetch cuts longer program names short
USERASSIST_ROOT = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
HASH_CACHE_FILENAME = "wingetlist-sha-cache.json"
HASH_SKIP_EXECUTABLE_PARTS = (
    "unins",
    "uninstall",
    "setup",
    "install",
    "update",
    "crash",
    "helper",
    "service",
)
DIRECTORY_SIZE_MAX_FILES = 100_000
DIRECTORY_SIZE_MAX_SECONDS = 2.0
DIRECTORY_SIZE_BUDGET_SECONDS = 60.0  # for every folder together
DIRECTORY_SIZE_WORKERS = 4
COMMAND_STDOUT_LIMIT = 8 * 1024 * 1024
COMMAND_STDERR_LIMIT = 64 * 1024
COMMAND_POLL_SECONDS = 0.05
_GUID = re.compile(r"\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}", re.IGNORECASE)
_PROGRAM_PATH = re.compile(r'[a-z]:\\[^":<>|*?]+?\.(?:exe|dll|cmd|bat|msi|ps1|vbs|js)\b', re.IGNORECASE)
_COLOR_CODES = re.compile(r"\x1b\[[0-9;]*m")  # PowerShell 7 colors its errors
# Where PowerShell starts to repeat the script that failed: "At line:1 char:66", in any language.
_SCRIPT_POSITION = re.compile(r"^(?:[^:\n]{2,60}: ?\d+[^:\n]*: ?\d+|\+ .*)\s*$", re.MULTILINE)
_ERROR_TEXT_LENGTH = 500


# Windows' own tools only ever start from System32.
_SYSTEM_PROGRAMS = {
    "powershell": ("WindowsPowerShell", "v1.0", "powershell.exe"),
    "pnputil": ("pnputil.exe",),
    "wsl": ("wsl.exe",),
}


def find_program(name: str) -> Optional[str]:
    """Return a program's full path, or None when it isn't installed.

    A plain shutil.which looks in the current folder first, so a winget.exe
    sitting next to AppList.exe in Downloads would run instead of the real one.
    """
    if name in _SYSTEM_PROGRAMS:
        path = system_path(*_SYSTEM_PROGRAMS[name])
        return path if os.path.isfile(path) else None
    if os.path.basename(name) != name:
        return None
    folders = [folder.strip('" ') for folder in os.environ.get("PATH", "").split(os.pathsep)]
    # Where winget and other Store programs are, even when PATH lost it.
    folders.append(os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WindowsApps"))
    # Python 3.11 doesn't add these itself when it's given a full path.
    extensions = [ext for ext in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if ext]
    names = [name] if name.upper().endswith(tuple(map(str.upper, extensions))) else [name + ext for ext in extensions]
    for folder in folders:
        # Anything relative depends on the current folder.
        if not (os.path.splitdrive(folder)[0] and os.path.isabs(folder)):
            continue
        for candidate in names:
            path = shutil.which(os.path.join(folder, candidate))
            if path:
                return path
    return None


class ScanCommandCancelled(subprocess.SubprocessError):
    """Raised when a collector command is stopped by the user."""


class ScanCommandTimeout(subprocess.TimeoutExpired):
    """Raised when a collector command takes too long.

    The usual message has the whole command in it, script and all.
    """

    def __init__(self, label: str, command: List[str], timeout: float):
        super().__init__(command, timeout)
        self.label = label

    def __str__(self) -> str:
        return f"{self.label} took longer than {self.timeout:g} seconds"


def describe_failure(label: str, result: subprocess.CompletedProcess) -> str:
    """Say in one line how a program failed, without the script PowerShell repeats after an error."""
    said = _SCRIPT_POSITION.split(_COLOR_CODES.sub("", result.stderr or "").strip(), maxsplit=1)[0]
    output = (result.stdout or "").strip()
    if not said.strip() and not output.startswith(("[", "{")):
        said = output  # wsl and pnputil explain themselves there.
    said = " ".join(said.split())[:_ERROR_TEXT_LENGTH]
    return f"{label} exited with code {exit_code_text(result.returncode)}" + (
        f": {said}" if said else " and didn't say why"
    )


def unpack_guid(packed: str) -> str:
    """Return the GUID behind the 32 hex digits Windows Installer writes in its own order."""
    if not re.fullmatch(r"[0-9A-Fa-f]{32}", packed):
        return ""
    pairs = "".join(packed[i + 1] + packed[i] for i in range(16, 32, 2))
    parts = packed[7::-1], packed[11:7:-1], packed[15:11:-1], pairs[:4], pairs[4:]
    return f"{{{'-'.join(parts)}}}".upper()


def keep_known_winget_ids(result: ScanResult, previous: Optional[ScanResult]) -> int:
    """Reuse what the last scan had from winget when winget comes back empty-handed.

    A winget outage or one broken package can make it list nothing at all.
    Returns how many IDs and rows were kept.
    """
    diagnostic = next((d for d in result.diagnostics if d.source == SCAN_SOURCES["winget"]), None)
    if previous is None or diagnostic is None or diagnostic.status in {"skipped", "cancelled"}:
        return 0
    if any(winget_source(app) for app in result.applications):
        return 0

    known = {
        app.identity_key: (app.winget_id, app.winget_match, app.winget_version)
        for app in previous.applications
        if winget_source(app)
    }
    kept = 0
    for app in result.applications:
        if not app.winget_id and app.identity_key in known:
            app.winget_id, app.winget_match, app.winget_version = known[app.identity_key]
            kept += 1
    # Programs that only winget lists have no row left to put an ID on.
    listed = {app.winget_id.casefold() for app in result.applications if winget_source(app)}
    rows = [
        app for app in previous.applications
        if app.app_type == "Winget" and app.winget_id.casefold() not in listed
    ]
    result.applications.extend(rows)
    if kept or rows:
        diagnostic.status = "warning"
        diagnostic.coverage_reason = "winget listed no packages"
        what = [f"{kept} winget IDs"] if kept else []
        what += [f"{len(rows)} programs that only winget lists"] if rows else []
        diagnostic.warnings.append(
            f"winget listed no packages, so {' and '.join(what)} were kept from the scan before this one."
        )
    return kept + len(rows)


class ApplicationScanner:
    """Core engine for scanning installed applications from multiple sources.

    Make a new scanner for each scan. Once cancelled it stays cancelled, so a
    cancel that arrives before the scan thread starts still counts.
    """

    SCAN_STAGES = tuple(SCAN_STEPS.values())

    def __init__(self, progress_callback=None, status_callback=None):
        self.progress_callback = progress_callback
        self.status_callback = status_callback
        self.applications: List[Application] = []
        self.scan_diagnostics: List[ScanDiagnostic] = []
        # Source-local deduplication keys. Display names are not globally
        # unique: the same name may legitimately exist in the registry, Store,
        # and package-manager inventories as distinct evidence rows.
        self.seen_apps: set = set()
        self._cancelled = False
        self._active_diagnostic: Optional[ScanDiagnostic] = None
        self._known_winget_version: Optional[Tuple[int, ...]] = None
        self._chocolatey_keys: Dict[str, str] = {}  # uninstall key -> the package that made it
        self._store_frameworks: Dict[str, bool] = {}  # Store package family -> is it only a shared library
        self._scan_stage_total = len(self.SCAN_STAGES)
        self._scan_stage_index = 0

    def cancel(self):
        """Cancel the scanning operation."""
        self._cancelled = True

    def _update_progress(self, part: float = 0):
        """Report the finished stages, plus how much of the current one is done."""
        if self.progress_callback:
            self.progress_callback(max(self._scan_stage_index - 1, 0) + part, self._scan_stage_total)

    def _update_status(self, status: str):
        if self.status_callback:
            self.status_callback(status)

    def _log_warning(self, message: str):
        message = hide_secrets(message)
        if self._active_diagnostic is not None:
            self._active_diagnostic.warnings.append(message)
        print(f"Warning: {message}", file=sys.stderr)

    def _note_coverage(self, reason: str, skipped: bool = False):
        """Say why the current source has less than everything, when it knows better than the default."""
        if self._active_diagnostic is not None:
            self._active_diagnostic.coverage_reason = reason
            if skipped:
                self._active_diagnostic.status = "skipped"

    @staticmethod
    def _decode_command_output(value) -> str:
        """Decode command bytes with Windows-friendly encoding fallbacks."""
        if value is None:
            return ""
        if isinstance(value, str):
            return value
        if not value:
            return ""

        candidates = ["utf-8"]
        if value.startswith(codecs.BOM_UTF16_LE) or b"\x00" in value[:256]:
            candidates.insert(0, "utf-16-le")
        candidates.extend(["utf-16", "cp1252", "mbcs"])
        for encoding in candidates:
            try:
                return value.decode(encoding)
            except (LookupError, UnicodeDecodeError):
                continue
        return value.decode("utf-8", errors="replace")

    def _run_command(
        self,
        command: List[str],
        *,
        timeout: float,
        label: str = "",
        check: bool = False,
        warn: bool = True,
    ) -> subprocess.CompletedProcess:
        """Run one bounded, cancellable Windows command without a shell.

        Pass warn=False when the caller explains a failed exit code itself.
        """
        if self._cancelled:
            raise ScanCommandCancelled("Scan cancelled before command start")
        if not command:
            raise ValueError("Command cannot be empty")

        arguments = [str(argument) for argument in command]
        executable = arguments[0] if os.path.isabs(arguments[0]) else find_program(arguments[0])
        program = os.path.splitext(os.path.basename(arguments[0]))[0]
        # Never the arguments: they can hold a whole script, and paths with the account's name.
        entry = {
            "program": program, "outcome": "not found", "return_code": None,
            "duration_seconds": 0.0, "timeout_seconds": timeout,
        }
        if self._active_diagnostic is not None:
            self._active_diagnostic.commands.append(entry)
        if not executable or not os.path.exists(executable):
            raise FileNotFoundError(f"{program} isn't on this PC")
        arguments[0] = executable
        entry["outcome"] = "didn't start"

        stdout_buffer = bytearray()
        stderr_buffer = bytearray()

        def drain(stream, buffer: bytearray, limit: int):
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    if len(buffer) < limit:
                        buffer.extend(chunk[: limit - len(buffer)])
            except (OSError, ValueError):
                return

        process = subprocess.Popen(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            # The current folder is another place a program looks for its files.
            cwd=system_path(),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        stdout_thread = threading.Thread(
            target=drain,
            args=(process.stdout, stdout_buffer, COMMAND_STDOUT_LIMIT),
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=drain,
            args=(process.stderr, stderr_buffer, COMMAND_STDERR_LIMIT),
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()

        started = monotonic()
        cancelled = False
        timed_out = False
        try:
            while True:
                if self._cancelled:
                    cancelled = True
                    process.kill()
                    break
                remaining = timeout - (monotonic() - started)
                if remaining <= 0:
                    timed_out = True
                    process.kill()
                    break
                try:
                    process.wait(timeout=min(remaining, COMMAND_POLL_SECONDS))
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            stdout_thread.join(timeout=1)
            stderr_thread.join(timeout=1)
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()
            entry["duration_seconds"] = round(monotonic() - started, 3)
            entry["outcome"] = "cancelled" if cancelled else "timed out" if timed_out else "finished"

        if cancelled:
            raise ScanCommandCancelled(f"Scan cancelled while running {program}")
        if timed_out:
            raise ScanCommandTimeout(label or program, arguments, timeout)
        entry["return_code"] = process.returncode

        result = subprocess.CompletedProcess(
            arguments,
            process.returncode,
            self._decode_command_output(bytes(stdout_buffer)),
            self._decode_command_output(bytes(stderr_buffer)),
        )
        if result.returncode != 0:
            if warn:
                self._log_warning(describe_failure(label or program, result))
            if check:
                raise subprocess.CalledProcessError(
                    result.returncode,
                    arguments,
                    output=result.stdout,
                    stderr=result.stderr,
                )
        return result

    def _run_powershell(
        self,
        script: str,
        *,
        timeout: float,
        label: str,
        program: str = "powershell",
        options: Sequence[str] = (),
    ) -> subprocess.CompletedProcess:
        """Run a PowerShell script and read its output as UTF-8."""
        # Windows PowerShell otherwise writes in the console's old code page,
        # which turns every letter that page doesn't have into a question mark.
        utf8 = "[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false; "
        return self._run_command(
            [program, "-NoProfile", *options, "-Command", utf8 + script], timeout=timeout, label=label
        )

    def _read_rows(self, result: subprocess.CompletedProcess, label: str) -> List[Dict[str, object]]:
        """Return the rows a script printed as JSON. A script that failed has a warning already."""
        if result.returncode != 0:
            return []
        if not (result.stdout or "").strip():
            # With nothing to list, these scripts print an empty list.
            self._log_warning(f"{label} gave an empty answer")
            return []
        rows = json.loads(result.stdout)
        return rows if isinstance(rows, list) else [rows]

    def _next_stage(self, label: str) -> str:
        self._scan_stage_index += 1
        return f"Phase {self._scan_stage_index}/{self._scan_stage_total}: {label}"

    def _add_diagnostic(self, key: str, status: str, coverage_reason: str = "") -> ScanDiagnostic:
        diagnostic = ScanDiagnostic(
            SCAN_STEPS[key], status, key=key, scope=SCAN_SCOPES[key], coverage_reason=coverage_reason
        )
        self.scan_diagnostics.append(diagnostic)
        return diagnostic

    @staticmethod
    def _coverage_reason(diagnostic: ScanDiagnostic) -> str:
        if diagnostic.status == "cancelled":
            return "The scan was cancelled partway through it"
        if diagnostic.status == "failed":
            return "An error stopped it"
        if diagnostic.key in ADMIN_ONLY_SOURCES and not diagnostic.row_count and not is_administrator():
            return "It needs administrator rights"
        if any(command["outcome"] == "timed out" for command in diagnostic.commands):
            return "A program it asked took too long"
        if diagnostic.warnings:
            return "Part of it couldn't be read" if diagnostic.row_count else "Nothing could be read from it"
        return READ_FULLY

    def _run_diagnostic_step(self, key: str, scanner: Callable[[], List[Application]]) -> List[Application]:
        diagnostic = self._add_diagnostic(key, "running")
        diagnostic.started = utc_stamp()
        previous_diagnostic = self._active_diagnostic
        self._active_diagnostic = diagnostic
        started = monotonic()
        try:
            rows = scanner()
        except Exception as e:
            diagnostic.status = "failed"
            message = hide_secrets(str(e))
            diagnostic.warnings.append(message)
            print(f"Warning: {diagnostic.source} scan failed: {message}", file=sys.stderr)
            rows = []
        except BaseException:  # Ctrl+C on the command line
            diagnostic.status = "cancelled"
            raise
        finally:
            diagnostic.ended = utc_stamp()
            diagnostic.duration_seconds = round(monotonic() - started, 3)
            self._active_diagnostic = previous_diagnostic

        diagnostic.row_count = len(rows)
        if self._cancelled:
            diagnostic.status = "cancelled"
        elif diagnostic.status == "running":
            diagnostic.status = "warning" if diagnostic.warnings else "ok"
        if not diagnostic.coverage_reason or diagnostic.status == "cancelled":
            diagnostic.coverage_reason = self._coverage_reason(diagnostic)
        return rows

    def _normalize_name(self, name: str) -> str:
        """Normalize application name for deduplication."""
        return re.sub(r'[^\w]', '', name.lower())

    def _format_size(self, size_kb: int) -> str:
        """Format size in KB to human-readable string."""
        if size_kb <= 0:
            return ""
        if size_kb < 1024:
            return f"{size_kb} KB"
        elif size_kb < 1024 * 1024:
            return f"{size_kb / 1024:.1f} MB"
        else:
            return f"{size_kb / (1024 * 1024):.2f} GB"

    def _measure_directory_size_kb(self, path: str, deadline: float = float("inf")) -> Tuple[int, bool]:
        """Return how much a folder holds, and whether that's all of it."""
        total = 0
        files_seen = 0
        whole = True
        deadline = min(deadline, monotonic() + DIRECTORY_SIZE_MAX_SECONDS)
        pending = [path] if os.path.isdir(path) else []
        while pending:
            try:
                with os.scandir(pending.pop()) as entries:
                    for entry in entries:
                        if self._cancelled or files_seen >= DIRECTORY_SIZE_MAX_FILES or monotonic() >= deadline:
                            return total // 1024, False
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                pending.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                files_seen += 1
                                total += entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            whole = False
            except OSError:
                whole = False
        return total // 1024, whole

    @staticmethod
    def _is_folder_path(path: str, root_too: bool = False) -> bool:
        """Return True for a full path to a folder below the root of a drive or share.

        Python 3.11 and 3.12 call "\\Vendor" absolute, but it means a folder on
        whichever drive is current.
        """
        drive, rest = os.path.splitdrive(os.path.normpath(path)) if path else ("", "")
        return bool(drive) and rest.startswith("\\") and (root_too or rest != "\\")

    def _apply_measured_sizes(self):
        """Measure each folder once, a few at a time, for as long as the whole step may take."""
        folders: Dict[str, List[Application]] = {}
        for app in self.applications:
            if self._is_folder_path(app.install_location):
                key = os.path.normcase(os.path.normpath(app.install_location))
                folders.setdefault(key, []).append(app)

        deadline = monotonic() + DIRECTORY_SIZE_BUDGET_SECONDS
        waiting, measured = queue.SimpleQueue(), queue.SimpleQueue()
        for apps in folders.values():
            waiting.put(apps)

        def measure():
            while not self._cancelled and monotonic() < deadline:
                try:
                    apps = waiting.get_nowait()
                except queue.Empty:
                    return
                measured.put((apps, *self._measure_directory_size_kb(apps[0].install_location, deadline)))

        # A folder on a network share that stopped answering can hold its thread
        # for longer than the scan may wait, so nothing here waits for a thread.
        for _ in range(DIRECTORY_SIZE_WORKERS):
            threading.Thread(target=measure, daemon=True).start()

        left, partly = len(folders), 0
        while left and not self._cancelled and monotonic() < deadline:
            try:
                apps, size_kb, whole = measured.get(timeout=0.1)
            except queue.Empty:
                continue
            left -= 1
            partly += not whole
            self._update_progress(1 - left / len(folders))
            size = self._format_size(size_kb)
            for app in apps:
                app.measured_size = f"More than {size}" if size and not whole else size

        if partly:
            self._note_coverage(
                f"{partly} of {len(folders)} folders weren't counted in full, so their sizes say \"More than\""
            )
        if left and not self._cancelled:
            self._log_warning(
                f"Measuring folders stopped after {DIRECTORY_SIZE_BUDGET_SECONDS:g} seconds, "
                f"so {left} of {len(folders)} weren't measured."
            )

    def scan_startup_items(self) -> List[Application]:
        """Scan auto-start entries from registry Run keys and Startup folders."""
        apps: List[Application] = []

        machine, user = winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER
        windows = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
        windows32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion"
        # Windows keeps no on/off switch for what runs only once.
        run_keys = [
            (machine, rf"{windows}\Run", "HKLM Run", "Run"),
            (machine, rf"{windows}\RunOnce", "HKLM RunOnce", ""),
            (machine, rf"{windows32}\Run", "HKLM32 Run", "Run32"),
            (machine, rf"{windows32}\RunOnce", "HKLM32 RunOnce", ""),
            (user, rf"{windows}\Run", "HKCU Run", "Run"),
            (user, rf"{windows}\RunOnce", "HKCU RunOnce", ""),
        ]

        for hive, path, source_label, switches in run_keys:
            values = self._registry_values(hive, path)
            states = self._startup_states(hive, switches, values)
            for name, value in values.items():
                apps.append(Application(
                    name=name or "(Default)",
                    entry_path=self._registry_key_name(hive, path, name or "(Default)"),
                    uninstall_command=str(value),
                    source=source_label,
                    app_type="Startup",
                    state=states[name],
                ))

        startup_folders = []
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            startup_folders.append((user, os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup")))
        allusers = os.environ.get("PROGRAMDATA", "")
        if allusers:
            startup_folders.append(
                (machine, os.path.join(allusers, r"Microsoft\Windows\Start Menu\Programs\Startup"))
            )

        for hive, folder in startup_folders:
            if not os.path.isdir(folder):
                continue
            states = self._startup_states(hive, "StartupFolder", os.listdir(folder))
            for filename, state in states.items():
                if filename.lower().endswith((".lnk", ".bat", ".cmd", ".exe")):
                    apps.append(Application(
                        name=os.path.splitext(filename)[0],
                        entry_path=os.path.join(folder, filename),
                        executable_path=os.path.join(folder, filename),
                        source="Startup Folder",
                        app_type="Startup",
                        state=state,
                    ))

        return apps

    def _registry_values(self, hive, path: str) -> Dict[str, object]:
        """Return a key's values by name, or {} with a warning when the key is there but can't be read."""
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                return dict(winreg.EnumValue(key, i)[:2] for i in range(winreg.QueryInfoKey(key)[1]))
        except FileNotFoundError:
            pass
        except OSError as e:
            self._log_warning(f"Couldn't read the registry key {path}: {e}")
        return {}

    def _startup_states(self, hive, switches: str, names: Iterable[str]) -> Dict[str, str]:
        """Say for each startup entry whether Windows starts it.

        Task Manager and Settings switch an entry off by making the first byte
        of its value under StartupApproved odd (3 or 7). An entry nobody has
        switched yet may have no value there, and it starts.
        """
        values = self._registry_values(
            hive, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{switches}"
        ) if switches else {}
        off = {
            name.casefold() for name, value in values.items()
            if isinstance(value, bytes) and value and value[0] % 2
        }
        return {name: "Disabled" if name.casefold() in off else "Enabled" for name in names}

    def scan_portable_apps(self) -> List[Application]:
        """Scan common portable-app directories for programs that belong to nothing installed."""
        apps: List[Application] = []
        owned, _programs = self._installed_claims()

        candidates = []
        localappdata = os.environ.get("LOCALAPPDATA", "")
        if localappdata:
            candidates.append(os.path.join(localappdata, "Programs"))
        userprofile = os.environ.get("USERPROFILE", "")
        if userprofile:
            candidates.append(os.path.join(userprofile, "Portable"))
            candidates.append(os.path.join(userprofile, "Tools"))
            candidates.append(os.path.join(userprofile, "Apps"))
        portableapps_root = os.path.join(os.environ.get("HOMEDRIVE", "C:"), os.sep, "PortableApps")
        if os.path.isdir(portableapps_root):
            candidates.append(portableapps_root)

        for base_dir in candidates:
            if not os.path.isdir(base_dir):
                continue
            try:
                entries = os.listdir(base_dir)
            except OSError:
                continue
            for entry in entries:
                if self._cancelled:
                    break
                entry_path = os.path.join(base_dir, entry)
                if not os.path.isdir(entry_path):
                    continue
                if self._is_owned(entry_path, owned) or not self._list_executables(entry_path):
                    continue
                apps.append(self._describe_folder(entry_path, source="Portable", app_type="Portable"))

        return apps

    def scan_windows_features(self) -> List[Application]:
        """Scan enabled Windows optional features."""
        apps: List[Application] = []
        try:
            result = self._run_powershell(FEATURES_SCRIPT, timeout=60, label="Windows optional features")
            rows = self._read_rows(result, "Windows optional features")
            if rows and self._active_diagnostic is not None:
                self._active_diagnostic.method = str(rows[0].get("Method") or "")
            features = {
                row["FeatureName"]: str(row.get("Caption") or "").strip() for row in rows if row.get("FeatureName")
            }
            shown = Counter(features.values())
            for name, caption in features.items():
                fields = {"source": "Windows Feature", "app_type": "Windows Feature"}
                apps.append(Application(
                    name=f"{caption} ({name})" if caption and shown[caption] > 1 else caption or name,
                    service_name=name,
                    # Older versions had only this name, and their exports have to compare equal.
                    identity_key=build_application_identity(name=name, **fields),
                    **fields,
                ))
        except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as e:
            self._log_warning(f"Windows features couldn't be listed: {e}")
        return apps

    def scan_drivers(self) -> List[Application]:
        """List the third-party drivers in Windows' driver store."""
        drivers = None
        try:
            # XML has no translated labels, but older versions of Windows can only write text.
            for options in (["/format", "xml"], []):
                result = self._run_command(
                    ["pnputil", "/enum-drivers", *options], timeout=30, label="Driver inventory", warn=not options
                )
                if result.returncode == 0:
                    drivers = read_drivers(result.stdout or "")
                if drivers is not None:
                    break
        except (subprocess.SubprocessError, OSError) as e:
            self._log_warning(f"Drivers couldn't be listed: {e}")
            return []
        if drivers is None:
            if result.returncode == 0:
                self._log_warning("AppList couldn't read what pnputil printed about drivers")
            return []
        if not (result.stdout or "").strip():
            self._log_warning("Driver inventory gave an empty answer")
        return [
            Application(
                name=driver["name"],
                publisher=driver["publisher"],
                version=driver["version"],
                install_date=driver["date"],
                source="Driver",
                app_type="Driver",
            )
            for driver in drivers
        ]

    @staticmethod
    def _has_wsl_distros() -> bool:
        """Tell whether WSL has any distribution registered for this user."""
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Lxss") as key:
                return any(_GUID.fullmatch(winreg.EnumKey(key, i)) for i in range(winreg.QueryInfoKey(key)[0]))
        except OSError:
            return False

    def scan_wsl_distros(self) -> List[Application]:
        """Scan WSL distributions via wsl --list --verbose."""
        apps: List[Application] = []
        try:
            result = self._run_command(
                ["wsl", "--list", "--verbose"],
                timeout=15,
                label="WSL inventory",
                warn=False,
            )
            output = (
                result.stdout
                if isinstance(result.stdout, str)
                else self._decode_command_output(result.stdout)
            )
            if result.returncode != 0 or not output.strip():
                # wsl.exe also calls it an error when there's nothing to list.
                if not self._has_wsl_distros():
                    self._note_coverage("This user has no WSL distributions")
                elif result.returncode != 0:
                    self._log_warning(describe_failure("WSL inventory", result))
                else:
                    self._log_warning("WSL inventory gave an empty answer")
                return apps

            for line in output.splitlines():
                line = line.strip().lstrip("*").strip()
                if not line or line.startswith("NAME") or line.startswith("---"):
                    continue
                parts = line.split()
                if len(parts) < 3:
                    continue
                state = parts[-2] if len(parts) >= 3 else ""
                wsl_ver = parts[-1] if len(parts) >= 3 else ""
                name = " ".join(parts[:-2])
                if not name:
                    continue
                norm = self._normalize_name(name)
                if norm in self.seen_apps:
                    continue
                self.seen_apps.add(norm)
                apps.append(Application(
                    name=name,
                    version=f"WSL {wsl_ver}",
                    source="WSL",
                    app_type="WSL Distro",
                    consistency_status=state,
                ))
        except FileNotFoundError:
            self._note_coverage("WSL isn't on this PC")
        except (subprocess.SubprocessError, OSError) as e:
            self._log_warning(f"WSL distributions couldn't be listed: {e}")
        return apps

    def scan_services(self) -> List[Application]:
        """List Windows services from the registry, and ask Windows which ones run."""
        apps: List[Application] = []
        try:
            states = read_service_states()
        except (AttributeError, OSError) as e:
            states = {}
            self._log_warning(f"Windows didn't say which services are running: {e}")
        unreadable = 0
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_PATH, 0, winreg.KEY_READ) as services:
                for i in range(winreg.QueryInfoKey(services)[0]):
                    if self._cancelled:
                        break
                    try:
                        short = winreg.EnumKey(services, i)
                        with winreg.OpenKey(services, short) as key:
                            kind = self._get_registry_value(key, "Type", "0")
                            kind = int(kind) if kind.isdecimal() else 0
                            # Drivers have a scan of their own. Windows copies some services for
                            # each sign-in, under a new name every time, so list the original.
                            if not kind & SERVICE_PROGRAM or kind & SERVICE_PER_SIGN_IN_COPY:
                                continue
                            name = resolve_text(self._get_registry_value(key, "DisplayName")).strip()
                            command = os.path.expandvars(self._get_registry_value(key, "ImagePath")).strip()
                            start = self._get_registry_value(key, "Start")
                    except OSError:
                        unreadable += 1
                        continue
                    state = states.get(short.casefold(), "")
                    if kind & SERVICE_PER_USER:
                        copies = re.compile(re.escape(short.casefold()) + r"_[0-9a-f]+")
                        found = {value for copy, value in states.items() if copies.fullmatch(copy)}
                        state = min(found, default="")  # "Stopped" sorts after every other state
                    program = _PROGRAM_PATH.search(command)
                    apps.append(Application(
                        name=name or short,
                        service_name=short,
                        executable_path=program[0] if program else command.strip('"'),
                        uninstall_command=f"Set-Service -Name {ps_quote(short)} -StartupType Disabled",
                        source="Service",
                        app_type="Service",
                        architecture=SERVICE_START_MODES.get(start, ""),
                        consistency_status=state,
                    ))
        except OSError as e:
            self._log_warning(f"Service scan failed: {e}")
        if unreadable:
            self._log_warning(f"{unreadable} services couldn't be read from the registry.")
        return apps

    def scan_scheduled_tasks(self) -> List[Application]:
        """Scan enabled scheduled tasks (folded in from SoftwareScannerGUI)."""
        apps: List[Application] = []
        try:
            result = self._run_powershell(
                LIST_OR_FAIL + "@(Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'} | "
                "Select-Object TaskName, TaskPath, State, @{Name='Author';Expression={$_.Author}})",
                timeout=45,
                label="Scheduled tasks",
            )
            for task in self._read_rows(result, "Scheduled tasks"):
                if self._cancelled:
                    break
                task_name = str(task.get("TaskName") or "").strip()
                task_path = str(task.get("TaskPath") or "").strip()
                if not task_name:
                    continue
                # Skip Microsoft's own maintenance tasks — noise for debloat work.
                if task_path.startswith("\\Microsoft\\Windows\\"):
                    continue
                state = task.get("State")
                if state in range(len(TASK_STATES)):
                    state = TASK_STATES[state]
                apps.append(Application(
                    name=task_name,
                    publisher=str(task.get("Author") or "").strip(),
                    entry_path=f"{task_path}{task_name}",
                    uninstall_command=(
                        f"Disable-ScheduledTask -TaskName {ps_quote(task_name)} -TaskPath {ps_quote(task_path)}"
                    ),
                    source="Scheduled Task",
                    app_type="Scheduled Task",
                    consistency_status=str(state or "").strip(),
                ))
        except (FileNotFoundError, subprocess.TimeoutExpired, subprocess.SubprocessError,
                json.JSONDecodeError, OSError) as e:
            self._log_warning(f"Scheduled task scan failed: {e}")
        return apps

    def scan_provisioned_packages(self) -> List[Application]:
        """Scan AppX provisioned packages that reinstall for new users.

        Folded in from SoftwareScannerGUI — this is the key debloat surface
        that AppList's per-user Store scan misses. Requires administrator
        rights; degrades gracefully to an empty list otherwise.
        """
        apps: List[Application] = []
        try:
            result = self._run_powershell(
                LIST_OR_FAIL + "@(Get-AppxProvisionedPackage -Online | "
                "Select-Object DisplayName, PublisherId, Version, PackageName)",
                timeout=60,
                label="Provisioned packages",
            )
            if result.returncode != 0:
                if "elevat" in (result.stderr or "").lower() or "administrator" in (result.stderr or "").lower():
                    self._log_warning("Provisioned package scan needs administrator rights; skipped.")
                return apps
            for pkg in self._read_rows(result, "Provisioned packages"):
                if self._cancelled:
                    break
                display = str(pkg.get("DisplayName") or "").strip()
                package_name = str(pkg.get("PackageName") or "").strip()
                if not display:
                    continue
                if self._is_store_framework(f"{display}_{pkg.get('PublisherId') or ''}"):
                    continue
                norm = self._normalize_name(f"provisioned{display}")
                if norm in self.seen_apps:
                    continue
                self.seen_apps.add(norm)
                apps.append(Application(
                    name=f"[Provisioned] {display}",
                    version=str(pkg.get("Version") or "").strip(),
                    uninstall_command=f'Remove-AppxProvisionedPackage -Online -PackageName "{package_name}"',
                    source="Provisioned Package",
                    architecture="UWP",
                    app_type="Provisioned Package",
                ))
        except (FileNotFoundError, subprocess.TimeoutExpired, subprocess.SubprocessError,
                json.JSONDecodeError, OSError) as e:
            self._log_warning(f"Provisioned package scan failed: {e}")
        return apps

    def _apply_startup_hint(self):
        """Mark startup items named like a program that often slows down signing in."""
        for app in self.applications:
            if app.app_type != "Startup":
                continue
            haystack = self._normalize_name(f"{app.name}{app.uninstall_command}{app.executable_path}")
            app.startup_hint = "Often heavy" if any(h in haystack for h in OFTEN_HEAVY_AT_STARTUP) else ""

    def _apply_pinned_locations(self):
        """Detect Start Menu and Taskbar pinned items and annotate matching apps."""
        pinned_names: Dict[str, str] = {}

        appdata = os.environ.get("APPDATA", "")
        if appdata:
            taskbar_dir = os.path.join(appdata, r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar")
            if os.path.isdir(taskbar_dir):
                try:
                    for f in os.listdir(taskbar_dir):
                        if f.lower().endswith(".lnk"):
                            name = os.path.splitext(f)[0]
                            norm = self._normalize_name(name)
                            pinned_names[norm] = pinned_names.get(norm, "") + "Taskbar"
                except OSError:
                    pass

            start_pins_dir = os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs")
            if os.path.isdir(start_pins_dir):
                try:
                    for f in os.listdir(start_pins_dir):
                        if f.lower().endswith(".lnk"):
                            name = os.path.splitext(f)[0]
                            norm = self._normalize_name(name)
                            existing = pinned_names.get(norm, "")
                            if "Start" not in existing:
                                pinned_names[norm] = (existing + ", Start Menu").lstrip(", ") if existing else "Start Menu"
                except OSError:
                    pass

        if not pinned_names:
            return

        for app in self.applications:
            norm = self._normalize_name(app.name)
            if norm in pinned_names and not app.pin_status:
                app.pin_status = pinned_names[norm]

    def _apply_bloatware_flags(self):
        for app in self.applications:
            if app.app_type not in BLOATWARE_TYPES:
                continue
            publisher_lower = app.publisher.lower().strip()
            name_lower = app.name.lower()
            if publisher_lower in OEM_BLOATWARE_PUBLISHERS:
                app.bloatware = "OEM Bloatware"
            elif any(p in name_lower for p in OEM_BLOATWARE_NAME_PATTERNS):
                app.bloatware = "Suspected Bloatware"

    def _parse_install_date(self, date_str: str) -> str:
        """Parse install date from various formats."""
        if not date_str:
            return ""
        try:
            if len(date_str) == 8 and date_str.isdigit():
                return f"{date_str[:4]}-{date_str[4:6]}-{date_str[6:]}"
            return date_str
        except (TypeError, ValueError):
            return date_str

    def _filetime_to_string(self, filetime: int) -> str:
        """Convert a Windows FILETIME integer to AppList's timestamp string."""
        if filetime <= 0:
            return ""
        try:
            dt = FILETIME_EPOCH + timedelta(microseconds=filetime / 10)
        except (OverflowError, ValueError):
            return ""

        now = datetime.now()
        if dt.year < 1990 or dt > now + timedelta(days=2):
            return ""
        return dt.strftime("%Y-%m-%d %H:%M:%S")

    def _parse_datetime_string(self, value: str) -> str:
        """Normalize parser timestamps to AppList's timestamp string."""
        if not value:
            return ""
        cleaned = str(value).strip().replace("T", " ").replace("Z", "")
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(cleaned[:26], fmt).strftime("%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue
        return ""

    def _timestamp_key(self, value: str) -> datetime:
        parsed = self._parse_datetime_string(value)
        if not parsed:
            return FILETIME_EPOCH
        return datetime.strptime(parsed, "%Y-%m-%d %H:%M:%S")

    def _newer_timestamp(self, current: str, candidate: str) -> str:
        candidate = self._parse_datetime_string(candidate)
        if not candidate:
            return current
        if not current:
            return candidate
        return candidate if self._timestamp_key(candidate) > self._timestamp_key(current) else current

    @staticmethod
    def _local_time(utc: str) -> str:
        """Turn the UTC time Windows records into the time on this PC's clock."""
        try:
            moment = datetime.strptime(utc, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            return moment.astimezone().strftime("%Y-%m-%d %H:%M:%S")
        except (OSError, OverflowError, ValueError):
            return ""

    def _extract_userassist_timestamp(self, payload: bytes) -> str:
        """Read the last-run time, in UTC, from the 72-byte values that have one."""
        if not isinstance(payload, (bytes, bytearray)) or len(payload) != 72:
            return ""
        return self._filetime_to_string(struct.unpack_from("<Q", payload, 60)[0])

    def _candidate_keys(self, value: str) -> set:
        """Return normalized matching keys for an app name, path, executable, or ID."""
        if not value:
            return set()

        raw = os.path.expandvars(str(value).strip().strip('"').strip("'"))
        if not raw:
            return set()

        cleaned = re.sub(r"^\[(?:Folder|Store)\]\s*", "", raw, flags=re.IGNORECASE)
        normalized_path = cleaned.replace("/", "\\")
        pieces = {raw, cleaned}

        for token in re.split(r"[!|]", cleaned):
            if token.strip():
                pieces.add(token.strip())

        basename = os.path.basename(normalized_path.rstrip("\\"))
        if basename:
            pieces.add(basename)
            stem, _ = os.path.splitext(basename)
            if stem:
                pieces.add(stem)

        if "." in cleaned and "\\" not in cleaned:
            pieces.add(cleaned.split(".")[-1])

        return {self._normalize_name(piece) for piece in pieces if self._normalize_name(piece)}

    @staticmethod
    def _program_path(path: str) -> str:
        """Return a full path in the one spelling that paths are compared in, or ''."""
        path = os.path.expandvars(path.strip().strip('"'))
        # Old installers record short names such as C:\\PROGRA~1.
        path = os.path.realpath(path) if "~" in path and os.path.isabs(path) else path
        drive, rest = os.path.splitdrive(os.path.normpath(path))
        return os.path.normcase(drive + rest) if drive and rest.startswith("\\") else ""

    def _record_last_used(self, mapping: Dict[str, str], key: str, utc: str):
        """Keep the newest time a program was started, on this PC's clock."""
        newest = self._newer_timestamp(mapping.get(key, ""), self._local_time(utc))
        if key and newest:
            mapping[key] = newest

    def _build_userassist_last_used_map(self) -> Dict[str, str]:
        """Return when Explorer last started each program, by its full path or Store app ID."""
        last_used: Dict[str, str] = {}
        folders: Dict[str, str] = {}
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, USERASSIST_ROOT, 0, winreg.KEY_READ) as root:
                guid_count = winreg.QueryInfoKey(root)[0]
                for guid_index in range(guid_count):
                    if self._cancelled:
                        break
                    guid_name = winreg.EnumKey(root, guid_index)
                    try:
                        with winreg.OpenKey(root, f"{guid_name}\\Count", 0, winreg.KEY_READ) as count_key:
                            value_count = winreg.QueryInfoKey(count_key)[1]
                            for value_index in range(value_count):
                                try:
                                    raw_name, payload, _ = winreg.EnumValue(count_key, value_index)
                                except OSError:
                                    continue
                                name = codecs.decode(raw_name, "rot_13")
                                folder, _, rest = name.partition("\\")
                                if folder.startswith("{") and rest:
                                    # Windows writes its own folders as IDs.
                                    if folder not in folders:
                                        folders[folder] = known_folder(folder)
                                    name = f"{folders[folder]}\\{rest}"
                                key = name.casefold() if _STORE_APP_ID.fullmatch(name) else self._program_path(name)
                                if "!" in key or key.endswith(".exe"):
                                    self._record_last_used(last_used, key, self._extract_userassist_timestamp(payload))
                    except (FileNotFoundError, OSError, PermissionError):
                        continue
        except (FileNotFoundError, OSError, PermissionError, AttributeError) as e:
            self._log_warning(f"UserAssist last-used data could not be scanned: {e}")
        return last_used

    def _build_prefetch_last_used_map(self) -> Dict[str, str]:
        """Return when Windows last started each program, by its file name."""
        last_used: Dict[str, str] = {}
        if Prefetch is None:
            self._log_warning("Prefetch parser is not installed; last-used Prefetch data skipped.")
            return last_used

        prefetch_dir = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Prefetch")
        try:
            pf_files = [os.path.join(prefetch_dir, name) for name in os.listdir(prefetch_dir) if name.lower().endswith(".pf")]
        except PermissionError:
            self._log_warning(
                "Prefetch data needs administrator rights, so last-used dates come from UserAssist alone. "
                "UserAssist only knows programs started from the desktop, taskbar or Start menu."
            )
            return last_used
        except OSError as e:
            self._log_warning(f"Prefetch last-used data could not be scanned: {e}")
            return last_used

        failed = 0
        for pf_path in pf_files:
            if self._cancelled:
                break
            try:
                parsed = Prefetch(pf_path)
                executable_name = str(getattr(parsed, "executableName", "") or "")
                for timestamp in getattr(parsed, "timestamps", []) or []:
                    self._record_last_used(
                        last_used,
                        executable_name.casefold()[:_PREFETCH_NAME_LENGTH],
                        self._parse_datetime_string(str(timestamp)),
                    )
            except (OSError, PermissionError, struct.error, UnicodeDecodeError, ValueError, IndexError):
                failed += 1

        if failed:
            self._log_warning(f"{failed} Prefetch files could not be parsed.")
        return last_used

    def _launch_owners(self) -> Dict[str, List[Application]]:
        """Return which rows each program file, folder and Store family belongs to."""
        environ = os.environ.get
        shared = {self._program_path(path) for path in (
            environ("ProgramFiles", ""), environ("ProgramFiles(x86)", ""), environ("CommonProgramFiles", ""),
            environ("CommonProgramFiles(x86)", ""), environ("ProgramData", ""), environ("SystemRoot", ""), system_path(),
            environ("USERPROFILE", ""), environ("APPDATA", ""), environ("LOCALAPPDATA", ""),
            os.path.join(environ("LOCALAPPDATA", ""), "Programs"),
        )}
        icons = {
            self._registry_key_name(hive, path, name): self._get_registry_value(subkey, "DisplayIcon")
            for hive, path, _source, name, subkey in self._uninstall_entries()
        }
        owners: Dict[str, List[Application]] = {}
        for app in self.applications:
            if app.app_type in NOT_A_PACKAGE:
                continue
            folder = self._program_path(app.install_location)
            icon = re.sub(r",\s*-?\d+\s*$", "", icons.get(app.uninstall_registry_key, ""))
            files = {self._program_path(path) for path in (app.install_location, app.executable_path, icon)}
            files = {path for path in files if path.endswith(".exe")}
            keys = files | {f"{app.package_family.casefold()}!"}
            if folder not in shared and self._is_folder_path(folder):
                keys.add(folder)
                # Every Adobe program registers Adobe's folder, and sits in a folder of its own name there.
                named = os.path.join(folder, app.name)
                if app.name == os.path.basename(app.name) and os.path.isdir(named):
                    keys.add(self._program_path(named))
            for key in keys - {"", "!"}:
                owners.setdefault(key, []).append(app)
        return owners

    def _apply_last_used_dates(self):
        """Date each program from the launches Windows recorded.

        A launch only counts when it can belong to a single row. A guess would
        make a program look used because something else was.
        """
        if not self.applications:
            return

        userassist_map = self._build_userassist_last_used_map()
        self._update_progress(1 / 3)
        prefetch_map = self._build_prefetch_last_used_map()
        self._update_progress(2 / 3)
        if not userassist_map and not prefetch_map:
            return

        owners = self._launch_owners()
        # A folder that holds other rows can be a maker's folder, so only the programs directly in it count.
        crowded = set()
        for place, rows in owners.items():
            outer = os.path.dirname(place)
            while outer not in ("", os.path.dirname(outer)):
                if any(row not in owners.get(outer, rows) for row in rows):
                    crowded.add(outer)
                outer = os.path.dirname(outer)

        def find_row(key: str) -> Optional[Application]:
            if os.path.basename(key).startswith(_SETUP_PROGRAMS):
                return None
            place = key.partition("!")[0] + "!" if _STORE_APP_ID.fullmatch(key) else key
            while place not in owners and os.path.dirname(place) not in ("", place):
                place = os.path.dirname(place)
            rows = owners.get(place, [])
            if len(rows) != 1 or (place in crowded and os.path.dirname(key) != place):
                return None
            return rows[0]

        def record(row: Optional[Application], timestamp: str, source: str):
            if row and self._newer_timestamp(row.last_used_date, timestamp) != row.last_used_date:
                row.last_used_date, row.last_used_source = timestamp, source

        for key, timestamp in userassist_map.items():
            record(find_row(key), timestamp, "UserAssist")

        # Prefetch only has file names, so a name counts when every program that has it belongs to one row.
        named_rows: Dict[str, List[Optional[Application]]] = {}
        for place in owners if prefetch_map else ():
            for path in [place] if place.endswith(".exe") else self._list_executables(place):
                name = os.path.basename(path).casefold()[:_PREFETCH_NAME_LENGTH]
                named_rows.setdefault(name, []).append(find_row(os.path.normcase(path)))
        for name, timestamp in prefetch_map.items():
            rows = named_rows.get(name, [None])
            if all(row is rows[0] for row in rows):
                record(rows[0], timestamp, "Prefetch")

    def _hash_cache_path(self) -> Path:
        appdata = os.environ.get("APPDATA")
        base_dir = Path(appdata) / "AppList" if appdata else Path.home() / ".applist"
        return base_dir / HASH_CACHE_FILENAME

    def _load_hash_cache(self) -> Dict[str, Dict[str, object]]:
        cache_path = self._hash_cache_path()
        try:
            if not cache_path.is_file():
                return {}
            with open(cache_path, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError, TypeError) as e:
            self._log_warning(f"Hash cache could not be read: {e}")
            return {}

    def _save_hash_cache(self, cache: Dict[str, Dict[str, object]]):
        cache_path = self._hash_cache_path()
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(cache, f, indent=2, sort_keys=True)
        except OSError as e:
            self._log_warning(f"Hash cache could not be saved: {e}")

    def _hash_file_sha256(self, filepath: str) -> str:
        digest = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                if self._cancelled:
                    return ""
                digest.update(chunk)
        return digest.hexdigest()

    def _get_cached_sha256(self, filepath: str, cache: Dict[str, Dict[str, object]]) -> tuple:
        try:
            resolved = str(Path(filepath).resolve())
            stat = os.stat(resolved)
        except OSError:
            return "", False

        cached = cache.get(resolved)
        if (
            isinstance(cached, dict)
            and cached.get("size") == stat.st_size
            and cached.get("mtime") == stat.st_mtime
            and isinstance(cached.get("sha256"), str)
        ):
            return str(cached["sha256"]), False

        try:
            sha256_hash = self._hash_file_sha256(resolved)
        except OSError as e:
            self._log_warning(f"Could not hash {resolved}: {e}")
            return "", False
        if not sha256_hash:
            return "", False

        cache[resolved] = {
            "sha256": sha256_hash,
            "size": stat.st_size,
            "mtime": stat.st_mtime,
            "cached_at": datetime.now().isoformat(timespec="seconds"),
        }
        return sha256_hash, True

    def _list_executables(self, location: str) -> List[str]:
        if not location:
            return []
        expanded = os.path.expandvars(location.strip().strip('"'))
        if os.path.isfile(expanded) and expanded.lower().endswith(".exe"):
            return [expanded]
        if not os.path.isdir(expanded):
            return []

        def is_program(entry) -> bool:
            # Uninstallers and bundled runtimes say nothing about the program beside them.
            name = entry.name.lower()
            return name.endswith(".exe") and not name.startswith(_SETUP_PROGRAMS) and entry.is_file()

        executables: List[str] = []
        child_dirs: List[str] = []
        try:
            with os.scandir(expanded) as entries:
                for entry in entries:
                    try:
                        if is_program(entry):
                            executables.append(entry.path)
                        elif entry.is_dir():
                            child_dirs.append(entry.path)
                    except OSError:
                        continue
        except (OSError, PermissionError):
            return []

        if executables:
            return executables

        for child_dir in child_dirs[:20]:
            try:
                with os.scandir(child_dir) as entries:
                    for entry in entries:
                        if is_program(entry):
                            executables.append(entry.path)
            except (OSError, PermissionError):
                continue
        return executables

    def _score_executable_candidate(self, app: Application, executable_path: str) -> float:
        name = os.path.basename(executable_path)
        stem, _ = os.path.splitext(name)
        stem_key = self._normalize_name(stem)
        app_keys = self._candidate_keys(app.name)
        score = 0.0

        if stem_key in app_keys:
            score += 100
        elif any(stem_key and (stem_key in key or key in stem_key) for key in app_keys):
            score += 55

        lowered = name.lower()
        if any(part in lowered for part in HASH_SKIP_EXECUTABLE_PARTS):
            score -= 35
        else:
            score += 15

        try:
            score += min(os.path.getsize(executable_path) / (1024 * 1024), 25)
        except OSError:
            pass
        return score

    def _find_primary_executable(self, app: Application) -> str:
        candidates = []
        if app.executable_path:
            candidates.extend(self._list_executables(app.executable_path))
        candidates.extend(self._list_executables(app.install_location))
        if not candidates:
            return ""

        def rank(path: str):
            try:
                size = os.path.getsize(path)
            except OSError:
                size = 0
            return self._score_executable_candidate(app, path), size, path  # never a tie

        return max(candidates, key=rank)

    def _apply_virustotal_hashes(self):
        """Hash primary executables and attach VirusTotal report URLs."""
        if not self.applications:
            return


        cache = self._load_hash_cache()
        cache_changed = False
        failures = 0
        total = len(self.applications)

        for index, app in enumerate(self.applications):
            if self._cancelled:
                break
            executable_path = self._find_primary_executable(app)
            if not executable_path:
                continue

            sha256_hash, changed = self._get_cached_sha256(executable_path, cache)
            if self._cancelled:
                break
            if not sha256_hash:
                failures += 1
                continue

            cache_changed = cache_changed or changed
            app.executable_path = executable_path
            app.sha256_hash = sha256_hash
            app.virustotal_url = f"https://www.virustotal.com/gui/file/{sha256_hash}"

            if index % 10 == 0:
                self._update_progress(index / total)

        if cache_changed:
            self._save_hash_cache(cache)
        if failures:
            self._log_warning(f"{failures} executable hashes could not be calculated.")

    def _apply_package_manager_consistency(self):
        """Flag package-manager rows that have no matching local app evidence."""
        evidence_keys = set()
        for app in self.applications:
            if app.app_type in {"Chocolatey", "Scoop", "Python Package"}:
                continue
            for value in (app.name, app.install_location, app.executable_path, app.winget_id):
                evidence_keys.update(self._candidate_keys(value))

        for app in self.applications:
            if app.app_type not in {"Chocolatey", "Scoop"}:
                continue
            app.consistency_status = ""
            if app.install_location and os.path.exists(app.install_location):
                continue
            if app.executable_path and os.path.exists(app.executable_path):
                continue
            candidate_keys = set()
            for value in (app.name, app.install_location, app.executable_path, app.winget_id):
                candidate_keys.update(self._candidate_keys(value))
            if candidate_keys and candidate_keys.intersection(evidence_keys):
                continue
            app.consistency_status = "No registry, Store, Program Files, or executable evidence"

    def _get_registry_value(self, key, value_name: str, default: str = "") -> str:
        """Safely get a registry value."""
        try:
            value, _ = winreg.QueryValueEx(key, value_name)
            return str(value) if value else default
        except (FileNotFoundError, OSError):
            return default

    @staticmethod
    def _registry_key_name(hive, path: str, subkey_name: str) -> str:
        hive_name = "HKEY_LOCAL_MACHINE" if hive == winreg.HKEY_LOCAL_MACHINE else "HKEY_CURRENT_USER"
        return f"{hive_name}\\{path}\\{subkey_name}"

    def _uninstall_command(self, subkey) -> str:
        """Return a program's uninstall command, or '' when Windows hides its Uninstall button."""
        if self._get_registry_value(subkey, "NoRemove") == "1":
            return ""
        return self._get_registry_value(subkey, "UninstallString")

    def _read_upgrade_codes(self) -> Dict[str, str]:
        """Return the upgrade code for each MSI product code on this PC."""
        codes: Dict[str, str] = {}
        machine = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UpgradeCodes"
        for hive, path, view in (
            (winreg.HKEY_LOCAL_MACHINE, machine, winreg.KEY_WOW64_64KEY),
            (winreg.HKEY_LOCAL_MACHINE, machine, winreg.KEY_WOW64_32KEY),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Installer\UpgradeCodes", 0),
        ):
            access = winreg.KEY_READ | view
            try:
                with winreg.OpenKey(hive, path, 0, access) as key:
                    for i in range(winreg.QueryInfoKey(key)[0]):
                        upgrade_code = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, upgrade_code, 0, access) as products:
                            for j in range(winreg.QueryInfoKey(products)[1]):
                                product_code = unpack_guid(winreg.EnumValue(products, j)[0])
                                codes.setdefault(product_code, unpack_guid(upgrade_code))
            except OSError:
                continue  # Not every PC has all three.
        codes.pop("", None)
        return codes

    def scan_registry(self) -> List[Application]:
        """Scan Windows Registry for installed applications."""
        named: Dict[Tuple[str, bool], List[Application]] = {}
        upgrade_codes = self._read_upgrade_codes()

        for hive, path, source_name, subkey_name, subkey in self._uninstall_entries():
            self._update_progress(REGISTRY_PATHS.index((hive, path, source_name)) / len(REGISTRY_PATHS))

            # An update names the program it belongs to.
            if any(self._get_registry_value(subkey, value) for value in ("ParentKeyName", "ParentDisplayName")):
                continue

            # Get size
            size_kb = 0
            try:
                size_kb = int(self._get_registry_value(subkey, "EstimatedSize", "0"))
            except ValueError:
                pass

            arch = "64-bit" if "WOW6432Node" not in path else "32-bit"
            app = Application(
                name=self._get_registry_value(subkey, "DisplayName"),
                publisher=self._get_registry_value(subkey, "Publisher"),
                version=self._get_registry_value(subkey, "DisplayVersion"),
                install_date=self._parse_install_date(self._get_registry_value(subkey, "InstallDate")),
                # A few installers record their folder in quotes.
                install_location=self._get_registry_value(subkey, "InstallLocation").strip().strip('"'),
                uninstall_registry_key=self._registry_key_name(hive, path, subkey_name),
                uninstall_command=self._uninstall_command(subkey),
                upgrade_code=upgrade_codes.get(subkey_name.upper(), ""),
                estimated_size=self._format_size(size_kb),
                source=source_name,
                architecture="User" if source_name == "HKCU" else arch,
                app_type="Desktop",
            )
            # The same version can be installed twice, for two people or as 32-bit and 64-bit.
            # A second entry that adds nothing to the first is one program registered twice.
            same_name = named.setdefault((self._normalize_name(app.name), source_name == "HKCU"), [])
            if not any(self._adds_nothing(app, other) for other in same_name):
                same_name[:] = [other for other in same_name if not self._adds_nothing(other, app)] + [app]

        return [app for same_name in named.values() for app in same_name]

    @staticmethod
    def _adds_nothing(app: Application, other: Application) -> bool:
        """Return True when an entry has no version, command or folder that the other one lacks."""
        return all(
            getattr(app, field).casefold() in {"", getattr(other, field).casefold()}
            for field in ("version", "uninstall_command", "install_location")
        )

    def _uninstall_entries(self):
        """Yield every program Windows lists, as (hive, path, source, key name, open key)."""
        for hive, path, source_name in REGISTRY_PATHS:
            if self._cancelled:
                break
            access = winreg.KEY_READ
            if "WOW6432Node" not in path and hive == winreg.HKEY_LOCAL_MACHINE:
                access |= winreg.KEY_WOW64_64KEY
            try:
                with winreg.OpenKey(hive, path, 0, access) as key:
                    for i in range(winreg.QueryInfoKey(key)[0]):
                        if self._cancelled:
                            break
                        try:
                            subkey_name = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, subkey_name, 0, access) as subkey:
                                # Windows hides system components from its own list too.
                                if self._get_registry_value(subkey, "DisplayName") \
                                        and self._get_registry_value(subkey, "SystemComponent") != "1":
                                    yield hive, path, source_name, subkey_name, subkey
                        except OSError:
                            continue
            except OSError as e:
                self._log_warning(f"Registry source {source_name} could not be scanned: {e}")

    def _installed_claims(self) -> Tuple[List[str], set]:
        """Return the paths that already belong to a program, and each program's name and version.

        The registry is read here, so this holds when only a folder scan runs.
        """
        paths, programs = [], set()
        for *_, subkey in self._uninstall_entries():
            name = self._get_registry_value(subkey, "DisplayName")
            version = self._get_registry_value(subkey, "DisplayVersion")
            programs |= {self._program_key(name, ""), self._program_key(name, version)}
            # An icon may end in ",0", which still puts it inside its folder.
            paths += [self._get_registry_value(subkey, value) for value in ("InstallLocation", "DisplayIcon")]
            command = os.path.expandvars(self._get_registry_value(subkey, "UninstallString"))
            paths += _PROGRAM_PATH.findall(command)
        owners = set().union(*(
            ROW_SOURCES[source]
            for source in ("registry", "store", "chocolatey", "scoop", "program_files", "portable")
        ))
        for app in self.applications:
            if app.source in owners:
                paths += [app.install_location, app.executable_path]

        owned = []
        for path in paths:
            path = os.path.expandvars(path.strip().strip('"'))
            if not os.path.isabs(path):
                continue
            # Old installers record short names such as C:\\PROGRA~1.
            path = os.path.realpath(path) if "~" in path else path
            owned.append(os.path.normcase(os.path.normpath(path)))
        return owned, programs

    @staticmethod
    def _plain_version(version: str) -> str:
        """Return the number in a program file's version, which may read '1, 2, 0, 1' or '1.2+build'."""
        return re.split(r"[\s+]", re.sub(r"\s*,\s*", ".", version.strip()))[0]

    def _program_key(self, name: str, version: str) -> Tuple[str, str]:
        return self._normalize_name(name), re.sub(r"(?<=\d)(\.0)+$", "", self._plain_version(version))

    @staticmethod
    def _is_owned(folder: str, owned: List[str]) -> bool:
        folder = os.path.normcase(os.path.normpath(folder))
        return any(path == folder or path.startswith(folder + os.sep) for path in owned)

    def _describe_folder(self, folder: str, **fields) -> Application:
        """Return a row for a folder no installed program owns, named after its main program."""
        app = Application(name=os.path.basename(folder), install_location=folder, **fields)
        app.executable_path = self._find_primary_executable(app)
        if app.executable_path:
            info = read_version_info(app.executable_path)
            product = info.get("ProductName") or info.get("FileDescription", "")
            # Windows' own programs all give Windows as their product.
            if product and not re.search(r"Windows.*Operating System", product):
                app.name = product
            app.version = self._plain_version(info.get("ProductVersion") or info.get("FileVersion", ""))
            app.publisher = info.get("CompanyName", "")
        return app

    def _is_store_framework(self, family: str) -> bool:
        """Return True for shared libraries that come along with the apps that need them."""
        known = self._store_frameworks.get(family.casefold())
        if known is not None:
            return known
        # The Store scan failed or never saw this package, which leaves only its name to go by.
        return any(part in family.lower() for part in (".net", "vclibs", "framework", "microsoft.ui"))

    def scan_store_apps(self) -> List[Application]:
        """Scan Microsoft Store and other packaged applications."""
        apps = []

        try:
            result = self._run_powershell(STORE_SCRIPT, timeout=60, label="Microsoft Store")
            packages = [package for package in self._read_rows(result, "Microsoft Store") if package.get("Name")]
            for package in packages:
                family = package.get("PackageFamilyName") or appx_family_name(package.get("PackageFullName") or "")
                package["PackageFamilyName"] = family
                self._store_frameworks[family.casefold()] = bool(package.get("IsFramework"))
            packages = [
                package for package in packages if not package.get("IsFramework") and not package.get("IsResourcePackage")
            ]
            if packages and not any(package.get("DisplayName") for package in packages):
                self._log_warning(
                    "Windows didn't say what Microsoft Store apps are called, so their names come from their packages"
                )

            # Several parts of Windows have one name on screen between them.
            shown = Counter(package.get("DisplayName") for package in packages)
            rows: Dict[Tuple[str, str], Application] = {}
            for index, package in enumerate(packages):
                if self._cancelled:
                    break
                self._update_progress(index / len(packages))

                name = package["Name"]
                display_name = package.get("DisplayName") or re.sub(
                    r"([a-z])([A-Z])", r"\1 \2", name.rpartition(".")[2] or name
                )
                self.seen_apps.add(self._normalize_name(display_name))
                if shown[package.get("DisplayName")] > 1 and package.get("DisplayName"):
                    display_name = f"{display_name} ({name})"
                company = re.search(r"CN=([^,]+)", package.get("Publisher") or "")
                kind = package.get("SignatureKind") or ""
                architecture = package.get("Architecture") or ""
                app = Application(
                    name=f"[Store] {display_name}",
                    publisher=package.get("PublisherDisplayName") or (
                        company.group(1) if company else package.get("Publisher") or ""
                    ),
                    version=package.get("Version") or "",
                    install_location=package.get("InstallLocation") or "",
                    # Windows refuses to remove the packages it's made of.
                    uninstall_command="" if kind == "System" else (
                        f"Remove-AppxPackage {package.get('PackageFullName') or ''}"
                    ),
                    source="Microsoft Store",
                    architecture=STORE_ARCHITECTURES.get(architecture.lower(), architecture),
                    app_type="Store App",
                    package_family=package["PackageFamilyName"],
                    signature_kind=kind,
                )
                rows.setdefault((app.package_family or name, app.architecture), app)
            apps.extend(rows.values())

        except (FileNotFoundError, subprocess.TimeoutExpired, subprocess.SubprocessError,
                json.JSONDecodeError, OSError, TypeError) as e:
            self._log_warning(f"Microsoft Store scan failed: {e}")

        return apps

    def scan_program_files(self) -> List[Application]:
        """List Program Files folders that hold a program but belong to nothing installed."""
        apps = []
        owned, programs = self._installed_claims()

        program_dirs = [
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs"),
        ]

        total_dirs = len(program_dirs)

        for dir_idx, program_dir in enumerate(dict.fromkeys(program_dirs)):
            if self._cancelled:
                break
            if not os.path.exists(program_dir):
                continue

            try:
                subdirs = os.listdir(program_dir)
                for sub_idx, subdir in enumerate(subdirs):
                    if self._cancelled:
                        break

                    self._update_progress((dir_idx + sub_idx / len(subdirs)) / total_dirs)

                    full_path = os.path.join(program_dir, subdir)
                    if not os.path.isdir(full_path):
                        continue

                    # Skip common system/framework folders
                    skip_folders = [
                        "common files", "windows", "microsoft", "internet explorer",
                        "windowsapps", "modifiablewindowsapps", "reference assemblies"
                    ]
                    if subdir.lower() in skip_folders:
                        continue

                    if self._normalize_name(subdir) in self.seen_apps or self._is_owned(full_path, owned):
                        continue

                    # Check if folder contains executables
                    try:
                        if not any(item.lower().endswith(".exe") for item in os.listdir(full_path)):
                            continue
                    except PermissionError:
                        continue

                    # Determine architecture from path
                    arch = "32-bit" if "x86" in program_dir.lower() else "64-bit"

                    app = self._describe_folder(
                        full_path,
                        source="Program Files Scan",
                        architecture=arch,
                        app_type="Desktop (Unregistered)",
                    )
                    # Many MSI packages register no folder at all, only a name and a version.
                    if not {self._program_key(name, app.version) for name in (subdir, app.name)} & programs:
                        apps.append(app)

            except (PermissionError, OSError):
                continue

        return apps

    def _read_chocolatey_keys(self, package: str) -> List[str]:
        """Return the uninstall keys a package's installer made, which Chocolatey writes down."""
        import xml.etree.ElementTree as ET

        root = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "chocolatey", ".chocolatey")
        folder = re.compile(re.escape(package) + r"\.\d+(\.\d+)*([-+].*)?", re.IGNORECASE)
        try:
            snapshots = [os.path.join(root, name, ".registry") for name in os.listdir(root) if folder.fullmatch(name)]
        except OSError:
            return []
        keys = []
        for snapshot in filter(os.path.isfile, snapshots):
            try:
                recorded = ET.parse(snapshot).getroot().iter("key")
            except (OSError, ET.ParseError) as e:
                self._log_warning(f"Could not read what the Chocolatey package {package} installed: {e}")
                continue
            for key in recorded:
                path = key.findtext("KeyPath") or ""
                source = "HKCU" if path.upper().startswith("HKEY_CURRENT_USER\\") else (
                    "HKLM32" if key.findtext("RegistryView") == "Registry32" else "HKLM64"
                )
                # .NET leaves WOW6432Node out of the path, so only the view tells.
                keys += [
                    self._registry_key_name(hive, base, path.rpartition("\\")[2])
                    for hive, base, name in REGISTRY_PATHS if name == source
                ]
        return keys

    def scan_chocolatey(self) -> List[Application]:
        """Scan Chocolatey installed packages from %PROGRAMDATA%\\chocolatey\\lib\\."""
        apps: List[Application] = []
        choco_lib = os.path.join(
            os.environ.get("ProgramData", r"C:\ProgramData"), "chocolatey", "lib"
        )
        if not os.path.isdir(choco_lib):
            self._note_coverage("Chocolatey isn't on this PC")
            return apps

        try:
            pkg_dirs = [d for d in os.listdir(choco_lib) if os.path.isdir(os.path.join(choco_lib, d))]
        except OSError as e:
            self._log_warning(f"Chocolatey package directory could not be listed: {e}")
            return apps

        for pkg_dir in pkg_dirs:
            if self._cancelled:
                break
            norm = self._normalize_name(pkg_dir)
            if norm in self.seen_apps:
                continue

            pkg_path = os.path.join(choco_lib, pkg_dir)
            name = pkg_dir
            version = ""
            publisher = ""

            # Parse .nuspec for metadata
            try:
                nuspec_files = [f for f in os.listdir(pkg_path) if f.endswith(".nuspec")]
            except OSError as e:
                self._log_warning(f"Could not list Chocolatey metadata for {pkg_dir}: {e}")
                nuspec_files = []
            if nuspec_files:
                nuspec_path = os.path.join(pkg_path, nuspec_files[0])
                try:
                    import xml.etree.ElementTree as ET
                    tree = ET.parse(nuspec_path)
                    root = tree.getroot()
                    ns = root.tag.split("}")[0].lstrip("{") if "}" in root.tag else ""
                    prefix = f"{{{ns}}}" if ns else ""
                    meta = root.find(f"{prefix}metadata")
                    if meta is not None:
                        id_el = meta.find(f"{prefix}id")
                        ver_el = meta.find(f"{prefix}version")
                        auth_el = meta.find(f"{prefix}authors")
                        if id_el is not None and id_el.text:
                            name = id_el.text.strip()
                        if ver_el is not None and ver_el.text:
                            version = ver_el.text.strip()
                        if auth_el is not None and auth_el.text:
                            publisher = auth_el.text.strip()
                except (OSError, ET.ParseError, AttributeError) as e:
                    self._log_warning(f"Could not read Chocolatey metadata for {pkg_dir}: {e}")

            self.seen_apps.add(norm)
            for key in self._read_chocolatey_keys(name):
                self._chocolatey_keys[key.casefold()] = name
            apps.append(Application(
                name=name,
                version=version,
                publisher=publisher,
                install_location=pkg_path,
                source="Chocolatey",
                app_type="Chocolatey",
            ))

        return apps

    def scan_scoop(self) -> List[Application]:
        """Scan Scoop installed apps from ~\\scoop\\apps\\."""
        apps: List[Application] = []
        scoop_apps = os.path.join(os.path.expanduser("~"), "scoop", "apps")

        # Also check SCOOP env var
        scoop_env = os.environ.get("SCOOP", "")
        if scoop_env:
            scoop_apps = os.path.join(scoop_env, "apps")

        if not os.path.isdir(scoop_apps):
            self._note_coverage("Scoop isn't set up for this user")
            return apps

        try:
            app_dirs = [d for d in os.listdir(scoop_apps)
                        if os.path.isdir(os.path.join(scoop_apps, d)) and d != "scoop"]
        except OSError as e:
            self._log_warning(f"Scoop app directory could not be listed: {e}")
            return apps

        for app_dir in app_dirs:
            if self._cancelled:
                break
            norm = self._normalize_name(app_dir)
            if norm in self.seen_apps:
                continue

            app_path = os.path.join(scoop_apps, app_dir)
            current_path = os.path.join(app_path, "current")
            name = app_dir
            version = ""
            publisher = ""

            # Parse current\manifest.json
            manifest_path = os.path.join(current_path, "manifest.json")
            if os.path.isfile(manifest_path):
                try:
                    with open(manifest_path, encoding="utf-8") as f:
                        manifest = json.load(f)
                    version = str(manifest.get("version", "")).strip()
                    publisher = str(manifest.get("homepage", "")).strip()
                except (OSError, json.JSONDecodeError, TypeError, ValueError) as e:
                    self._log_warning(f"Could not read Scoop manifest for {app_dir}: {e}")

            # Fallback: version folder name
            if not version:
                try:
                    versions = [d for d in os.listdir(app_path)
                                if os.path.isdir(os.path.join(app_path, d)) and d != "current"]
                    if versions:
                        version = sorted(versions)[-1]
                except OSError as e:
                    self._log_warning(f"Could not list Scoop versions for {app_dir}: {e}")

            self.seen_apps.add(norm)
            apps.append(Application(
                name=name,
                version=version,
                publisher=publisher,
                install_location=current_path if os.path.isdir(current_path) else app_path,
                source="Scoop",
                app_type="Scoop",
            ))

        return apps

    def _find_pip_interpreter(self) -> Optional[str]:
        """Find a Python interpreter capable of running pip.

        In frozen (PyInstaller) builds, sys.executable points to the packed .exe
        and cannot run ``-m pip``.  Fall back to ``py`` (Windows launcher) or
        ``python`` on PATH.
        """
        if not getattr(sys, "frozen", False):
            return sys.executable
        for candidate in ("py", "python3", "python"):
            path = find_program(candidate)
            if path:
                return path
        return None

    def scan_pip(self) -> List[Application]:
        """Scan pip-installed Python packages."""
        apps: List[Application] = []

        interpreter = self._find_pip_interpreter()
        if interpreter is None:
            self._log_warning("pip scan skipped: no Python interpreter found (frozen build)")
            self._note_coverage("Python isn't on this PC", skipped=True)
            return apps

        try:
            result = self._run_command(
                [interpreter, "-m", "pip", "list", "--format=json"],
                timeout=30,
                label="pip package inventory",
            )
            if result.returncode != 0:
                return apps

            packages = json.loads(result.stdout)
            for pkg in packages:
                if self._cancelled:
                    break
                pkg_name = str(pkg.get("name", "")).strip()
                if not pkg_name:
                    continue
                norm = self._normalize_name(pkg_name)
                if norm in self.seen_apps:
                    continue
                self.seen_apps.add(norm)
                apps.append(Application(
                    name=pkg_name,
                    version=str(pkg.get("version", "")).strip(),
                    publisher="",
                    source="Python (pip)",
                    app_type="Python Package",
                ))
        except (FileNotFoundError, subprocess.TimeoutExpired, subprocess.SubprocessError,
                json.JSONDecodeError, OSError) as e:
            self._log_warning(f"pip package scan failed: {e}")

        return apps

    def _winget_version(self) -> Tuple[int, ...]:
        """Return winget's version, or () when it doesn't say. The command that follows says why."""
        if self._known_winget_version is None:
            self._known_winget_version = ()
            try:
                result = self._run_command(["winget", "--version"], timeout=30, warn=False)
                self._known_winget_version = winget.read_version(result.stdout or "")
            except (subprocess.SubprocessError, OSError):
                pass
        return self._known_winget_version

    def _run_winget(self, *arguments: str, timeout: float = 90) -> Optional[str]:
        """Return what a winget command printed, or None after warning that it failed."""
        command = " ".join(("winget", *arguments))
        try:
            # Older versions refuse an option they don't know.
            english = ["--output-locale", "en-US"] if self._winget_version() >= (1, 30) else []
            result = self._run_command(
                ["winget", *arguments, *english, "--accept-source-agreements", "--disable-interactivity"],
                timeout=timeout,
                warn=False,
            )
        except FileNotFoundError:
            self._log_warning(
                "winget isn't on this PC, so programs have no package IDs or update information. "
                "Install App Installer from the Microsoft Store, then scan again."
            )
            self._note_coverage("winget isn't on this PC")
            return None
        except ScanCommandCancelled:
            return None
        except subprocess.TimeoutExpired as e:
            self._log_warning(
                f'"{command}" took longer than {e.timeout:.0f} seconds. '
                "Run it in a terminal to see what it's waiting for, then scan again."
            )
            return None
        except (subprocess.SubprocessError, OSError) as e:
            self._log_warning(f'"{command}" didn\'t run: {e}')
            return None

        output = result.stdout or ""
        if result.returncode == winget.NOTHING_FOUND:
            return ""
        if result.returncode != 0:
            # winget explains itself on its last line.
            said = next((line.strip() for line in reversed(output.splitlines()) if line.strip()), "")
            self._log_warning(
                f'"{command}" failed with error 0x{result.returncode & 0xFFFFFFFF:08X}'
                + (f" ({said[:200]})" if said else "")
                + ". Run it in a terminal to see what's wrong, then scan again."
            )
            return None
        return output

    def _warn_unreadable(self, command: str, empty: bool = False):
        self._log_warning(
            f'"{command}" gave an empty answer. Run it in a terminal to see what\'s wrong, then scan again.' if empty else
            f'AppList couldn\'t read what "{command}" printed. '
            "Update App Installer from the Microsoft Store, then scan again."
        )

    def _read_winget_details(self) -> Optional[List[Dict[str, str]]]:
        """List packages with the place each one is installed, or None when winget fails.

        Older versions can't tell, so they get an empty list.
        """
        if self._winget_version() < winget.DETAILS_VERSION:
            return []
        output = self._run_winget("list", "--details")
        if output is None:
            return None
        packages = winget.read_details(output)
        if output.strip() and not packages:
            self._warn_unreadable("winget list --details")
        return packages

    def _read_winget_table(self) -> List[Dict[str, str]]:
        """List packages from the plain table every winget version prints."""
        output = self._run_winget("list")
        if output is None:
            return []
        packages = self._parse_winget_table(output)
        if not packages:
            self._warn_unreadable("winget list", empty=not output.strip())
        return packages

    def _join_winget_packages(
        self, packages: List[Dict[str, str]]
    ) -> List[Tuple[Application, Dict[str, str], str]]:
        """Pair packages with the rows they were installed as.

        The uninstall key or Store family name settles it. Without one, a name
        counts only when a single row and a single package have it, and the
        pair is marked "name", since two programs can share a name.
        """
        same_name = self._same_name
        rows = [
            app for app in self.applications if app.source in ROW_SOURCES["registry"] | ROW_SOURCES["store"]
        ]
        placed: Dict[Tuple[str, str], Dict[str, str]] = {}
        shared = set()
        for package in packages:
            if placed.setdefault(winget.local_key(package), package)["Id"] != package["Id"]:
                shared.add(winget.local_key(package))
        named_rows: Dict[str, List[Application]] = {}
        named_ids: Dict[str, set] = {}
        for app in rows:
            named_rows.setdefault(same_name(app.name.removeprefix("[Store] ")), []).append(app)
        for package in packages:
            if winget_id_source(package["Id"]):
                named_ids.setdefault(same_name(package["Name"]), set()).add(package["Id"])

        pairs, settled_rows, settled_packages = [], set(), set()
        for app in rows:
            source, key = winget.row_key(app)
            package = placed.get((source, key)) if key else None
            if package is None:
                continue
            # winget knows this row, so a program that shares its name is another one.
            settled_rows.add(id(app))
            settled_packages.add(id(package))
            if winget_id_source(package["Id"]):
                # winget itself had little to go on for a key that's a plain
                # word, unless there's a version to back it up.
                plain = app.app_type != "Store App" and not _GUID.search(key)
                unsure = plain and (not app.version or package["Version"].casefold() in {"", "unknown"})
                # Two packages can claim one program, and only one of them can be right.
                unsure = unsure or (source, key) in shared
                pairs.append((app, package, "name" if unsure else ""))
        for package in packages:
            name = same_name(package["Name"])
            if id(package) in settled_packages or not name or len(named_ids.get(name, ())) != 1:
                continue
            candidates = named_rows.get(name, [])
            if len(candidates) > 1:
                candidates = [app for app in candidates if app.version == package["Version"]]
            if len(candidates) == 1 and id(candidates[0]) not in settled_rows and winget_id_source(package["Id"]):
                settled_rows.add(id(candidates[0]))
                pairs.append((candidates[0], package, "name"))
        return pairs

    @staticmethod
    def _same_name(name: str) -> str:
        return " ".join(name.split()).casefold()

    def _locked_programs(self) -> Dict[str, str]:
        """Return the uninstall key of each program Windows won't remove, by name."""
        return {
            self._same_name(self._get_registry_value(subkey, "DisplayName")):
                self._registry_key_name(hive, path, subkey_name)
            for hive, path, _source, subkey_name, subkey in self._uninstall_entries()
            if not self._uninstall_command(subkey)
        }

    def _read_uninstall_entry(self, package: Dict[str, str]) -> Tuple[str, str]:
        """Return the uninstall key a package was installed under, and its command."""
        source, _ = winget.local_key(package)
        # local_key folds the case, which Windows ignores but people read.
        subkey_name = package.get("LocalId", "").rpartition("\\")[2]
        for hive, path, source_name in REGISTRY_PATHS:
            if source_name != source or not subkey_name:
                continue
            access = winreg.KEY_READ | (winreg.KEY_WOW64_64KEY if source == "HKLM64" else 0)
            try:
                with winreg.OpenKey(hive, f"{path}\\{subkey_name}", 0, access) as subkey:
                    return self._registry_key_name(hive, path, subkey_name), self._uninstall_command(subkey)
            except OSError:
                pass
        return "", ""

    def _run_winget_client_packages(self) -> List[Dict[str, str]]:
        """Read packages from the Microsoft.WinGet.Client module when it's installed.

        PowerShell 7 and Windows PowerShell each have their own modules folder.
        """
        script = (
            "$ErrorActionPreference = 'Stop'; "
            "if (-not (Get-Module -ListAvailable -Name Microsoft.WinGet.Client)) { exit 0 }; "
            "Import-Module Microsoft.WinGet.Client; "
            "Get-WinGetPackage | Select-Object Name,Id,Source,InstalledVersion,IsUpdateAvailable,"
            "@{Name='AvailableVersion';Expression={ $versions = @($_.AvailableVersions); "
            "if ($versions.Count -gt 0) { [string]$versions[0] } else { '' } }} | "
            "ConvertTo-Json -Depth 4"
        )
        for program in ("pwsh", "powershell"):
            try:
                result = self._run_powershell(
                    script,
                    timeout=120,
                    label="Microsoft.WinGet.Client",
                    program=program,
                    options=("-ExecutionPolicy", "Bypass"),
                )
                output = result.stdout or ""
                if result.returncode != 0 or not output.strip():
                    continue
                packages = json.loads(output)
            except FileNotFoundError:
                continue
            except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as e:
                self._log_warning(f"Microsoft.WinGet.Client didn't work, so winget.exe is used instead: {e}")
                continue
            if isinstance(packages, dict):
                packages = [packages]
            if isinstance(packages, list) and packages:
                return winget.read_client(packages)
        return []

    def _parse_winget_table(self, output: str) -> List[Dict[str, str]]:
        """Parse winget's column-aligned text, warning about IDs it cut short."""
        found = winget.read_packages(output)
        if found.cut_off:
            self._log_warning(
                f"winget cut {found.cut_off} package IDs short, so those programs have no winget ID here. "
                "Update App Installer from the Microsoft Store, then scan again."
            )
        return found.packages

    def _build_upgrade_map(self) -> Dict[Tuple[str, str], str]:
        """Return the newer version for each package ID and installed version that has one."""
        output = self._run_winget("list", "--upgrade-available") or ""
        found = winget.read_packages(output)
        # Nothing to update is normal. A table without one readable row isn't.
        if found.has_table and not found.packages:
            self._warn_unreadable("winget list --upgrade-available")
        return self._newer_versions(found.packages)

    @staticmethod
    def _newer_versions(packages: List[Dict[str, str]]) -> Dict[Tuple[str, str], str]:
        return {
            (package["Id"], package["Version"]): package["Available"]
            for package in packages
            if package.get("Available")
        }

    def _build_pin_map(self) -> Dict[str, str]:
        """Build a winget_id -> pin description map via winget pin list."""
        return winget.read_pins(self._run_winget("pin", "list", timeout=30) or "")

    def scan(self, *args, **kwargs) -> ScanResult:
        """Run scan_all, keeping what it found even when it's cancelled or fails."""
        problem, started = "", utc_stamp()
        try:
            self.scan_all(*args, **kwargs)
        except Exception as e:
            problem = hide_secrets(f"The scan failed: {e}")
        if self._cancelled:
            problem = SCAN_CANCELLED
        diagnostics = self.scan_diagnostics
        if problem:
            diagnostics = [
                ScanDiagnostic(
                    source="Scan",
                    status="cancelled" if self._cancelled else "failed",
                    row_count=len(self.applications),
                    warnings=[f"{problem}. This inventory is partial."],
                ),
                *diagnostics,
            ]
        return ScanResult(self.applications, diagnostics, problem, started=started, ended=utc_stamp())

    def scan_all(
        self,
        include_sources: Optional[set] = None,
        *,
        skip_network: bool = False,
        skip_hashing: bool = False,
        skip_last_used: bool = False,
        skip_sizes: bool = False,
    ) -> List[Application]:
        """Perform comprehensive scan of all sources."""
        self.applications = []
        self.scan_diagnostics = []
        self._chocolatey_keys = {}
        self._store_frameworks = {}
        self._active_diagnostic = None
        self._scan_stage_total = len(self.SCAN_STAGES)
        self._scan_stage_index = 0

        def source_enabled(source: str) -> bool:
            return include_sources is None or source in include_sources

        def run_stage(
            enabled: bool, key: str, label: str, step: Callable[[], List[Application]],
            left_out: str = "It was left out of this scan",
        ) -> List[Application]:
            stage_status = self._next_stage(label)
            if self._cancelled:
                # List what a cancelled scan never got to.
                self._add_diagnostic(key, "cancelled", "The scan was cancelled before it got here")
                return []
            self._update_progress()
            if not enabled:
                self._update_status(f"{stage_status} (skipped)")
                self._add_diagnostic(key, "skipped", left_out)
                return []
            # Each collector owns its own duplicate namespace. Keeping
            # this set global caused a source scanned earlier to hide a
            # same-name application from a later source.
            self.seen_apps = set()
            self._update_status(stage_status)
            return self._run_diagnostic_step(key, step)

        for source_key, label, scanner in (
            ("registry", "Scanning Windows Registry...", self.scan_registry),
            ("store", "Scanning Microsoft Store apps...", self.scan_store_apps),
            ("program_files", "Scanning Program Files...", self.scan_program_files),
            ("chocolatey", "Scanning Chocolatey packages...", self.scan_chocolatey),
            ("scoop", "Scanning Scoop packages...", self.scan_scoop),
            ("pip", "Scanning Python (pip) packages...", self.scan_pip),
            ("startup", "Scanning startup items...", self.scan_startup_items),
            ("portable", "Scanning portable applications...", self.scan_portable_apps),
            ("drivers", "Scanning installed drivers...", self.scan_drivers),
            ("features", "Scanning Windows optional features...", self.scan_windows_features),
            ("wsl", "Scanning WSL distributions...", self.scan_wsl_distros),
            ("services", "Scanning Windows services...", self.scan_services),
            ("scheduled_tasks", "Scanning scheduled tasks...", self.scan_scheduled_tasks),
            ("provisioned", "Scanning provisioned packages...", self.scan_provisioned_packages),
        ):
            self.applications.extend(run_stage(source_enabled(source_key), source_key, label, scanner))

        # Cross-reference with winget for package IDs and upgrade status
        def scan_winget_cross_reference() -> List[Application]:
            packages = self._read_winget_details()
            if packages is None:
                return []  # The plain list would fail the same way.
            newer = self._build_upgrade_map() if packages else {}
            if not packages:
                packages = self._run_winget_client_packages()
                newer = self._newer_versions(packages)
            if not packages:
                packages = self._read_winget_table()
                newer = self._build_upgrade_map() if packages else {}
            if not packages:
                return []
            pins = self._build_pin_map()

            def fill(app: Application, package: Dict[str, str]):
                app.winget_id = package["Id"]
                installed = [other["Version"] for other in packages if other["Id"] == package["Id"]]
                if len(installed) > 1:
                    app.winget_version = package["Version"] if installed.count(package["Version"]) == 1 else "?"
                version = newer.get((package["Id"], package["Version"]))
                app.upgrade_available = f"Update Available ({version})" if version else ""
                app.pin_status = pins.get(package["Id"], app.pin_status)

            pairs = self._join_winget_packages(packages)
            for app, package, match in pairs:
                fill(app, package)
                app.winget_match = match

            # What no row stands for still gets one, so nothing winget can
            # bring back is missing from the inventory.
            listed = {package["Id"].casefold() for _, package, _ in pairs}
            taken = {winget.local_key(package) for _, package, _ in pairs} - {("", "")}
            # Only newer versions of winget say where a package is. With the rest,
            # a program's name has to do as the sign that Windows won't remove it.
            placed = all(winget.local_key(package)[1] for package in packages)
            locked = {} if placed else self._locked_programs()
            for package in packages:
                if not winget_id_source(package["Id"]) or package["Id"].casefold() in listed:
                    continue
                source, key = winget.local_key(package)
                if (source, key) in taken or source == "Microsoft Store" and self._is_store_framework(key):
                    continue
                listed.add(package["Id"].casefold())
                if key:
                    taken.add((source, key))
                app = Application(
                    name=package["Name"],
                    version=package["Version"],
                    winget_id=package["Id"],
                    source="winget",
                    app_type="Winget",
                )
                # Set afterwards, so the row keeps the identity it had in older snapshots.
                app.uninstall_registry_key, app.uninstall_command = self._read_uninstall_entry(package)
                if not key:
                    app.uninstall_registry_key = locked.get(self._same_name(package["Name"]), "")
                fill(app, package)
                self.applications.append(app)

            return [app for app in self.applications if winget_source(app)]

        def scan_last_used() -> List[Application]:
            self._apply_last_used_dates()
            return [app for app in self.applications if app.last_used_date]

        def scan_virustotal_hashes() -> List[Application]:
            self._apply_virustotal_hashes()
            return [app for app in self.applications if app.sha256_hash]

        def measure_sizes() -> List[Application]:
            self._apply_measured_sizes()
            return [app for app in self.applications if app.measured_size]

        run_stage(
            source_enabled("winget") and not skip_network,
            "winget", "Cross-referencing with winget...", scan_winget_cross_reference,
            *(["Network lookups were turned off for this scan"] if source_enabled("winget") else []),
        )
        for app in self.applications:
            app.chocolatey_id = self._chocolatey_keys.get(app.uninstall_registry_key.casefold(), "")
        run_stage(not skip_last_used, "last_used", "Reading last-used activity...", scan_last_used)
        run_stage(not skip_hashing, "hashing", "Hashing executable files...", scan_virustotal_hashes)
        run_stage(not skip_sizes, "sizes", "Measuring installed directory sizes...", measure_sizes)
        if self._cancelled:
            return self.applications

        # Ghost entry detection: flag apps whose install location doesn't exist
        for app in self.applications:
            if self._is_folder_path(app.install_location, root_too=True) and not os.path.exists(app.install_location):
                app.ghost = True

        self._apply_package_manager_consistency()
        self._apply_bloatware_flags()
        self._apply_pinned_locations()
        self._apply_startup_hint()

        # Sort by name
        self.applications.sort(key=lambda x: x.name.lower())

        self._update_progress(1)
        self._update_status(f"Scan complete. Found {len(self.applications)} applications.")

        return self.applications
