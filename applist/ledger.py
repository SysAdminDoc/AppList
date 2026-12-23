"""The scan ledger: what each recent scan covered, what it couldn't read, and why."""

import ctypes
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from . import APP_NAME, APP_VERSION
from .constants import READ_FULLY, SCAN_SOURCES

LEDGER_SCANS = 50
ERROR_LENGTH = 300
ERRORS_PER_SOURCE = 20

_SECRET_WORDS = r"(?:password|passwd|passphrase|pwd|secret|token|credential|authorization|api[_-]?key|access[_-]?key)"
_SECRETS = (
    # A signed-in address, such as the private package index pip names when it can't reach it.
    (re.compile(r"(\b\w+://)[^/\s@]+@"), r"\1<hidden>@"),
    (re.compile(r"(\b\w+://[^\s?]+)\?\S+"), r"\1?<hidden>"),
    (re.compile(r"\b(bearer|basic)\s+[\w.~+/=-]{8,}", re.IGNORECASE), r"\1 <hidden>"),
    (re.compile(rf"(\b\w*{_SECRET_WORDS}\w*[\"']?\s*[:=]\s*[\"']?)[^\s\"',;&]+", re.IGNORECASE), r"\1<hidden>"),
    (re.compile(rf"((?:^|\s)(?:--?|/)[\w-]*{_SECRET_WORDS}[\w-]*\s+)[^\s-]\S*", re.IGNORECASE), r"\1<hidden>"),
)


def utc_stamp() -> str:
    """Return the time now in UTC, as 2026-01-31T18:05:09.123Z."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def is_administrator() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def hide_secrets(text: str) -> str:
    """Return a message without the passwords and tokens a failed program may have repeated."""
    for pattern, replacement in _SECRETS:
        text = pattern.sub(replacement, text)
    return text


def clean_text(text: str) -> str:
    """Return a message fit for a log: one short line with no secrets, account name or PC name."""
    text = " ".join(hide_secrets(text).split())
    for name in ("USERPROFILE", "USERNAME", "COMPUTERNAME"):
        value = re.escape(os.environ.get(name, ""))
        if value:
            # Only as part of a path or an account. Someone's account is called "User".
            text = re.sub(rf"(?<=[\\/]){value}(?!\w)|(?<!\w){value}(?=[\\/])", f"%{name}%", text, flags=re.IGNORECASE)
    return text if len(text) <= ERROR_LENGTH else text[:ERROR_LENGTH - 3] + "..."


def clean_warnings(warnings: List[str]) -> List[str]:
    kept = [clean_text(warning) for warning in warnings[:ERRORS_PER_SOURCE]]
    left_out = len(warnings) - len(kept)
    return [*kept, f"{left_out:,} more like these"] if left_out else kept


def _read_last_good(record: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Return when each source last worked, leaving out what someone's edit made unreadable."""
    entries = (record or {}).get("last_good")
    return {
        name: entry for name, entry in (entries.items() if isinstance(entries, dict) else ())
        if isinstance(entry, dict) and isinstance(entry.get("row_count"), int) and "ended" in entry
    }


def _compare_with_last(diagnostic, last_good: Optional[Dict[str, Any]]):
    """Mark a source that found less than half of what it did the last time it worked."""
    diagnostic.last_good = last_good
    # What later steps find depends on which sources a scan had.
    if not last_good or diagnostic.key not in SCAN_SOURCES or diagnostic.status in {"skipped", "cancelled"}:
        return
    if diagnostic.status == "ok" and diagnostic.coverage_reason != READ_FULLY:
        return  # It knows why, for example because Chocolatey is gone.
    if diagnostic.row_count * 2 >= last_good["row_count"]:
        return
    diagnostic.dropped = True
    diagnostic.warnings.append(f"It found {last_good['row_count']:,} rows the last time it worked, {last_good['ended']}")
    if diagnostic.status == "ok":
        diagnostic.status = "warning"
        diagnostic.coverage_reason = "It found less than half of what it did last time"


def build_record(result, previous: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Describe a ScanResult for the ledger.

    previous is the record before it, which knows when each source last worked.
    Sources that found far less than that get a warning in the result as well.
    """
    last_good = _read_last_good(previous)
    sources = []
    for diagnostic in result.diagnostics:
        if diagnostic.source == "Scan":  # Its message is the scan's own problem.
            continue
        name = diagnostic.key or diagnostic.source
        worked = diagnostic.status == "ok" or diagnostic.status == "warning" and diagnostic.row_count
        _compare_with_last(diagnostic, last_good.get(name))
        sources.append({**diagnostic.to_dict(), "warnings": clean_warnings(diagnostic.warnings)})
        if worked:
            last_good[name] = {"ended": diagnostic.ended, "row_count": diagnostic.row_count}
    return {
        "started": result.started,
        "ended": result.ended,
        "collector_version": APP_VERSION,
        "administrator": is_administrator(),
        "status": result.status,
        "problem": clean_text(result.problem),
        "application_count": len(result.applications),
        "sources": sources,
        "last_good": last_good,
    }


def ledger_path() -> str:
    """Return where this user's ledger is, or raise OSError when Windows doesn't say."""
    folder = os.environ.get("APPDATA", "")
    if not folder:
        raise FileNotFoundError("Windows didn't say where this user's AppData folder is")
    return os.path.join(folder, APP_NAME, "scan-ledger.json")


def read_ledger() -> List[Dict[str, Any]]:
    """Return the recorded scans, oldest first. Raise ValueError when the file is damaged."""
    try:
        with open(ledger_path(), encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    scans = data.get("scans") if isinstance(data, dict) else None
    if not isinstance(scans, list) or not all(isinstance(scan, dict) for scan in scans):
        raise ValueError("The scan ledger isn't in a form AppList can read")
    return scans


def add_to_ledger(result) -> Dict[str, Any]:
    """Record a ScanResult and return its record. Raise OSError when it can't be saved."""
    path = ledger_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        scans = read_ledger()
    except ValueError:
        # Start a new one, and keep the damaged one for whoever wants to look at it.
        os.replace(path, path + ".damaged")
        scans = []
    record = build_record(result, scans[-1] if scans else None)
    write_ledger([*scans, record][-LEDGER_SCANS:], path)
    return record


def write_ledger(scans: List[Dict[str, Any]], path: str):
    """Write recorded scans as JSON, leaving any earlier file whole until the new one is."""
    handle, unfinished = tempfile.mkstemp(prefix=".applist-", suffix=".tmp", dir=os.path.dirname(os.path.abspath(path)))
    try:
        with open(handle, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"format": 1, "scans": scans}, f, indent=2, ensure_ascii=False)
        os.replace(unfinished, path)
    except BaseException:
        os.unlink(unfinished)
        raise


def exit_code_text(code: int) -> str:
    """Write an exit code as people look it up: small ones as they are, Windows errors in hex."""
    return str(code) if 0 <= code < 0x10000 else f"0x{code & 0xFFFFFFFF:08X}"


def describe_record(record: Dict[str, Any]) -> str:
    """Return one recorded scan as text."""
    rights = "with" if record["administrator"] else "without"
    lines = [
        f"{APP_NAME} {record['collector_version']}, {rights} administrator rights",
        f"Started {record['started']}, ended {record['ended']} (UTC)",
        f"{record['problem'] or 'The scan finished'}. Applications: {record['application_count']:,}",
        "",
    ]
    marks = {"ok": "✓", "warning": "⚠", "failed": "✗"}
    for entry in record["sources"]:
        line = f"{marks.get(entry['status'], '·')} {entry['source']}: {entry['status']}"
        if entry["row_count"]:
            line += f" ({entry['row_count']:,} rows)"
        if entry["duration_seconds"]:
            line += f" [{entry['duration_seconds']:.3f}s]"
        lines.append(line)
        method = f"Asked {entry['method']}" if entry.get("method") else ""
        details = [f"{part}." for part in (entry["scope"], entry["coverage_reason"], method) if part]
        if details:
            lines.append("    " + " ".join(details))
        for command in entry["commands"]:
            text = f"    Ran {command['program']}: {command['outcome']}"
            if command["return_code"] is not None:
                text += f" with exit code {exit_code_text(command['return_code'])}"
            lines.append(f"{text} in {command['duration_seconds']:.1f}s (limit {command['timeout_seconds']:g}s)")
        lines += [f"    {warning}" for warning in entry["warnings"]]
    return "\n".join(lines) + "\n"
