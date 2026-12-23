"""Reads the tables winget prints.

winget has no JSON output, so its text is all there is. Column titles follow
the display language, which is why columns are found by position, not by name.
"""

import ctypes
import re
import unicodedata
from functools import lru_cache
from typing import Dict, List, NamedTuple, Tuple

from .commands import appx_family_name, appx_package_full_name, system_path, winget_id_source
from .models import Application

NOTHING_FOUND = 0x8A150014  # winget's exit code when no package matched
DETAILS_VERSION = (1, 28, 190)  # the first winget with `list --details`
LOCAL_ID_PREFIXES = ("ARP\\", "MSIX\\")

_ELLIPSIS = chr(0x2026)
_ZERO_WIDTH_JOINER = chr(0x200D)
_LINE_BREAK = re.compile(r"\r\n|\r|\n")
_PIN_TYPES = {
    "Pinning": "Pinned",
    "Blocking": "Blocking",
    "Gating": "Gating",
    "PinnedByManifest": "Pinned by its publisher",
}


class WingetList(NamedTuple):
    packages: List[Dict[str, str]]
    cut_off: int  # package IDs an older winget shortened, which nothing can use
    has_table: bool


# "(3/287) Name [Id]". The ID can be a registry key name with its own brackets.
_DETAILS_NUMBER = re.compile(r"\(\d+/\d+\) ")
_DETAILS_TITLE = re.compile(r"(?:\(\d+/\d+\) )?(.*?) \[((?:ARP|MSIX)\\.+|[^\[\]\s]+)\]")
# A label comes first, with no colon in Korean.
_LOCAL_ID = re.compile(r"(?:.*?[:\s])?((?:ARP\\(?:Machine|User)\\[A-Za-z0-9]+|MSIX)\\.+)")


@lru_cache(maxsize=None)
def _text_library():
    """Return the ICU library winget measures text with. Windows 10 before 1903 has none."""
    try:
        icu = ctypes.CDLL(system_path("icu.dll"))
        icu.ubrk_open.restype = ctypes.c_void_p
        icu.ubrk_open.argtypes = [
            ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int32, ctypes.POINTER(ctypes.c_int),
        ]
        icu.ubrk_next.argtypes = icu.ubrk_close.argtypes = [ctypes.c_void_p]
    except (AttributeError, OSError):
        return None
    return icu


def _letters(line: str) -> List[str]:
    """Split a line into what a reader sees as single letters, accents and joined emoji included."""
    icu = None if line.isascii() else _text_library()
    if icu:
        data = line.encode("utf-16-le", "surrogatepass")
        error = ctypes.c_int()
        breaks = icu.ubrk_open(0, None, data, len(data) // 2, ctypes.byref(error))
        if breaks and error.value <= 0:
            letters, start = [], 0
            while (end := icu.ubrk_next(breaks)) != -1:
                letters.append(data[start * 2:end * 2].decode("utf-16-le", "surrogatepass"))
                start = end
            icu.ubrk_close(breaks)
            return letters

    letters = []
    for char in line:
        joins = unicodedata.category(char).startswith("M") or char == _ZERO_WIDTH_JOINER
        if letters and (joins or letters[-1].endswith(_ZERO_WIDTH_JOINER)):
            letters[-1] += char
        else:
            letters.append(char)
    return letters


def _screen_columns(line: str) -> List[str]:
    """Spread a line over screen columns, as winget does when it lines them up.

    A double-width letter fills two columns, the second one empty.
    """
    columns: List[str] = []
    for letter in _letters(line):
        columns.append(letter)
        if unicodedata.east_asian_width(letter[0]) in {"W", "F"}:
            columns.append("")
    return columns


def _starts_values(position: int, rows: List[List[str]]) -> bool:
    """Return True when the rows under a word in the header start a value there."""
    for row in rows:
        if row[position - 1:position] not in ([], [" "]):
            return False
        if "".join(row[position:position + 1]).strip():
            return True
    return False


def _column_starts(header: List[str], rows: List[List[str]]) -> List[int]:
    """Find where each column starts.

    One space can separate two columns or sit inside a title such as "Pin type",
    so the values underneath decide.
    """
    words = [
        position
        for position, char in enumerate(header)
        if char.strip() and (not position or header[position - 1] == " ")
    ]
    certain = [position for position in words if position < 2 or header[position - 2] == " "]
    rows = [row for row in rows if _cut(row, certain)]
    return [position for position in words if position in certain or _starts_values(position, rows)]


def _cut(row: List[str], starts: List[int]) -> List[str]:
    """Cut a line at the column starts, or return [] when it isn't a table row."""
    if any(row[start - 1:start] not in ([], [" "]) for start in starts if start):
        return []
    return ["".join(row[start:end]).strip() for start, end in zip(starts, [*starts[1:], None])]


def _tables(output: str) -> List[List[List[str]]]:
    """Return the rows of every table, each row a list of cell texts."""
    lines = _LINE_BREAK.split(output)
    rules = [i for i, line in enumerate(lines) if i and len(line) >= 10 and set(line.strip()) == {"-"}]
    tables = []
    for rule, next_rule in zip(rules, [*rules[1:], len(lines) + 1]):
        body = [_screen_columns(line) for line in lines[rule + 1:next_rule - 1]]
        first_gap = next((i for i, row in enumerate(body) if not "".join(row).strip()), len(body))
        starts = _column_starts(_screen_columns(lines[rule - 1].rstrip()), body[:first_gap])
        tables.append([cells for row in body if (cells := _cut(row, starts))])
    return tables


def read_packages(output: str) -> WingetList:
    """Read `winget list`. Notes printed under a table have no usable ID and are dropped."""
    packages: List[Dict[str, str]] = []
    cut_off = 0
    tables = _tables(output)
    for cells in (cells for table in tables for cells in table):
        if not 3 <= len(cells) <= 5:
            continue
        # winget leaves out a column that would be empty. An available version
        # always comes with the source that has it, so four means no updates.
        names = ("Name", "Id", "Version", "Available", "Source")
        row = dict(zip(names if len(cells) != 4 else (*names[:3], "Source"), cells))
        identifier = row["Id"]
        if winget_id_source(identifier) or identifier.startswith(LOCAL_ID_PREFIXES):
            packages.append(row)
        elif identifier.endswith(_ELLIPSIS) and " " not in identifier:
            cut_off += 1
    return WingetList(packages, cut_off, bool(tables))


def read_details(output: str) -> List[Dict[str, str]]:
    """Read `winget list --details`, which says where each package is installed.

    Labels follow the display language before winget 1.30, so the version is
    the first line under a title and a local ID is known by its shape.
    """
    packages: List[Dict[str, str]] = []
    lines = [line.rstrip() for line in _LINE_BREAK.split(output) if line.strip()]
    # A single package has no number in front.
    numbered = any(_DETAILS_NUMBER.match(line) for line in lines)
    package: Dict[str, str] = {}
    after_local_id = False
    for line in lines:
        local_id = _LOCAL_ID.fullmatch(line)
        if _DETAILS_NUMBER.match(line) if numbered else not packages:
            # A title that can't be read still ends the package before it.
            package = {}
            title = _DETAILS_TITLE.fullmatch(line)
            if title:
                package = {"Name": title[1].strip(), "Id": title[2]}
                packages.append(package)
        elif package and "Version" not in package:
            package["Version"] = line.partition(":")[2].strip()
        elif package and local_id and not package["Id"].startswith(LOCAL_ID_PREFIXES):
            # A publisher can call itself anything, even another program's local
            # ID, but the real one is on the very next line.
            if after_local_id or "LocalId" not in package:
                package["LocalId"] = local_id[1]
        after_local_id = bool(local_id)
    return packages


def read_client(rows: List[Dict[str, object]]) -> List[Dict[str, str]]:
    """Read what Microsoft.WinGet.Client's Get-WinGetPackage returned."""
    packages = []
    for row in rows:
        name, identifier, version, available = (
            str(row.get(key) or "").strip() for key in ("Name", "Id", "InstalledVersion", "AvailableVersion")
        )
        packages.append({
            "Name": name,
            "Id": identifier,
            "Version": version,
            "Available": available if row.get("IsUpdateAvailable") else "",
        })
    return packages


def local_key(package: Dict[str, str]) -> Tuple[str, str]:
    """Return the Source and key of the row a package was installed as, or two empty texts.

    winget names it ARP\\Machine\\X64\\<uninstall key> or MSIX\\<package full name>.
    """
    identifier = package.get("LocalId") or package["Id"]
    kind, *parts = identifier.split("\\")
    if kind == "MSIX" and parts and appx_family_name(parts[0]):
        return "Microsoft Store", appx_family_name(parts[0]).casefold()
    if kind == "ARP" and len(parts) == 3:
        scope, architecture, key = (part.casefold() for part in parts)
        if scope == "user":
            return "HKCU", key
        return ("HKLM32" if architecture == "x86" else "HKLM64"), key
    return "", ""


def row_key(app: Application) -> Tuple[str, str]:
    """Return what local_key says for the package this row belongs to."""
    if app.app_type == "Store App":
        family = app.package_family or appx_family_name(appx_package_full_name(app.uninstall_command))
        return app.source, family.casefold()
    return app.source, app.uninstall_registry_key.rpartition("\\")[2].casefold()


def read_pins(output: str) -> Dict[str, str]:
    """Read `winget pin list` into package ID -> what the pin does."""
    pins: Dict[str, str] = {}
    for cells in (cells for table in _tables(output) for cells in table):
        # The version column goes missing when no pinned package is installed.
        # winget never translates the pin type, so that finds the place.
        at = next((i for i, cell in enumerate(cells) if i > 1 and cell in _PIN_TYPES), None)
        if at and winget_id_source(cells[1]):
            pins[cells[1]] = " ".join((_PIN_TYPES[cells[at]], *cells[at + 1:at + 2])).strip()
    return pins


def read_version(output: str) -> Tuple[int, ...]:
    """Read `winget --version`, or return () when it isn't a version."""
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", output)
    return tuple(int(part or 0) for part in match.groups()) if match else ()
