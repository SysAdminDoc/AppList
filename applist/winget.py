"""Reads the tables winget prints.

winget has no JSON output, so its text is all there is. Column titles follow
the display language, which is why columns are found by position, not by name.
"""

import re
import unicodedata
from typing import Dict, List, NamedTuple, Tuple

from .commands import winget_id_source

NOTHING_FOUND = 0x8A150014  # winget's exit code when no package matched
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


def _screen_columns(line: str) -> List[str]:
    """Spread a line over screen columns, as winget does when it lines them up.

    A double-width letter fills two columns, the second one empty. An accent
    or joined emoji shares its column with the letter before it.
    """
    columns: List[str] = []
    for char in line:
        joins = unicodedata.category(char).startswith("M") or char == _ZERO_WIDTH_JOINER
        if columns and (joins or columns[-1].endswith(_ZERO_WIDTH_JOINER)):
            columns[-1] += char
            continue
        columns.append(char)
        if unicodedata.east_asian_width(char) in {"W", "F"}:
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
