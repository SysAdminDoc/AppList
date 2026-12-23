"""Reads what `pnputil /enum-drivers` prints."""

import re
import xml.etree.ElementTree as ET
from datetime import date
from typing import Dict, List, Optional, Tuple

_INF = re.compile(r"[^\\/:*?\"<>|]+\.inf", re.IGNORECASE)
_DATE = re.compile(r"(\d{1,2})/(\d{1,2})/(\d{4})")
_VERSION = re.compile(r"\d+(\.\d+){1,3}")
_LABEL = re.compile("[:\uff1a]")  # Chinese and Japanese can use a wide colon


def _split_version(text: str) -> Tuple[str, str]:
    """Split "06/14/2023 538.0.0.0" into an ISO date and a version. Either can be missing."""
    day, version = "", ""
    for part in text.split():
        written = _DATE.fullmatch(part)
        if written:
            # Always in this order, since it's copied from the driver's INF file.
            month, day_of_month, year = map(int, written.groups())
            try:
                day = date(year, month, day_of_month).isoformat()
            except ValueError:
                pass
        elif _VERSION.fullmatch(part):
            version = part
    return day, version


def _read_xml(output: str) -> List[Tuple[str, str, str, str]]:
    drivers = []
    for driver in ET.fromstring(output).iter("Driver"):
        name, provider, kind, version = (
            (driver.findtext(tag) or "").strip() for tag in ("OriginalName", "ProviderName", "ClassName", "DriverVersion")
        )
        drivers.append((name, provider or kind, *_split_version(version)))
    return drivers


def _read_text(output: str) -> List[Tuple[str, str, str, str]]:
    """Read the text layout by its order and what its values look like, since Windows translates the labels."""
    drivers = []
    for block in re.split(r"\n\s*\n", output.replace("\r\n", "\n")):
        values = [_LABEL.split(line, maxsplit=1)[1].strip() for line in block.splitlines() if _LABEL.search(line)]
        names = [index for index, value in enumerate(values) if _INF.fullmatch(value)]
        if len(names) < 2:
            continue  # The first is only the number Windows filed the driver under.
        at = names[1]
        provider, kind = (values[at + 1:at + 3] + ["", ""])[:2]
        found = [_split_version(value) for value in values[at + 1:]]
        # A class can have a version too, but only the driver's own sits beside a date.
        day, version = next((pair for pair in found if all(pair)), ("", ""))
        if not version:
            day = next((day for day, _version in found if day), "")
            version = next((version for _day, version in found if version), "")
        drivers.append((values[at], provider or kind, day, version))
    return drivers


def read_drivers(output: str) -> Optional[List[Dict[str, str]]]:
    """Return each driver's name, publisher, date and version, or None when the output can't be read.

    Windows keeps the packages an update replaces, so the newest one stands for the driver.
    """
    output = output.lstrip("\ufeff \r\n")
    try:
        drivers = _read_xml(output) if output.startswith("<") else _read_text(output)
    except ET.ParseError:
        return None
    if not drivers and re.search(r"\boem\d+\.inf\b", output, re.IGNORECASE):
        return None
    newest: Dict[str, Tuple] = {}
    for name, publisher, day, version in drivers:
        age = (day, tuple(map(int, version.split("."))) if version else ())
        if name and (name.casefold() not in newest or age > newest[name.casefold()][0]):
            newest[name.casefold()] = (age, {"name": name, "publisher": publisher, "date": day, "version": version})
    return [driver for _age, driver in newest.values()]
