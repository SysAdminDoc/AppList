"""Decide which inventory rows a package manager can really put back."""

import re

from .models import Application

_WINGET_PART = r'[^.\s\\/:*?"<>|\x00-\x1f]{1,32}'
_WINGET_PACKAGE_ID = re.compile(_WINGET_PART + r"(?:\." + _WINGET_PART + r"){1,7}")
_WINGET_STORE_ID = re.compile(r"9[A-Z0-9]{11}|XP[A-Z0-9]{12}")
_ELLIPSIS = chr(0x2026)

# These rows aren't programs. Some of them reuse winget_id for their own names.
_NOT_A_PACKAGE = {
    "Driver", "Scheduled Task", "Service", "Startup", "Windows Feature", "WSL Distro",
}


def is_winget_package_id(value: str) -> bool:
    """Return True for an ID from the winget source.

    winget also lists programs it can't match under local IDs such as
    ARP\\Machine\\X64\\Name, and older versions cut long IDs short with an
    ellipsis. Neither can be installed or imported.
    """
    text = value or ""
    return (
        bool(_WINGET_PACKAGE_ID.fullmatch(text))
        and not text.startswith("-")
        and _ELLIPSIS not in text
    )


def winget_source(app: Application) -> str:
    """Return the winget source that can install a row: winget, msstore, or ''."""
    if app.app_type in _NOT_A_PACKAGE:
        return ""
    if is_winget_package_id(app.winget_id):
        return "winget"
    if _WINGET_STORE_ID.fullmatch(app.winget_id or ""):
        return "msstore"
    return ""
