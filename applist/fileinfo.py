"""Ask Windows what a program file says about itself and where its own folders are."""

import ctypes
import struct
import uuid
from ctypes import wintypes
from typing import Dict

from .commands import system_path

_NAMES = ("ProductName", "FileDescription", "CompanyName", "ProductVersion", "FileVersion")


def known_folder(folder_id: str) -> str:
    """Return the path of a Windows folder such as "{6D809377-6AF0-444B-8957-A3773F02200E}", or ''."""
    try:
        guid = uuid.UUID(folder_id).bytes_le
        shell, ole = (ctypes.WinDLL(system_path(name)) for name in ("shell32.dll", "ole32.dll"))
    except (AttributeError, OSError, ValueError):
        return ""
    path = ctypes.c_wchar_p()
    failed = shell.SHGetKnownFolderPath(guid, 0, None, ctypes.byref(path))
    try:
        return "" if failed else path.value or ""
    finally:
        ole.CoTaskMemFree(path)


def read_version_info(path: str) -> Dict[str, str]:
    """Return what the file's version resource says, or {} when it has none."""
    try:
        version = ctypes.WinDLL(system_path("version.dll"))
    except (AttributeError, OSError):
        return {}
    size = version.GetFileVersionInfoSizeW(wintypes.LPCWSTR(path), None)
    data = ctypes.create_string_buffer(size)
    if not size or not version.GetFileVersionInfoW(wintypes.LPCWSTR(path), 0, size, data):
        return {}

    def query(block: str, bytes_per_unit: int) -> bytes:
        found, length = ctypes.c_void_p(), wintypes.UINT()
        ok = version.VerQueryValueW(data, wintypes.LPCWSTR(block), ctypes.byref(found), ctypes.byref(length))
        return ctypes.string_at(found, length.value * bytes_per_unit) if ok and found and length.value else b""

    # Files name their languages, but some get it wrong, so try the usual ones too.
    listed = query(r"\VarFileInfo\Translation", 1)
    tables = [f"{language:04x}{page:04x}" for language, page in struct.iter_unpack("<HH", listed[:len(listed) // 4 * 4])]
    info: Dict[str, str] = {}
    for table in dict.fromkeys((*tables, "040904b0", "040904e4", "000004b0")):
        for name in _NAMES:
            text = query(rf"\StringFileInfo\{table}\{name}", 2).decode("utf-16-le", "replace")
            text = " ".join(text.split("\0")[0].split())
            if text:
                info.setdefault(name, text)
    return info
