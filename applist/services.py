"""Ask Windows which services run and what their display names say."""

import ctypes
import os
from ctypes import wintypes
from typing import Dict

from .commands import system_path

_STATES = {
    1: "Stopped", 2: "Start Pending", 3: "Stop Pending", 4: "Running",
    5: "Continue Pending", 6: "Pause Pending", 7: "Paused",
}
_SC_MANAGER_ENUMERATE_SERVICE = 0x0004
_SERVICE_WIN32 = 0x30
_SERVICE_STATE_ALL = 3
_ERROR_MORE_DATA = 234
_BUFFER_SIZE = 256 * 1024  # the most Windows accepts


class _ServiceStatus(ctypes.Structure):
    """ENUM_SERVICE_STATUS_PROCESSW."""
    _fields_ = [("name", wintypes.LPCWSTR), ("display_name", wintypes.LPCWSTR), *(
        (field, wintypes.DWORD) for field in (
            "type", "state", "controls_accepted", "exit_code", "service_exit_code",
            "check_point", "wait_hint", "process_id", "flags",
        )
    )]


def read_service_states() -> Dict[str, str]:
    """Return {name in lower case: state} from the service control manager, or raise OSError."""
    advapi = ctypes.WinDLL(system_path("advapi32.dll"), use_last_error=True)
    advapi.OpenSCManagerW.restype = wintypes.SC_HANDLE
    advapi.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi.CloseServiceHandle.argtypes = [wintypes.SC_HANDLE]
    advapi.EnumServicesStatusExW.argtypes = [
        wintypes.SC_HANDLE, ctypes.c_int, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        wintypes.LPDWORD, wintypes.LPDWORD, wintypes.LPDWORD, wintypes.LPCWSTR,
    ]
    manager = advapi.OpenSCManagerW(None, None, _SC_MANAGER_ENUMERATE_SERVICE)
    if not manager:
        raise ctypes.WinError(ctypes.get_last_error())
    states: Dict[str, str] = {}
    buffer = ctypes.create_string_buffer(_BUFFER_SIZE)
    needed, count, resume = wintypes.DWORD(), wintypes.DWORD(), wintypes.DWORD()
    try:
        while True:
            done = advapi.EnumServicesStatusExW(
                manager, 0, _SERVICE_WIN32, _SERVICE_STATE_ALL, buffer, _BUFFER_SIZE,
                ctypes.byref(needed), ctypes.byref(count), ctypes.byref(resume), None,
            )
            error = ctypes.get_last_error()
            if not done and (error != _ERROR_MORE_DATA or not count.value):
                raise ctypes.WinError(error)
            for service in (_ServiceStatus * count.value).from_buffer(buffer):
                states[service.name.casefold()] = _STATES.get(service.state, "")
            if done:
                return states
    finally:
        advapi.CloseServiceHandle(manager)


def resolve_text(text: str) -> str:
    """Return the words behind a reference such as "@%SystemRoot%\\system32\\x.dll,-100", or ''."""
    if not text.startswith("@"):
        return text
    file, _, resource = os.path.expandvars(text[1:]).partition(",")
    if file.lower().endswith(".inf"):  # "@oem1.inf,%name%;Words" carries the words itself
        return resource.partition(";")[2].strip()
    if not os.path.isabs(file):  # never whatever DLL of that name is in the current folder
        file = system_path(file)
    result = ctypes.create_unicode_buffer(1024)
    try:
        failed = ctypes.WinDLL(system_path("shlwapi.dll")).SHLoadIndirectString(
            wintypes.LPCWSTR(f"@{file},{resource}"), result, len(result), None
        )
    except (AttributeError, OSError):
        return ""
    return "" if failed else result.value.strip()
