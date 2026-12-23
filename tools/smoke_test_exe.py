"""Start a built AppList.exe on a hidden desktop and check that it works.

PyInstaller can report success for an exe that stops at an error box, so the
build runs this before it writes a checksum. Nothing appears on screen.

Usage: python tools/smoke_test_exe.py dist/AppList.exe
"""

import ctypes
import os
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

START_TIMEOUT_SECONDS = 180
CLOSE_TIMEOUT_SECONDS = 30
SETTLE_SECONDS = 3

GENERIC_ALL = 0x10000000
CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
JOB_KILL_ON_CLOSE = 0x00002000
JOB_EXTENDED_LIMITS = 9
WAIT_OBJECT_0 = 0
WM_CLOSE = 0x0010
WM_GETTEXT = 0x000D
SMTO_ABORTIFHUNG = 0x0002

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)


class StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR), ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD), ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD), ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD), ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE),
    ]


class ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD),
    ]


class JobLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD),
        ("IoInfo", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _declare(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments


_declare(kernel32, "CreateJobObjectW", wintypes.HANDLE, ctypes.c_void_p, wintypes.LPCWSTR)
_declare(kernel32, "SetInformationJobObject", wintypes.BOOL, wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
_declare(kernel32, "AssignProcessToJobObject", wintypes.BOOL, wintypes.HANDLE, wintypes.HANDLE)
_declare(kernel32, "CreateProcessW", wintypes.BOOL, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
         wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(StartupInfo),
         ctypes.POINTER(ProcessInformation))
_declare(kernel32, "ResumeThread", wintypes.DWORD, wintypes.HANDLE)
_declare(kernel32, "TerminateProcess", wintypes.BOOL, wintypes.HANDLE, wintypes.UINT)
_declare(kernel32, "WaitForSingleObject", wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD)
_declare(kernel32, "GetExitCodeProcess", wintypes.BOOL, wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
_declare(kernel32, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)
_declare(user32, "CreateDesktopW", wintypes.HANDLE, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p,
         wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p)
_declare(user32, "SetThreadDesktop", wintypes.BOOL, wintypes.HANDLE)
_declare(user32, "EnumDesktopWindows", wintypes.BOOL, wintypes.HANDLE, EnumWindowsProc, wintypes.LPARAM)
_declare(user32, "EnumChildWindows", wintypes.BOOL, wintypes.HWND, EnumWindowsProc, wintypes.LPARAM)
_declare(user32, "IsWindowVisible", wintypes.BOOL, wintypes.HWND)
_declare(user32, "GetClassNameW", ctypes.c_int, wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
_declare(user32, "PostMessageW", wintypes.BOOL, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
_declare(user32, "SendMessageTimeoutW", ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
         ctypes.c_void_p, wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t))


class SmokeFailure(Exception):
    pass


def _checked(value):
    if not value:
        raise ctypes.WinError(ctypes.get_last_error())
    return value


class HiddenApp:
    """One run of the exe on the hidden desktop, ended with everything it started."""

    def __init__(self, desktop_name, exe, *arguments):
        self.job = _checked(kernel32.CreateJobObjectW(None, None))
        limits = JobLimits(LimitFlags=JOB_KILL_ON_CLOSE)
        _checked(kernel32.SetInformationJobObject(
            self.job, JOB_EXTENDED_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits)
        ))
        startup = StartupInfo(cb=ctypes.sizeof(StartupInfo), lpDesktop=desktop_name)
        self.process = ProcessInformation()
        command = ctypes.create_unicode_buffer(" ".join([f'"{exe}"', *arguments]))
        _checked(kernel32.CreateProcessW(
            str(exe), command, None, None, False, CREATE_SUSPENDED | CREATE_NO_WINDOW, None,
            str(exe.parent), ctypes.byref(startup), ctypes.byref(self.process),
        ))
        # The one-file exe starts a second process, so both have to be in the job.
        if not kernel32.AssignProcessToJobObject(self.job, self.process.hProcess):
            error = ctypes.WinError(ctypes.get_last_error())
            kernel32.TerminateProcess(self.process.hProcess, 1)
            raise error
        kernel32.ResumeThread(self.process.hThread)

    def wait(self, seconds):
        """Return the exit code, or None while the app is still running."""
        if kernel32.WaitForSingleObject(self.process.hProcess, int(seconds * 1000)) != WAIT_OBJECT_0:
            return None
        code = wintypes.DWORD()
        _checked(kernel32.GetExitCodeProcess(self.process.hProcess, ctypes.byref(code)))
        return code.value

    def __enter__(self):
        return self

    def __exit__(self, *_details):
        for handle in (self.job, self.process.hThread, self.process.hProcess):
            kernel32.CloseHandle(handle)


def _window_text(handle):
    buffer = ctypes.create_unicode_buffer(2048)
    copied = ctypes.c_size_t()
    user32.SendMessageTimeoutW(
        handle, WM_GETTEXT, len(buffer), buffer, SMTO_ABORTIFHUNG, 2000, ctypes.byref(copied)
    )
    return buffer.value


def _visible_windows(desktop):
    """Return (handle, class name, title) for every visible window on a desktop."""
    found = []

    @EnumWindowsProc
    def collect(handle, _parameter):
        if user32.IsWindowVisible(handle):
            name = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(handle, name, len(name))
            found.append((handle, name.value, _window_text(handle)))
        return True

    user32.EnumDesktopWindows(desktop, collect, 0)
    return found


def _dialog_text(handle):
    parts = []

    @EnumWindowsProc
    def collect(child, _parameter):
        text = _window_text(child).strip()
        if text:
            parts.append(text)
        return True

    user32.EnumChildWindows(handle, collect, 0)
    return " | ".join(parts)


def check_dialogs(windows):
    for handle, class_name, title in windows:
        if class_name == "#32770":
            raise SmokeFailure(f"the exe stopped at a message box: {title}: {_dialog_text(handle)}")


def check_version(desktop, desktop_name, exe):
    with HiddenApp(desktop_name, exe, "--version") as app:
        deadline = time.monotonic() + START_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            code = app.wait(0.25)
            if code == 0:
                return
            if code is not None:
                raise SmokeFailure(f"--version ended with exit code {code}")
            check_dialogs(_visible_windows(desktop))
        raise SmokeFailure(f"--version didn't finish in {START_TIMEOUT_SECONDS} seconds")


def check_window(desktop, desktop_name, exe):
    with HiddenApp(desktop_name, exe) as app:
        deadline = time.monotonic() + START_TIMEOUT_SECONDS
        main_window = None
        while main_window is None:
            code = app.wait(0.25)
            if code is not None:
                raise SmokeFailure(f"the exe ended with exit code {code} before its window opened")
            windows = _visible_windows(desktop)
            check_dialogs(windows)
            main_window = next(
                (handle for handle, class_name, title in windows
                 if class_name == "TkTopLevel" and title.startswith("AppList")),
                None,
            )
            if main_window is None and time.monotonic() > deadline:
                raise SmokeFailure(f"no AppList window opened in {START_TIMEOUT_SECONDS} seconds")

        code = app.wait(SETTLE_SECONDS)
        if code is not None:
            raise SmokeFailure(f"the window opened, then the exe ended with exit code {code}")
        check_dialogs(_visible_windows(desktop))
        _checked(user32.PostMessageW(main_window, WM_CLOSE, 0, 0))
        code = app.wait(CLOSE_TIMEOUT_SECONDS)
        if code is None:
            raise SmokeFailure(f"the window didn't close in {CLOSE_TIMEOUT_SECONDS} seconds")
        if code != 0:
            raise SmokeFailure(f"closing the window ended with exit code {code}")


def main(arguments):
    if len(arguments) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    exe = Path(arguments[0]).resolve()
    if not exe.is_file():
        print(f"Smoke test failed: {exe} doesn't exist", file=sys.stderr)
        return 1

    desktop_name = f"AppListSmoke{os.getpid()}"
    desktop = _checked(user32.CreateDesktopW(desktop_name, None, None, 0, GENERIC_ALL, None))
    # Window messages only reach the desktop this thread is on.
    _checked(user32.SetThreadDesktop(desktop))

    with tempfile.TemporaryDirectory(prefix="applist-smoke-", ignore_cleanup_errors=True) as sandbox:
        # Keep the exe away from the real settings, and let its unpack folder go with the sandbox.
        for name in ("APPDATA", "LOCALAPPDATA", "TEMP", "TMP"):
            os.environ[name] = sandbox
        try:
            check_version(desktop, desktop_name, exe)
            print("--version: OK")
            check_window(desktop, desktop_name, exe)
            print("window opens and closes: OK")
        except SmokeFailure as failure:
            print(f"Smoke test failed: {failure}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
