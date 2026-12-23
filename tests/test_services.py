import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import applist.scanner as scanner_module
from applist import services
from applist.commands import removal_action, system_path
from applist.exports import diff_json_snapshots, write_csv_export, write_json_export
from applist.models import Application
from applist.scanner import ApplicationScanner
from applist.services import read_service_states, resolve_text
from tests.test_scanner import FakeWinreg

SERVICES = r"SYSTEM\CurrentControlSet\Services"


def service(kind=0x10, start=3, image=r"C:\Fabrikam\svc.exe", **values):
    return {"Type": kind, "Start": start, "ImagePath": image, **values}


class ServiceTests(unittest.TestCase):
    def scan(self, registry, states=None):
        """Scan made-up services, and fail if that starts any program."""
        scanner = ApplicationScanner()
        warnings = []
        reader = mock.Mock(side_effect=states) if isinstance(states, Exception) else mock.Mock(return_value=states or {})
        with mock.patch.object(scanner_module, "winreg", FakeWinreg(registry)), \
                mock.patch.object(scanner_module, "read_service_states", reader), \
                mock.patch.object(scanner, "_log_warning", warnings.append), \
                mock.patch.object(scanner_module.subprocess, "Popen", side_effect=AssertionError("started a program")):
            apps = scanner.scan_services()
        return {app.service_name: app for app in apps}, warnings

    def test_services_come_from_the_registry(self):
        rows, warnings = self.scan({SERVICES: {
            "Fabrikam": service(0x10, 2, r'"%SystemRoot%\Fab rikam\svc.exe" /run "C:\x.exe"', DisplayName="Fabrikam Updater"),
            "Shared": service(0x120, 4, r"%SystemRoot%\system32\svchost.exe -k netsvcs -p", DisplayName="Fabrikam Updater"),
            "Odd.Path": service(0x10, 3, r"C:\Fabrikam\odd.service", DisplayName="@C:\\no such\\file.dll,-1"),
            "NoName": service(0x210, 9),
            "Disk": service(0x1, 0, r"System32\drivers\disk.sys", DisplayName="Disk Driver"),
            "NotAService": {},
            "Broken": service("sixteen", 3, DisplayName="Broken"),
        }}, {"fabrikam": "Running", "shared": "Stopped"})

        windows = system_path("").rstrip("\\").rpartition("\\")[0]
        self.assertEqual(warnings, [])
        self.assertEqual({
            short: (app.name, app.architecture, app.consistency_status, app.executable_path) for short, app in rows.items()
        }, {
            "Fabrikam": ("Fabrikam Updater", "Auto", "Running", rf"{windows}\Fab rikam\svc.exe"),
            "Shared": ("Fabrikam Updater", "Disabled", "Stopped", rf"{windows}\system32\svchost.exe"),
            "Odd.Path": ("Odd.Path", "Manual", "", r"C:\Fabrikam\odd.service"),
            "NoName": ("NoName", "", "", r"C:\Fabrikam\svc.exe"),
        })
        self.assertTrue(all(app.app_type == app.source == "Service" and not app.winget_id for app in rows.values()))

    def test_services_are_disabled_not_deleted(self):
        rows, _ = self.scan({SERVICES: {"O'Neil$(calc)": service(DisplayName="O'Neil Sync")}})

        app = rows["O'Neil$(calc)"]
        self.assertEqual(app.uninstall_command, "Set-Service -Name 'O''Neil$(calc)' -StartupType Disabled")
        self.assertEqual(
            removal_action(app).script, "Set-Service -Name 'O''Neil$(calc)' -StartupType Disabled -ErrorAction Stop"
        )

    def test_a_per_user_service_is_one_row_that_keeps_its_name(self):
        """Windows copies these for each sign-in, with a new ending every time."""
        rows, _ = self.scan({SERVICES: {
            "CDPUserSvc": service(0x60, 2), "CDPUserSvc_1f3a9": service(0xE0, 2), "CDPUserSvc_77b01": service(0xE0, 2),
            "PenService": service(0x60), "PenService_1f3a9": service(0xE0),
            "Idle": service(0x50), "Idle_notes": service(0x10),
        }}, {
            "cdpusersvc_1f3a9": "Stopped", "cdpusersvc_77b01": "Running", "penservice_1f3a9": "Stopped",
            "idle_notes": "Paused",
        })

        self.assertEqual({short: app.consistency_status for short, app in rows.items()}, {
            "CDPUserSvc": "Running", "PenService": "Stopped", "Idle": "", "Idle_notes": "Paused",
        })

    def test_services_are_listed_when_windows_wont_say_which_ones_run(self):
        rows, warnings = self.scan({SERVICES: {"Fabrikam": service()}}, OSError("access denied"))
        self.assertEqual(list(rows), ["Fabrikam"])
        self.assertIn("which services are running", warnings[0])

        rows, warnings = self.scan({})
        self.assertEqual(rows, {})
        self.assertIn("Service scan failed", warnings[0])

    def test_one_locked_service_does_not_hide_the_rest(self):
        class Locked(FakeWinreg):
            def OpenKey(self, key, name, *args):
                if name == "Locked":
                    raise PermissionError("no")
                return super().OpenKey(key, name, *args)

        with mock.patch(f"{__name__}.FakeWinreg", Locked):
            rows, warnings = self.scan({SERVICES: {"Locked": service(), "Open": service()}})
        self.assertEqual(list(rows), ["Open"])
        self.assertEqual(warnings, ["1 services couldn't be read from the registry."])

    def test_windows_answers_in_pages(self):
        whole = read_service_states()
        self.assertEqual(whole["rpcss"], "Running")  # nothing works without this one
        with mock.patch.object(services, "_BUFFER_SIZE", 8192):
            self.assertEqual(read_service_states().keys(), whole.keys())

    def test_names_behind_a_reference_are_read(self):
        name = resolve_text(r"@%SystemRoot%\system32\shell32.dll,-21769")  # "Desktop" in English
        self.assertTrue(name)
        self.assertNotIn("@", name)
        self.assertEqual(resolve_text("@oem7.inf,%name%;Fabrikam; Pen Service"), "Fabrikam; Pen Service")
        self.assertEqual(resolve_text("Plain @ name"), "Plain @ name")
        self.assertEqual(resolve_text("@"), "")

        # A bare file name must not load a DLL that sits in the current folder.
        with mock.patch.object(services.ctypes, "WinDLL") as shlwapi:
            shlwapi.return_value.SHLoadIndirectString.return_value = 1
            self.assertEqual(resolve_text("@fabrikam.dll,-100"), "")
        asked = shlwapi.return_value.SHLoadIndirectString.call_args.args[0].value
        self.assertEqual(asked, f"@{system_path('fabrikam.dll')},-100")

    def test_an_export_from_before_still_compares_equal(self):
        rows, _ = self.scan({SERVICES: {"Fabrikam": service(DisplayName="Fabrikam Updater"), "CDPUserSvc": service(0x60)}})
        old = [
            Application(name=name, app_type="Service", source="Service", winget_id=short, executable_path="svc.exe -k")
            for name, short in (("Fabrikam Updater", "Fabrikam"), ("CDPUserSvc_1f3a9", "CDPUserSvc_1f3a9"), ("Gone", "Gone"))
        ]
        self.assertEqual(rows["Fabrikam"].identity_key, old[0].identity_key)
        with tempfile.TemporaryDirectory() as tmp:
            for redacted in (False, True):
                with self.subTest(redacted=redacted):
                    before, after = Path(tmp) / "old.json", Path(tmp) / "new.json"
                    write_json_export(old, str(before), redacted=redacted)
                    write_json_export(list(rows.values()), str(after), redacted=redacted)
                    diff = diff_json_snapshots(str(before), str(after))
                    self.assertEqual([app["name"] for app in diff["removed"]], ["Gone"])
                    self.assertEqual((diff["added"], diff["version_changed"]), ([], []))

    def test_the_service_name_has_a_column_and_is_redacted(self):
        app = Application(name="Sync", app_type="Service", service_name="Sync_rich", bloatware="OEM Bloatware")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"USERNAME": "rich"}):
            path = Path(tmp) / "apps.csv"
            write_csv_export([app], str(path))
            with path.open(encoding="utf-8-sig", newline="") as f:
                row = next(csv.DictReader(f))
            self.assertEqual((row["Service Name"], row["Winget ID"], row["Bloatware"]), ("Sync_rich", "", "OEM Bloatware"))

            write_json_export([app], str(path), redacted=True)
            saved = json.loads(path.read_text(encoding="utf-8"))["applications"][0]
            self.assertEqual(saved["service_name"], "Sync_<REDACTED_USER>")


if __name__ == "__main__":
    unittest.main()
