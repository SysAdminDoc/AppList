"""Startup items: where Windows keeps them, and whether it starts them."""

import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import applist.scanner as scanner_module
from applist.exports import (
    write_csv_export,
    write_html_export,
    write_json_export,
    write_markdown_export,
    write_txt_export,
)
from applist.models import Application
from applist.scanner import ApplicationScanner
from applist.ui import TABLE_COLUMNS, AppListWindow

WINDOWS = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
WINDOWS32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion"
APPROVED = WINDOWS + r"\Explorer\StartupApproved"
FOLDER = r"Microsoft\Windows\Start Menu\Programs\Startup"


def switch(first_byte):
    return bytes([first_byte]) + bytes(11)


class Registry:
    """The parts of winreg a startup scan uses, over a dictionary of keys."""

    HKEY_LOCAL_MACHINE = "machine"
    HKEY_CURRENT_USER = "user"
    KEY_READ = 1
    KEY_WOW64_64KEY = 2

    def __init__(self, keys):
        self.keys = keys

    def OpenKey(self, hive, path, _reserved, access):
        # Without this flag a 32-bit Python gets the 32-bit key twice.
        assert access & self.KEY_WOW64_64KEY
        values = self.keys.get((hive, path))
        if values is None:
            raise FileNotFoundError(path)
        if isinstance(values, OSError):
            raise values
        return mock.MagicMock(__enter__=lambda _self: list(values.items()))

    def QueryInfoKey(self, key):
        return 0, len(key), 0

    def EnumValue(self, key, index):
        return *key[index], 3


class StartupStateTests(unittest.TestCase):
    def _scan(self, keys, files=()):
        scanner = ApplicationScanner()
        with tempfile.TemporaryDirectory() as tmp:
            for owner, name in files:
                (Path(tmp) / owner / FOLDER).mkdir(parents=True, exist_ok=True)
                (Path(tmp) / owner / FOLDER / name).touch()
            with mock.patch.object(scanner_module, "winreg", Registry(keys)), mock.patch.dict(
                "os.environ", {"APPDATA": str(Path(tmp) / "user"), "PROGRAMDATA": str(Path(tmp) / "machine")}
            ):
                self.apps = scanner.scan_startup_items()
        return [(app.name, app.source, app.state) for app in self.apps]

    def test_both_registry_views_are_read_and_each_key_has_its_own_switches(self):
        rows = self._scan({
            ("machine", WINDOWS + r"\Run"): {"Tray": "64.exe", "Audio": "audio.exe"},
            ("machine", WINDOWS32 + r"\Run"): {"Tray": "32.exe", "Audio": "audio32.exe"},
            ("user", WINDOWS + r"\Run"): {"Tray": "user.exe", "Audio": "audio.exe"},
            ("machine", WINDOWS + r"\RunOnce"): {"Tray": "once.exe"},
            ("machine", WINDOWS32 + r"\RunOnce"): {"Tray": "once32.exe"},
            ("user", WINDOWS + r"\RunOnce"): {"Audio": "onceuser.exe"},
            ("machine", APPROVED + r"\Run"): {"Tray": switch(3), "Audio": switch(2)},
            ("machine", APPROVED + r"\Run32"): {"Tray": switch(6), "Audio": switch(7)},
            ("user", APPROVED + r"\Run"): {"Audio": switch(3)},
        })
        self.assertEqual(rows, [
            ("Tray", "HKLM Run", "Disabled"), ("Audio", "HKLM Run", "Enabled"),
            ("Tray", "HKLM RunOnce", "Enabled"),
            ("Tray", "HKLM32 Run", "Enabled"), ("Audio", "HKLM32 Run", "Disabled"),
            ("Tray", "HKLM32 RunOnce", "Enabled"),
            ("Tray", "HKCU Run", "Enabled"), ("Audio", "HKCU Run", "Disabled"),
            ("Audio", "HKCU RunOnce", "Enabled"),
        ])
        self.assertEqual(self.apps[3].entry_path, rf"HKEY_LOCAL_MACHINE\{WINDOWS32}\Run\Tray")
        self.assertEqual(self.apps[3].uninstall_command, "32.exe")
        self.assertEqual(len({app.identity_key for app in self.apps}), len(rows))

    def test_an_entry_is_off_only_when_its_switch_says_so(self):
        states = {
            "no switch": (None, "Enabled"),
            "on": (switch(2), "Enabled"),
            "on again": (switch(6), "Enabled"),
            "off": (switch(3), "Disabled"),
            "off by Windows": (switch(7), "Disabled"),
            "off with a date": (b"\x03\x00\x00\x00" + b"\x5c" * 8, "Disabled"),
            "on with a date": (b"\x02\x00\x00\x00" + b"\x5d" * 8, "Enabled"),
            "empty": (b"", "Enabled"),
            "a number": (3, "Enabled"),
            "text": ("3", "Enabled"),
        }
        rows = self._scan({
            ("user", WINDOWS + r"\Run"): {name: "tool.exe" for name in states},
            ("user", APPROVED + r"\Run"): {
                # The registry ignores case in value names.
                name.upper(): value for name, (value, _state) in states.items() if value is not None
            },
        })
        self.assertEqual({name: state for name, _source, state in rows}, {
            name: state for name, (_value, state) in states.items()
        })

    def test_the_value_without_a_name_has_a_switch_too(self):
        rows = self._scan({
            ("user", WINDOWS + r"\Run"): {"": "tool.exe"}, ("user", APPROVED + r"\Run"): {"": switch(3)},
        })
        self.assertEqual(rows, [("(Default)", "HKCU Run", "Disabled")])

    def test_startup_folder_files_are_switched_by_file_name_per_owner(self):
        rows = self._scan({
            ("user", APPROVED + r"\StartupFolder"): {"Notes.lnk": switch(3), "Sync": switch(3)},
            ("machine", APPROVED + r"\StartupFolder"): {"sync.LNK": switch(7)},
            # Run switches don't apply to files.
            ("user", APPROVED + r"\Run"): {"Notes.cmd": switch(3)},
        }, [("user", "Notes.lnk"), ("user", "Notes.cmd"), ("user", "Sync.lnk"), ("machine", "Notes.lnk"),
            ("machine", "Sync.lnk")])
        self.assertEqual(rows, [
            ("Notes", "Startup Folder", "Enabled"), ("Notes", "Startup Folder", "Disabled"),
            ("Sync", "Startup Folder", "Enabled"),
            ("Notes", "Startup Folder", "Enabled"), ("Sync", "Startup Folder", "Disabled"),
        ])

    def test_a_key_windows_wont_show_is_reported_and_the_rest_still_listed(self):
        scanner = ApplicationScanner()
        keys = {
            ("machine", WINDOWS + r"\Run"): PermissionError("access denied"),
            ("user", WINDOWS + r"\Run"): {"Tray": "tray.exe"},
        }
        with mock.patch.object(scanner_module, "winreg", Registry(keys)), \
                mock.patch.dict("os.environ", {"APPDATA": "", "PROGRAMDATA": ""}), \
                mock.patch.object(scanner, "_log_warning") as warn:
            apps = scanner.scan_startup_items()
        self.assertEqual([app.name for app in apps], ["Tray"])
        self.assertEqual([call.args for call in warn.call_args_list], [
            (rf"Couldn't read the registry key {WINDOWS}\Run: access denied",),
        ])


class StartupReportTests(unittest.TestCase):
    def test_every_report_says_whether_an_entry_is_on(self):
        apps = [
            Application(name="Tray", app_type="Startup", state="Disabled", startup_hint="Often heavy"),
            Application(name="Notes", app_type="Desktop"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report"

            write_csv_export(apps, str(path))
            with path.open(encoding="utf-8-sig", newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual([(row["State"], row["Startup Hint"]) for row in rows], [("Disabled", "Often heavy"), ("", "")])

            write_json_export(apps, str(path))
            saved = json.loads(path.read_text(encoding="utf-8"))["applications"]
            self.assertEqual([(app["state"], app["startup_hint"]) for app in saved], [("Disabled", "Often heavy"), ("", "")])

            write_txt_export(apps, str(path))
            text = path.read_text(encoding="utf-8")
            self.assertEqual(text.count("State:            Disabled"), 1)
            self.assertEqual(text.count("State:"), 1)

            write_markdown_export(apps, str(path))
            lines = path.read_text(encoding="utf-8").splitlines()
            header = next(line for line in lines if line.startswith("| # |"))
            row = next(line for line in lines if "| Tray |" in line)
            self.assertEqual(
                dict(zip(header.split(" | "), row.split(" | ")))["State |"], "Disabled |"
            )

            write_html_export(apps, str(path))
            html = path.read_text(encoding="utf-8")
            self.assertRegex(html, r"sortTable\(18\)\">State</th>")
            self.assertEqual(html.split("<td>Tray</td>")[1].split("</tr>")[0].split("<td>")[18], "Disabled</td>")


class StartupColumnTests(unittest.TestCase):
    def test_window_rows_line_up_with_the_columns(self):
        app = Application(
            name="Tray", source="HKLM32 Run", app_type="Startup", state="Disabled", pin_status="Pinned",
            startup_hint="Often heavy",
        )
        values, _tags = AppListWindow._row_values(None, app)
        self.assertEqual(len(values), len(TABLE_COLUMNS))
        row = dict(zip(TABLE_COLUMNS, values))
        self.assertEqual(
            (row["source"], row["state"], row["pin_status"], row["startup_impact"]),
            ("HKLM32 Run", "Disabled", "Pinned", "Often heavy"),
        )

    def test_searching_and_sorting_use_the_state(self):
        apps = [Application(name=name, state=state) for name, state in (("A", "Enabled"), ("B", "Disabled"), ("C", ""))]
        window = mock.Mock(applications=apps, sort_column="state", sort_reverse=False)
        window.search_var.get.return_value = "disabled"
        window.filter_var.get.return_value = "All Types"
        window.source_filter_var.get.return_value = "All Sources"
        window.upgrade_filter_var.get.return_value = "Any Upgrade State"
        AppListWindow._apply_filters(window)
        self.assertEqual([app.name for app in window.filtered_apps], ["B"])
        window.filtered_apps = apps
        AppListWindow._apply_sort(window)
        self.assertEqual([app.name for app in window.filtered_apps], ["C", "B", "A"])


if __name__ == "__main__":
    unittest.main()
