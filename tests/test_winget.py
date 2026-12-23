import tempfile
import unittest
from pathlib import Path
from unittest import mock

import applist.scanner as scanner_module
from applist import winget
from applist.commands import install_action, removal_action
from applist.exports import write_powershell_export, write_restore_bundle_export
from applist.models import Application, ScanDiagnostic, ScanResult
from applist.scanner import ApplicationScanner, keep_known_winget_ids

SAMPLES = Path(__file__).parent / "fixtures" / "winget"


def sample(name):
    return (SAMPLES / name).read_bytes().decode("utf-8")


class WingetTextTests(unittest.TestCase):
    UPGRADES = {
        "Contoso.DiagnosticsToolkit": "4.3.1",
        "Fabrikam.MusicPlayer": "1.1.0",
        "Fabrikam.Notes": "10.0.2",
        "Contoso.CafePlanner": "2.0.1-rc1",
        "9NBLGGH00001": "3.2.0.0",
        "Tailspin.IDE": "7.1.3",
    }

    def test_upgrades_read_the_same_in_every_language(self):
        for name in ("upgrades-en.txt", "upgrades-de.txt", "upgrades-ko.txt"):
            with self.subTest(name):
                found = winget.read_packages(sample(name))

                self.assertEqual({row["Id"]: row["Available"] for row in found.packages}, self.UPGRADES)
                rows = {row["Id"]: row for row in found.packages}
                self.assertEqual(rows["Fabrikam.Notes"]["Name"], "Fabrikam  Notes")
                self.assertEqual(rows["Fabrikam.Notes"]["Version"], "10.0.1 beta")
                self.assertEqual(rows["Contoso.CafePlanner"]["Version"], "< 2.0")
                self.assertEqual(len(rows["Fabrikam.MusicPlayer"]["Name"]), 7)
                self.assertTrue(rows["Contoso.DiagnosticsToolkit"]["Name"].endswith("(64-bit) 2026"))
                self.assertEqual({row["Source"] for row in found.packages}, {"winget", "msstore"})
                self.assertEqual(found.cut_off, 0)

    def test_list_without_updates_keeps_the_source_apart(self):
        found = winget.read_packages(sample("list-no-upgrades.txt"))

        self.assertEqual(
            [(row["Id"], row["Version"], row.get("Source"), row.get("Available")) for row in found.packages],
            [
                ("Contoso.Alpha", "1.0.0", "winget", None),
                ("9NBLGGH00001", "3.1.0.0", "msstore", None),
                (r"ARP\Machine\X64\Fabrikam Local Tool", "2.5", "", None),
                (r"MSIX\Fabrikam.Photos_1.2.3.0_x64__abcdefghjkmnp", "1.2.3.0", "", None),
            ],
        )

    def test_cut_off_ids_are_counted_and_never_used(self):
        found = winget.read_packages(sample("upgrades-cut-off.txt"))

        self.assertEqual([row["Id"] for row in found.packages], ["Contoso.Alpha"])
        self.assertEqual(found.cut_off, 1)

    def test_a_row_out_of_line_is_dropped_and_not_misread(self):
        # One column to the right, this row's ID would lose its last letter.
        text = sample("upgrades-en.txt").replace(" Contoso.Diagnostics", "  Contoso.Diagnostics")

        found = winget.read_packages(text)

        expected = {key: version for key, version in self.UPGRADES.items() if "Diagnostics" not in key}
        self.assertEqual({row["Id"]: row["Available"] for row in found.packages}, expected)

        # One column to the left, and as the first row, it can't move the others.
        text = sample("list-no-upgrades.txt").replace("Contoso Alpha  ", "Contoso Alpha ", 1)

        found = winget.read_packages(text)

        self.assertEqual(len(found.packages), 3)
        self.assertEqual((found.packages[0]["Version"], found.packages[0].get("Source")), ("3.1.0.0", "msstore"))

    def test_details_say_where_each_package_is_installed(self):
        found = winget.read_details(sample("details-en.txt"))

        self.assertEqual([package["Id"] for package in found], [
            "Contoso.Agent", "Contoso.Agent", "Fabrikam.Notes", r"ARP\Machine\X64\Northwind [old]",
            "Northwind.Client", "9NBLGGH00001", "Wingtip.Browser", "Lucerne.Editor", "Contoso.VCLibs.140",
        ])
        self.assertEqual(found[0]["Version"], "1.0.0")
        self.assertEqual(found[2]["Name"], "Fabrikam Notes [beta]")
        self.assertEqual([winget.local_key(package) for package in found[:6]], [
            ("HKLM64", "{11111111-2222-3333-4444-555555555555}"),
            ("HKLM32", "contoso agent"),
            ("HKCU", "fabrikam notes"),
            ("HKLM64", "northwind [old]"),
            ("HKCU", "northwind.client_microsoft.winget.source_8wekyb3d8bbwe"),
            ("Microsoft Store", "tailspin.mediaplayer_abcdefghjkmnp"),
        ])

    def test_details_read_in_other_languages_and_for_one_package(self):
        found = winget.read_details(sample("details-de.txt"))
        self.assertEqual([(package["Version"], *winget.local_key(package)) for package in found], [
            ("1.0.0", "HKLM64", "{11111111-2222-3333-4444-555555555555}"),
            ("1.2.3.0", "Microsoft Store", "fabrikam.photos_abcdefghjkmnp"),
        ])

        alone = winget.read_details("Contoso Agent [Contoso.Agent]\nVersion: 1.0.0\n"
                                    "Publisher: Contoso [Labs]\nAvailable Upgrades:\n  winget [2.0.0]\n")
        self.assertEqual(alone, [{"Name": "Contoso Agent", "Id": "Contoso.Agent", "Version": "1.0.0"}])

    def test_a_title_that_cannot_be_read_does_not_change_the_package_before_it(self):
        text = "\n".join((
            "(1/2) Contoso Agent [Contoso.Agent]", "Version: 1.0.0",
            "(2/2) No package ID here", "Version: 9.9", r"Local Identifier: ARP\Machine\X64\Other",
        ))
        self.assertEqual(
            winget.read_details(text), [{"Name": "Contoso Agent", "Id": "Contoso.Agent", "Version": "1.0.0"}]
        )

    def test_pins_say_what_they_do(self):
        self.assertEqual(
            winget.read_pins(sample("pins.txt")),
            {"Contoso.Alpha": "Pinned", "Fabrikam.Notes": "Blocking", "Tailspin.IDE": "Gating 7.1.*"},
        )
        self.assertEqual(winget.read_pins(sample("pins-not-installed.txt")), {"Contoso.Alpha": "Blocking"})
        self.assertEqual(winget.read_pins("There are no pins configured.\n"), {})

    def test_version(self):
        self.assertEqual(winget.read_version("v1.30.320\r\n"), (1, 30, 320))
        self.assertEqual(winget.read_version("v1.9.2411-preview"), (1, 9, 2411))
        self.assertEqual(winget.read_version(""), ())


class WingetScanTests(unittest.TestCase):
    """Run the winget step of a real scan against a stand-in for winget.exe."""

    LIST = "\n".join((
        "Name          Id            Version Source",
        "------------------------------------------",
        "Contoso Alpha Contoso.Alpha 1.0.0   winget",
    ))
    UPGRADE = "\n".join((
        "Name          Id            Version Available Source",
        "----------------------------------------------------",
        "Contoso Alpha Contoso.Alpha 1.0.0   1.2.0     winget",
        "1 upgrades available.",
    ))

    def scan(self, answers, version="v1.30.320", rows=None):
        """Return the scanned row, the winget step's warnings and the commands it ran."""
        commands = []

        def run(command, **_options):
            commands.append(command)
            if command == ["winget", "--version"]:
                return mock.Mock(returncode=0, stdout=version)
            if command[0] != "winget":
                return mock.Mock(returncode=0, stdout="")
            key = next(key for key in ("--details", "--upgrade-available", "pin", "list") if key in command)
            answer = answers.get(key, "")
            if isinstance(answer, BaseException):
                raise answer
            code, text = answer if isinstance(answer, tuple) else (0, answer)
            return mock.Mock(returncode=code, stdout=text)

        scanner = ApplicationScanner()
        row = Application(name="Contoso Alpha", version="1.0.0", source="HKLM64")
        self.scanner = scanner
        with mock.patch.object(scanner, "scan_registry", return_value=[row] if rows is None else rows), \
                mock.patch.object(scanner, "_run_command", side_effect=run), \
                mock.patch("applist.scanner.sys.stderr"):
            scanner.scan_all({"registry", "winget"}, skip_hashing=True, skip_last_used=True)
        warnings = [w for d in scanner.scan_diagnostics if d.source.startswith("winget") for w in d.warnings]
        return row, warnings, commands

    @staticmethod
    def installed(name, source, key, version="1.0"):
        path = {
            "HKLM64": r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "HKLM32": r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "HKCU": r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        }[source]
        return Application(
            name=name, version=version, source=source, uninstall_registry_key=f"{path}\\{key}",
            uninstall_command="setup.exe /u",
        )

    def test_packages_join_rows_by_where_they_are_installed(self):
        rows = [
            self.installed("Contoso Agent", "HKLM64", "{11111111-2222-3333-4444-555555555555}"),
            self.installed("Contoso Agent", "HKLM32", "Contoso Agent"),
            self.installed("Fabrikam Notes [beta]", "HKCU", "Fabrikam Notes", version=""),
            self.installed("Northwind Client", "HKLM64", "Northwind [old]"),
            Application(
                name="[Store] Media Player", source="Microsoft Store", app_type="Store App",
                uninstall_command="Remove-AppxPackage Tailspin.MediaPlayer_5.0.0.0_x64__abcdefghjkmnp",
            ),
            self.installed("Lucerne Editor 7.0 (x64)", "HKLM64", "lucerne_IS1"),
            self.installed("Lucerne Editor", "HKCU", "Another program"),
        ]
        upgrades = "\n".join((
            "Name          Id            Version Available Source",
            "----------------------------------------------------",
            "Contoso Agent Contoso.Agent 1.0.0   2.0.0     winget",
        ))

        self.scan({"--details": sample("details-en.txt"), "--upgrade-available": upgrades}, rows=rows)

        self.assertEqual([(row.winget_id, row.winget_match) for row in rows], [
            ("Contoso.Agent", ""),
            ("Contoso.Agent", ""),
            ("Fabrikam.Notes", "name"),  # a plain-word key without a version
            ("", ""),  # winget has no package for this one, whatever else is called the same
            ("9NBLGGH00001", ""),
            ("Lucerne.Editor", ""),
            ("", ""),  # that package is already the row above
        ])
        # Only the older of two copies has an update.
        self.assertEqual([row.upgrade_available for row in rows[:2]], ["Update Available (2.0.0)", ""])
        added = self.scanner.applications[len(rows):]
        self.assertEqual([row.winget_id for row in added], ["Northwind.Client", "Wingtip.Browser"])

    def test_a_name_counts_only_when_one_row_has_it(self):
        listing = "\n".join((
            "Name          Id             Version Source",
            "-------------------------------------------",
            "Contoso Alpha Contoso.Alpha  1.0.0   winget",
            "Contoso Beta  Contoso.Beta   1.0.0   winget",
            "Contoso C++   Contoso.Cpp    1.0.0   winget",
            "Contoso Delta Contoso.Delta  1.0.0   winget",
            "Contoso Delta Fabrikam.Delta 1.0.0   winget",
        ))
        rows = [
            self.installed("Contoso Alpha", "HKLM64", "A"),
            self.installed("Contoso Beta", "HKLM64", "B1"),
            self.installed("Contoso Beta", "HKCU", "B2"),
            self.installed("Contoso C", "HKLM64", "C"),
            self.installed("Contoso Delta", "HKLM64", "D"),
        ]

        self.scan({"list": listing}, version="v1.9.0", rows=rows)

        self.assertEqual([(row.winget_id, row.winget_match) for row in rows], [
            ("Contoso.Alpha", "name"), ("", ""), ("", ""), ("", ""), ("", ""),
        ])

    def test_rows_that_are_not_programs_never_get_an_id(self):
        kinds = [
            ("Service", "Service"), ("Startup", "HKCU Run"), ("Scheduled Task", "Scheduled Task"),
            ("Driver", "Driver"), ("Windows Feature", "Windows Feature"), ("WSL Distro", "WSL"),
            ("Portable", "Portable"),
        ]
        for kind, source in kinds:
            with self.subTest(kind):
                row = Application(name="Contoso Alpha", app_type=kind, source=source)

                self.scan({"list": self.LIST}, rows=[row])

                self.assertEqual(row.winget_id, "")
                self.assertEqual([app.winget_id for app in self.scanner.applications[1:]], ["Contoso.Alpha"])

    def test_a_program_windows_will_not_remove_is_known_without_the_registry_scan(self):
        class Key:
            def __init__(self, values):
                self.values = values

            __enter__ = lambda self: self
            __exit__ = lambda self, *_: False

        opened = []

        def open_key(_hive, path, *_):
            opened.append(path)
            if not path.endswith("WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Wingtip Browser"):
                raise FileNotFoundError(path)
            return Key({"NoRemove": 1, "UninstallString": "setup.exe /u"})

        with mock.patch.object(scanner_module.winreg, "OpenKey", side_effect=open_key), \
                mock.patch.object(scanner_module.winreg, "QueryValueEx", side_effect=lambda key, name: (key.values[name], 1)):
            self.scan({"--details": sample("details-en.txt")}, rows=[])

        browser = next(row for row in self.scanner.applications if row.winget_id == "Wingtip.Browser")
        self.assertIn("no way to remove", removal_action(browser).note)
        self.assertEqual(
            browser.identity_key,
            Application(name="Wingtip Browser", winget_id="Wingtip.Browser", source="winget", app_type="Winget").identity_key,
        )

    def test_name_matches_are_for_a_person_to_check(self):
        sure = Application(name="Contoso Alpha", winget_id="Contoso.Alpha", source="HKLM64")
        guess = Application(
            name="Contoso Beta", winget_id="Contoso.Beta", winget_match="name", source="HKLM64",
            uninstall_registry_key=r"HKLM\...\Beta", uninstall_command="beta.exe /u",
        )
        self.assertIn("winget install --id Contoso.Alpha", install_action(sure).script)
        for action in (install_action(guess), removal_action(guess)):
            self.assertEqual(action.script, "")
            self.assertTrue(action.note.startswith("REVIEW: Contoso Beta:"))
        self.assertIn("winget install --id Contoso.Beta", install_action(guess).note)

        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "install.ps1"
            self.assertEqual(write_powershell_export([guess], str(script)), 0)
            self.assertIn("# REVIEW: Contoso Beta:", script.read_text(encoding="utf-8-sig"))
            bundle = Path(tmp) / "bundle"
            write_restore_bundle_export([sure, guess], str(bundle))
            report = (bundle / "unmatched-skipped.md").read_text(encoding="utf-8")
        self.assertIn("| Contoso Beta | Contoso.Beta |", report)
        self.assertNotIn("| Contoso Alpha |", report)

    def test_an_id_kept_from_the_last_scan_stays_a_name_match(self):
        def result(**fields):
            row = Application(name="Contoso Alpha", uninstall_registry_key="HKLM\\Alpha", **fields)
            return ScanResult([row], [ScanDiagnostic("winget", "ok")])

        outage = result()
        keep_known_winget_ids(outage, result(winget_id="Contoso.Alpha", winget_match="name"))

        self.assertEqual(
            (outage.applications[0].winget_id, outage.applications[0].winget_match), ("Contoso.Alpha", "name")
        )

    def test_an_update_reaches_the_row(self):
        row, warnings, commands = self.scan({"list": self.LIST, "--upgrade-available": self.UPGRADE})

        self.assertEqual(row.winget_id, "Contoso.Alpha")
        self.assertEqual(row.upgrade_available, "Update Available (1.2.0)")
        self.assertEqual(warnings, [])
        self.assertFalse([command for command in commands if "--output" in command])

    def test_english_output_is_asked_for_only_where_winget_knows_the_option(self):
        for version, english, details in (
            ("v1.30.320", True, True), ("v2.0.1", True, True), ("v1.29.380", False, True),
            ("v1.28.150", False, False), ("", False, False),
        ):
            with self.subTest(version):
                _, _, commands = self.scan({"list": self.LIST}, version)
                listing = [command for command in commands if command[0] == "winget" and len(command) > 2]
                self.assertEqual(len(listing), 3 + details)
                self.assertEqual(any("--details" in command for command in listing), details)
                for command in listing:
                    self.assertEqual("--output-locale" in command, english, command)

    def test_nothing_to_update_is_not_a_problem(self):
        for answer in (
            (winget.NOTHING_FOUND, "No installed package found matching input criteria."),
            "1 package(s) have pins that prevent upgrade.",
        ):
            row, warnings, _ = self.scan({"list": self.LIST, "--upgrade-available": answer})
            self.assertEqual((row.winget_id, row.upgrade_available, warnings), ("Contoso.Alpha", "", []))

    def test_problems_say_what_to_do(self):
        strange = "\n".join(("Paket | Kennung", "-" * 40, "Contoso Alpha | Contoso.Alpha"))
        failed = (0x8A15000F, "\r  - \r\nThe source data is missing.\r\n")
        for answers, words in (
            ({"--upgrade-available": strange}, ("winget list --upgrade-available", "Update App Installer")),
            ({"list": "nothing AppList knows"}, ("winget list", "Update App Installer")),
            ({"--upgrade-available": failed}, ("0x8A15000F", "The source data is missing.", "in a terminal")),
            ({"--details": failed}, ("0x8A15000F", "The source data is missing.", "in a terminal")),
            ({"--details": "nothing AppList knows"}, ("winget list --details", "Update App Installer")),
            ({"list": failed}, ("0x8A15000F", "The source data is missing.", "in a terminal")),
            ({"--upgrade-available": sample("upgrades-cut-off.txt")}, ()),
            ({"list": sample("upgrades-cut-off.txt")}, ("1 package IDs", "Update App Installer")),
            ({"list": FileNotFoundError("winget")}, ("Install App Installer",)),
        ):
            with self.subTest(answers=list(answers), words=words):
                _, warnings, _ = self.scan({"list": self.LIST, **answers})
                self.assertEqual(len(warnings), 1 if words else 0, warnings)
                for word in words:
                    self.assertIn(word, warnings[0])

    def test_client_module_is_tried_in_both_powershells(self):
        package = '{"Name": "Contoso Alpha", "Id": "Contoso.Alpha", "Source": "winget", ' \
                  '"InstalledVersion": "1.0.0", "IsUpdateAvailable": true, "AvailableVersion": "1.3.0"}'
        missing, found = mock.Mock(returncode=0, stdout=""), mock.Mock(returncode=0, stdout=package)
        for answers in ([missing, found], [FileNotFoundError("pwsh"), found]):
            scanner = ApplicationScanner()
            with mock.patch.object(scanner, "_run_command", side_effect=answers) as run_mock, \
                    mock.patch.object(scanner, "_log_warning") as warning_mock:
                packages = scanner._run_winget_client_packages()

            self.assertEqual([call.args[0][0] for call in run_mock.call_args_list], ["pwsh", "powershell"])
            self.assertEqual(packages[0]["Id"], "Contoso.Alpha")
            warning_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
