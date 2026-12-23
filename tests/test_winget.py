import unittest
from pathlib import Path
from unittest import mock

from applist import winget
from applist.models import Application
from applist.scanner import ApplicationScanner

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

    def scan(self, answers, version="v1.30.320"):
        """Return the scanned row, the winget step's warnings and the commands it ran."""
        commands = []

        def run(command, **_options):
            commands.append(command)
            if command == ["winget", "--version"]:
                return mock.Mock(returncode=0, stdout=version)
            if command[0] != "winget":
                return mock.Mock(returncode=0, stdout="")
            key = next(key for key in ("--upgrade-available", "pin", "list") if key in command)
            answer = answers.get(key, "")
            if isinstance(answer, BaseException):
                raise answer
            code, text = answer if isinstance(answer, tuple) else (0, answer)
            return mock.Mock(returncode=code, stdout=text)

        scanner = ApplicationScanner()
        row = Application(name="Contoso Alpha", version="1.0.0", source="Registry")
        with mock.patch.object(scanner, "scan_registry", return_value=[row]), \
                mock.patch.object(scanner, "_run_command", side_effect=run), \
                mock.patch("applist.scanner.sys.stderr"):
            scanner.scan_all({"registry", "winget"}, skip_hashing=True, skip_last_used=True)
        warnings = [w for d in scanner.scan_diagnostics if d.source.startswith("winget") for w in d.warnings]
        return row, warnings, commands

    def test_an_update_reaches_the_row(self):
        row, warnings, commands = self.scan({"list": self.LIST, "--upgrade-available": self.UPGRADE})

        self.assertEqual(row.winget_id, "Contoso.Alpha")
        self.assertEqual(row.upgrade_available, "Update Available (1.2.0)")
        self.assertEqual(warnings, [])
        self.assertFalse([command for command in commands if "--output" in command])

    def test_english_output_is_asked_for_only_where_winget_knows_the_option(self):
        for version, expected in (("v1.30.320", True), ("v2.0.1", True), ("v1.29.380", False), ("", False)):
            with self.subTest(version):
                _, _, commands = self.scan({"list": self.LIST}, version)
                listing = [command for command in commands if command[0] == "winget" and len(command) > 2]
                self.assertEqual(len(listing), 3)
                for command in listing:
                    self.assertEqual("--output-locale" in command, expected, command)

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
