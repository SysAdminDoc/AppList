import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from applist import APP_VERSION, ledger
from applist.cli import run_cli
from applist.constants import SCAN_SOURCES, SCAN_STEPS
from applist.exports import redact_diagnostics
from applist.models import SCAN_CANCELLED, Application, ScanDiagnostic, ScanResult
from applist.scanner import ApplicationScanner, describe_failure
from applist.ui import AppListWindow

UTC = r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$"
COLLECTORS = {
    "registry": "scan_registry", "store": "scan_store_apps", "program_files": "scan_program_files",
    "chocolatey": "scan_chocolatey", "scoop": "scan_scoop", "pip": "scan_pip", "startup": "scan_startup_items",
    "portable": "scan_portable_apps", "drivers": "scan_drivers", "features": "scan_windows_features",
    "wsl": "scan_wsl_distros", "services": "scan_services", "scheduled_tasks": "scan_scheduled_tasks",
    "provisioned": "scan_provisioned_packages",
}
# What Windows PowerShell and PowerShell 7 wrote for these on 2026-12-23.
NEEDS_ELEVATION = (
    "Get-AppxProvisionedPackage : The requested operation requires elevation.\r\n"
    "At line:1 char:66\r\n"
    "+ ...  Text.UTF8Encoding $false; Get-AppxProvisionedPackage -Online | Selec ...\r\n"
    "+                                ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\r\n"
    "    + CategoryInfo          : NotSpecified: (:) [Get-AppxProvisionedPackage], COMException\r\n"
    "    + FullyQualifiedErrorId : Microsoft.Dism.Commands.GetAppxProvisionedPackageCommand\r\n \r\n"
)
NO_SUCH_COMMAND = (
    "\x1b[31;1mGet-NoSuchThing: \x1b[31;1mThe term 'Get-NoSuchThing' is not recognized as a name of a cmdlet, "
    "function, script file, or executable program.\x1b[0m\r\n"
)


def make_scanner(**collectors):
    """A scanner whose collectors find nothing, apart from the ones given by source."""
    scanner = ApplicationScanner()
    for key, name in COLLECTORS.items():
        setattr(scanner, name, collectors.get(key, list))
    return scanner


def scan(administrator=True, options=None, **collectors):
    scanner = make_scanner(**collectors)
    with mock.patch("applist.scanner.is_administrator", return_value=administrator), redirect_stderr(StringIO()):
        return scanner.scan(**{"skip_network": True, "skip_hashing": True, "skip_last_used": True, **(options or {})})


def rows(count):
    return lambda: [Application(name=f"App {number}") for number in range(count)]


class AppDataTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        patcher = mock.patch.dict("os.environ", APPDATA=folder.name)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.path = self.root / "AppList" / "scan-ledger.json"


class EvidenceTests(unittest.TestCase):
    """What a scan writes down about each source."""

    def test_every_step_says_when_it_ran_and_what_it_covers(self):
        def cancel():
            raise AssertionError("never runs")

        result = scan(options={"include_sources": {"registry", "winget"}}, registry=rows(3), store=cancel)
        record = ledger.build_record(result)

        self.assertEqual([entry["key"] for entry in record["sources"]], list(SCAN_STEPS))
        self.assertEqual([entry["source"] for entry in record["sources"]], list(SCAN_STEPS.values()))
        self.assertTrue(all(entry["scope"] for entry in record["sources"]))
        found = {entry["key"]: entry for entry in record["sources"]}
        for stamp in (record["started"], record["ended"], found["registry"]["started"], found["registry"]["ended"]):
            self.assertRegex(stamp, UTC)
        self.assertLessEqual(record["started"], found["registry"]["started"])
        self.assertLessEqual(found["registry"]["started"], found["registry"]["ended"])
        self.assertLessEqual(found["registry"]["ended"], record["ended"])
        self.assertEqual(
            {key: found[key]["coverage_reason"] for key in ("registry", "store", "winget", "hashing")},
            {"registry": "Read without problems", "store": "It was left out of this scan",
             "winget": "Network lookups were turned off for this scan", "hashing": "It was left out of this scan"},
        )
        self.assertEqual((found["store"]["status"], found["store"]["started"]), ("skipped", ""))
        self.assertEqual(
            (record["collector_version"], record["status"], record["problem"], record["application_count"]),
            (APP_VERSION, "complete", "", 3),
        )

    def test_a_cancelled_scan_tells_partway_from_never_started(self):
        def store():
            scanner.cancel()
            return []

        scanner = make_scanner(registry=rows(2), store=store)
        record = ledger.build_record(scanner.scan())
        reasons = [entry["coverage_reason"] for entry in record["sources"]]

        self.assertEqual(reasons[:3], [
            "Read without problems", "The scan was cancelled partway through it", "The scan was cancelled before it got here",
        ])
        self.assertEqual(set(reasons[2:]), {"The scan was cancelled before it got here"})
        self.assertEqual((record["status"], record["problem"]), ("cancelled", SCAN_CANCELLED))

    def test_a_failure_and_missing_rights_and_a_partial_read_each_have_a_reason(self):
        def partial():
            scanner._log_warning("One key was locked")
            return rows(2)()

        def denied():
            scanner._log_warning("Provisioned packages exited with code 1")
            return []

        for administrator, expected in ((False, "It needs administrator rights"), (True, "Nothing could be read from it")):
            scanner = make_scanner(
                registry=mock.Mock(side_effect=OSError("registry denied")), services=partial, provisioned=denied, drivers=denied,
            )
            with self.subTest(administrator=administrator), redirect_stderr(StringIO()), \
                    mock.patch("applist.scanner.is_administrator", return_value=administrator):
                result = scanner.scan(skip_network=True, skip_hashing=True, skip_last_used=True)
                reasons = {d.key: (d.status, d.coverage_reason) for d in result.diagnostics}
                self.assertEqual(reasons["registry"], ("failed", "An error stopped it"))
                self.assertEqual(reasons["services"], ("warning", "Part of it couldn't be read"))
                self.assertEqual(reasons["drivers"], ("warning", "Nothing could be read from it"))
                self.assertEqual(reasons["provisioned"], ("warning", expected))

    def test_a_package_manager_that_is_not_there_is_not_a_failure(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict("os.environ", {"ProgramData": tmp, "SCOOP": tmp, "PATH": "", "LOCALAPPDATA": tmp}), \
                mock.patch("applist.scanner.system_path", side_effect=lambda *parts: os.path.join(tmp, *parts)):
            scanner = ApplicationScanner()
            for key in ("chocolatey", "scoop", "wsl"):
                self.assertEqual(scanner._run_diagnostic_step(key, getattr(scanner, COLLECTORS[key])), [])
        self.assertEqual([(d.status, d.coverage_reason) for d in scanner.scan_diagnostics], [
            ("ok", "Chocolatey isn't on this PC"), ("ok", "Scoop isn't set up for this user"), ("ok", "WSL isn't on this PC"),
        ])

    def test_drivers_features_and_wsl_say_when_they_could_not_be_read(self):
        for key in ("drivers", "features", "wsl"):
            with self.subTest(key=key), redirect_stderr(StringIO()):
                scanner = ApplicationScanner()
                with mock.patch.object(scanner, "_run_command", side_effect=subprocess.SubprocessError("It broke")):
                    scanner._run_diagnostic_step(key, getattr(scanner, COLLECTORS[key]))
                (diagnostic,) = scanner.scan_diagnostics
                self.assertEqual(diagnostic.status, "warning")
                self.assertIn("It broke", diagnostic.warnings[0])


class CommandTests(unittest.TestCase):
    """What a scan keeps about the programs it runs."""

    def run_python(self, code, timeout=60, label="Contoso inventory"):
        scanner = ApplicationScanner()

        def collect():
            scanner._run_command([sys.executable, "-c", code], timeout=timeout, label=label)
            return []

        with redirect_stderr(StringIO()) as printed:
            scanner._run_diagnostic_step("drivers", collect)
        (diagnostic,) = scanner.scan_diagnostics
        everything = printed.getvalue() + json.dumps(diagnostic.to_dict())
        self.assertNotIn("PrivateScript", everything)
        self.assertNotIn(os.path.dirname(sys.executable).replace("\\", "\\\\"), everything)
        (command,) = diagnostic.commands
        self.assertEqual(command["program"], Path(sys.executable).stem)
        self.assertEqual(command["timeout_seconds"], timeout)
        return diagnostic, command

    def test_a_finished_program_leaves_its_time_and_exit_code(self):
        diagnostic, command = self.run_python("import time; time.sleep(0.05)  # PrivateScript")
        self.assertEqual((command["outcome"], command["return_code"]), ("finished", 0))
        self.assertGreater(command["duration_seconds"], 0.04)
        self.assertEqual((diagnostic.status, diagnostic.warnings), ("ok", []))

    def test_a_slow_program_is_named_without_its_script(self):
        diagnostic, command = self.run_python("import time; time.sleep(60)  # PrivateScript", timeout=0.2)
        self.assertEqual((command["outcome"], command["return_code"]), ("timed out", None))
        self.assertEqual(diagnostic.warnings, ["Contoso inventory took longer than 0.2 seconds"])

        # Most collectors catch the timeout themselves and list nothing.
        diagnostic = ScanDiagnostic("Drivers", "warning", key="drivers", warnings=["Slow"], commands=[command])
        self.assertEqual(ApplicationScanner._coverage_reason(diagnostic), "A program it asked took too long")

    def test_a_windows_error_code_is_shown_the_way_people_search_for_it(self):
        diagnostic, command = self.run_python(f"import os; os._exit({0x8A150002 - 2 ** 32})  # PrivateScript")
        self.assertEqual((command["outcome"], command["return_code"]), ("finished", 0x8A150002))
        self.assertEqual(diagnostic.warnings, ["Contoso inventory exited with code 0x8A150002 and didn't say why"])

    def test_a_missing_program_is_recorded_too(self):
        scanner = ApplicationScanner()
        with redirect_stderr(StringIO()):
            scanner._run_diagnostic_step(
                "drivers", lambda: scanner._run_command(["contoso-no-such-tool", "PrivateScript"], timeout=5)
            )
        (diagnostic,) = scanner.scan_diagnostics
        self.assertEqual(diagnostic.commands[0]["outcome"], "not found")
        self.assertEqual(diagnostic.warnings, ["contoso-no-such-tool isn't on this PC"])

    def test_an_error_keeps_its_message_and_drops_the_script(self):
        def failed(stderr="", stdout="", code=1):
            return describe_failure("Store", subprocess.CompletedProcess([], code, stdout, stderr))

        elevation = "Store exited with code 1: Get-AppxProvisionedPackage : The requested operation requires elevation."
        self.assertEqual(failed(NEEDS_ELEVATION), elevation)
        for position in ("In Zeile:1 Zeichen:66", "Au caractère Ligne:1 : 66", "En línea: 1 Carácter: 66", "発生場所 行:1 文字:66"):
            self.assertEqual(failed(NEEDS_ELEVATION.replace("At line:1 char:66", position)), elevation)
        self.assertEqual(
            failed(NO_SUCH_COMMAND),
            "Store exited with code 1: Get-NoSuchThing: The term 'Get-NoSuchThing' is not recognized as a name of a "
            "cmdlet, function, script file, or executable program.",
        )
        # wsl.exe explains itself on its normal output, and a half-written inventory isn't an explanation.
        self.assertEqual(failed(stdout="No installed\r\n\r\ndistributions.\r\n", code=0xFFFFFFFF),
                         "Store exited with code 0xFFFFFFFF: No installed distributions.")
        self.assertEqual(failed(stdout='[{"Name": "Contoso"'), "Store exited with code 1 and didn't say why")
        self.assertLess(len(failed("x " * 5000)), 600)


class PrivacyTests(unittest.TestCase):
    def test_passwords_and_tokens_never_reach_a_warning(self):
        cases = {
            "Can't reach https://mia:hunter2hunter2@pypi.contoso.com/simple/": "Can't reach https://<hidden>@pypi.contoso.com/simple/",
            "GET https://contoso.com/a.json?sig=hunter2hunter2&x=1 failed": "GET https://contoso.com/a.json?<hidden> failed",
            "Authorization: Bearer hunter2hunter2": None,
            "bearer hunter2hunter2 was refused": "bearer <hidden> was refused",
            'proxy_password="hunter2hunter2", port 80': 'proxy_password="<hidden>", port 80',
            "API-KEY: hunter2hunter2": "API-KEY: <hidden>",
            "tool --token hunter2hunter2 --verbose": "tool --token <hidden> --verbose",
        }
        for text, expected in cases.items():
            with self.subTest(text=text), redirect_stderr(StringIO()) as printed:
                scanner = ApplicationScanner()
                scanner._run_diagnostic_step("pip", lambda: scanner._log_warning(text) or [])
                scanner._run_diagnostic_step("pip", mock.Mock(side_effect=OSError(text)))
                shown = [warning for d in scanner.scan_diagnostics for warning in d.warnings]
                self.assertEqual(len(shown), 2)
                self.assertNotIn("hunter2", printed.getvalue() + "".join(shown))
                if expected:
                    self.assertEqual(shown, [expected, expected])

    def test_ordinary_messages_stay_as_they_are(self):
        for text in (
            "Chocolatey package git: Version not found in nuspec",
            '"winget list --details" took longer than 90 seconds. Run it in a terminal, then scan again.',
            "Drivers exited with code 5: Access is denied. (See https://aka.ms/pnputil)",
            "Secret Santa Planner couldn't be measured",
        ):
            self.assertEqual(ledger.hide_secrets(text), text)

    def test_the_ledger_leaves_out_the_account_and_the_pc(self):
        account = {"USERPROFILE": r"C:\Users\User", "USERNAME": "User", "COMPUTERNAME": "OFFICE"}
        with mock.patch.dict("os.environ", account):
            self.assertEqual(
                ledger.clean_text("User needs rights:\r\n c:\\users\\user\\Tools, D:\\Homes\\user\\x, office\\USER, Office 2024"),
                r"User needs rights: %USERPROFILE%\Tools, D:\Homes\%USERNAME%\x, %COMPUTERNAME%\%USERNAME%, Office 2024",
            )

    def test_errors_are_bounded(self):
        self.assertEqual(len(ledger.clean_text("word " * 500)), 300)
        self.assertTrue(ledger.clean_text("word " * 500).endswith("..."))
        warnings = ledger.clean_warnings([f"Warning {number}" for number in range(1300)])
        self.assertEqual((len(warnings), warnings[0], warnings[-1]), (21, "Warning 0", "1,280 more like these"))
        self.assertEqual(ledger.clean_warnings(["One"]), ["One"])

    def test_a_redacted_export_keeps_no_warning_text(self):
        diagnostic = ScanDiagnostic("Drivers", "warning", warnings=["Private"], key="drivers", commands=[{"program": "pnputil"}])
        (redacted,) = redact_diagnostics([diagnostic])
        self.assertNotIn("Private", json.dumps(redacted.to_dict()))
        self.assertEqual(redacted.commands, [{"program": "pnputil"}])


class LedgerTests(AppDataTest):
    def test_a_source_remembers_when_it_last_worked(self):
        first = ledger.add_to_ledger(scan(services=rows(40), drivers=rows(5)))
        self.assertIsNone(first["sources"][0]["last_good"])
        ended = {entry["key"]: entry["ended"] for entry in first["sources"]}

        # Left out, then broken, then far too short: the good scan stays the one to compare with.
        left_out = ledger.add_to_ledger(scan(options={"include_sources": {"registry"}}))
        self.assertNotIn("the last time it worked", ledger.describe_record(left_out))
        broken = scan(services=mock.Mock(side_effect=OSError("denied")), drivers=rows(5))
        failed = ledger.describe_record(ledger.add_to_ledger(broken))
        self.assertIn(f"It found 40 rows the last time it worked, {ended['services']}", failed)
        self.assertEqual(failed.count("the last time it worked"), 1)

        short = ledger.add_to_ledger(scan(services=rows(19), drivers=rows(3)))
        services = next(entry for entry in short["sources"] if entry["key"] == "services")
        self.assertEqual(services["last_good"], {"ended": ended["services"], "row_count": 40})
        self.assertIn("It found 40 rows the last time it worked", ledger.describe_record(short))
        self.assertEqual(ledger.describe_record(short).count("the last time it worked"), 1)

        after = ledger.add_to_ledger(scan(services=rows(20)))
        services = next(entry for entry in after["sources"] if entry["key"] == "services")
        self.assertEqual(services["last_good"]["row_count"], 19)
        self.assertEqual([len(scan["sources"]) for scan in ledger.read_ledger()], [len(SCAN_STEPS)] * 5)

    def test_a_warning_with_no_rows_does_not_count_as_working(self):
        for found, expected in ((0, None), (4, 4)):
            diagnostic = ScanDiagnostic("Drivers", "warning", found, key="drivers", ended="2026-12-23T01:02:03.000Z")
            last_good = ledger.build_record(ScanResult([], [diagnostic]))["last_good"]
            self.assertEqual(last_good.get("drivers", {}).get("row_count"), expected)

    def test_only_the_newest_scans_stay(self):
        self.path.parent.mkdir()
        old = [{"ended": str(number)} for number in range(ledger.LEDGER_SCANS)]
        ledger.write_ledger(old, str(self.path))
        ledger.add_to_ledger(ScanResult([], [], ended="new"))
        ended = [scan["ended"] for scan in ledger.read_ledger()]
        self.assertEqual((len(ended), ended[0], ended[-1]), (50, "1", "new"))

    def test_a_damaged_ledger_is_set_aside(self):
        self.path.parent.mkdir()
        for damage in ('{"scans": [', "[]", '{"scans": ["text"]}'):
            with self.subTest(damage=damage):
                self.path.write_text(damage, encoding="utf-8")
                self.assertRaises(ValueError, ledger.read_ledger)
                ledger.add_to_ledger(ScanResult([], []))
                self.assertEqual(len(ledger.read_ledger()), 1)
                self.assertEqual(Path(f"{self.path}.damaged").read_text(encoding="utf-8"), damage)

    def test_a_failed_save_leaves_the_ledger_whole(self):
        ledger.add_to_ledger(ScanResult([], [], ended="first"))
        before = self.path.read_bytes()
        with mock.patch("applist.ledger.json.dump", side_effect=OSError("The disk is full")):
            self.assertRaises(OSError, ledger.add_to_ledger, ScanResult([], []))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual([entry.name for entry in self.path.parent.iterdir()], [self.path.name])
        with mock.patch.dict("os.environ", APPDATA=""):
            self.assertRaises(OSError, ledger.add_to_ledger, ScanResult([], []))

    def test_the_text_has_everything_the_record_does(self):
        command = {"program": "powershell", "outcome": "finished", "return_code": 0x80070005,
                   "duration_seconds": 3.21, "timeout_seconds": 60}
        slow = {"program": "wsl", "outcome": "timed out", "return_code": None, "duration_seconds": 15.0, "timeout_seconds": 15}
        diagnostics = [
            ScanDiagnostic("Scan", "failed", warnings=["The scan failed: boom. This inventory is partial."]),
            ScanDiagnostic("Services", "warning", 1200, 3.4567, ["One key was locked"], "services", "This PC",
                           "2026-12-23T01:02:03.000Z", "2026-12-23T01:02:06.457Z", "Part of it couldn't be read", [command, slow]),
        ]
        result = ScanResult([Application(name="A")], diagnostics, "The scan failed: boom",
                            started="2026-12-23T01:02:00.000Z", ended="2026-12-23T01:03:00.000Z")
        with mock.patch("applist.ledger.is_administrator", return_value=False):
            text = ledger.describe_record(ledger.build_record(result))
        self.assertEqual(text, "\n".join((
            f"AppList {APP_VERSION}, without administrator rights",
            "Started 2026-12-23T01:02:00.000Z, ended 2026-12-23T01:03:00.000Z (UTC)",
            "The scan failed: boom. Applications: 1",
            "",
            "⚠ Services: warning (1,200 rows) [3.457s]",
            "    This PC. Part of it couldn't be read.",
            "    Ran powershell: finished with exit code 0x80070005 in 3.2s (limit 60s)",
            "    Ran wsl: timed out in 15.0s (limit 15s)",
            "    One key was locked",
            "",
        )))


class CommandLineTests(AppDataTest):
    def run_export(self, scanner, *arguments):
        out = self.root / "apps.json"
        with mock.patch("applist.cli.ApplicationScanner", return_value=scanner), \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err:
            code = run_cli(["--export", "json", "-o", str(out), "--skip-network", *arguments])
        return code, err.getvalue()

    def test_exports_and_policy_checks_are_recorded(self):
        policy = self.root / "policy.txt"
        policy.write_text("App 0\n", encoding="utf-8")
        report = self.root / "diagnostics.json"
        self.assertEqual(self.run_export(make_scanner(registry=rows(2)), "--emit-diagnostics", str(report))[0], 0)
        with mock.patch("applist.cli.ApplicationScanner", return_value=make_scanner(registry=rows(3))), \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(run_cli(["--compliance", str(policy), "--skip-network"]), 0)

        scans = ledger.read_ledger()
        self.assertEqual([(entry["application_count"], entry["status"]) for entry in scans], [(2, "complete"), (3, "complete")])
        self.assertRegex(scans[0]["started"], UTC)
        written = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual({name: scans[0][name] for name in written["scan"]}, written["scan"])
        self.assertEqual(written["scan"]["collector_version"], APP_VERSION)
        self.assertEqual([d["key"] for d in written["diagnostics"]], list(SCAN_STEPS))

    def test_a_scan_that_breaks_or_is_stopped_is_recorded_too(self):
        for error, status in ((RuntimeError("boom"), "failed"), (KeyboardInterrupt(), "cancelled")):
            with self.subTest(status=status):
                scanner = make_scanner(registry=rows(1), store=mock.Mock(side_effect=error))
                if status == "failed":
                    scanner._apply_bloatware_flags = mock.Mock(side_effect=error)
                with self.assertRaises(type(error)):
                    self.run_export(scanner)
                record = ledger.read_ledger()[-1]
                self.assertEqual(record["status"], status)
                self.assertEqual({entry["key"]: entry["status"] for entry in record["sources"]}["store"], status)

    def test_an_export_works_without_the_ledger_and_says_so(self):
        (self.root / "AppList").write_text("in the way", encoding="utf-8")
        code, err = self.run_export(make_scanner(registry=rows(1)))
        self.assertEqual(code, 0)
        self.assertIn("this scan isn't in the scan ledger", err)
        self.assertTrue((self.root / "apps.json").exists())


class PanelTests(AppDataTest):
    """The window's diagnostics report, with the widgets left out."""

    def window(self, result):
        window = mock.Mock(shown_scan=result, scan_diagnostics=result.diagnostics, report_scans=[], report_file_stem="Log")
        for name in ("_save_scan_log", "_show_diagnostics", "_show_report", "_save_report"):
            setattr(window, name, getattr(AppListWindow, name).__get__(window))
        window._save_scan_log(result)
        return window

    def save(self, window, name):
        window.report_text.get.return_value = "the text on screen"
        path = self.root / name
        with mock.patch("applist.ui.filedialog.asksaveasfilename", return_value=str(path)) as ask, mock.patch("applist.ui.messagebox"):
            window._save_report()
        return path, [kind for kind, _pattern in ask.call_args.kwargs["filetypes"]]

    def test_the_report_shows_this_scan_and_saves_the_whole_ledger(self):
        self.window(scan(services=rows(40)))
        window = self.window(scan(services=rows(2)))
        window._show_diagnostics()

        text = window.report_text.insert.call_args.args[1]
        self.assertIn("⚠ Services: warning (2 rows)", text)
        self.assertIn("It found 40 rows the last time it worked", text)
        self.assertIn("Scans in it: 2", text)

        path, kinds = self.save(window, "ledger.json")
        self.assertIn("JSON Files", kinds)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["scans"], ledger.read_ledger())
        self.assertEqual(self.save(window, "ledger.txt")[0].read_text(encoding="utf-8"), "the text on screen")

        # Another report has no scans to save.
        window._show_report("Before vs After", "", "AppList_Comparison")
        path, kinds = self.save(window, "comparison.json")
        self.assertNotIn("JSON Files", kinds)
        self.assertEqual(path.read_text(encoding="utf-8"), "the text on screen")

    def test_the_report_opens_when_the_ledger_cannot_be_saved(self):
        (self.root / "AppList").write_text("in the way", encoding="utf-8")
        window = self.window(scan(services=rows(3)))
        window._show_diagnostics()
        text = window.report_text.insert.call_args.args[1]
        self.assertIn("✓ Services: ok (3 rows)", text)
        self.assertIn("The scan ledger couldn't be saved:", text)
        self.assertEqual(len(window.report_scans), 1)

    def test_the_scan_log_beside_it_is_clean_too(self):
        result = scan(registry=rows(1))
        result.diagnostics[0].warnings.append(rf"{os.environ['USERPROFILE']}\Tools " + "x" * 900)
        self.window(result)
        log = json.loads((self.root / "AppList" / "last_scan.json").read_text(encoding="utf-8"))
        (warning,) = log["diagnostics"][0]["warnings"]
        self.assertTrue(warning.startswith(r"%USERPROFILE%\Tools"))
        self.assertEqual(len(warning), 300)

    def test_winget_ids_kept_from_the_last_scan_have_their_own_reason(self):
        from applist.scanner import keep_known_winget_ids

        key = r"HKEY_LOCAL_MACHINE\Contoso"
        before = ScanResult([Application(name="Contoso", uninstall_registry_key=key, winget_id="Contoso.Tool")], [])
        after = ScanResult([Application(name="Contoso", uninstall_registry_key=key)], [
            ScanDiagnostic(SCAN_SOURCES["winget"], "ok", key="winget", coverage_reason="Read without problems"),
        ])
        self.assertEqual(keep_known_winget_ids(after, before), 1)
        self.assertEqual(after.diagnostics[0].coverage_reason, "winget listed no packages")


if __name__ == "__main__":
    unittest.main()
