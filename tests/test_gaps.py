"""Restore files say which sources the scan behind them couldn't read."""

import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import applist.scanner as scanner_module
from applist import ledger
from applist.cli import run_cli
from applist.constants import SCAN_SOURCES
from applist.exports import (
    describe_gaps,
    write_choco_export,
    write_pip_requirements_export,
    write_powershell_export,
    write_restore_bundle_export,
    write_winget_export,
)
from applist.models import Application, ScanDiagnostic, ScanResult
from applist.scanner import ApplicationScanner, ScanCommandTimeout
from applist.ui import AppListWindow
from tests.test_ledger import COLLECTORS, AppDataTest, make_scanner, rows
from tests.test_scanner import FakeWinreg

APPS = [
    Application(name="Alpha", winget_id="Acme.Alpha", version="1.0"),
    Application(name="requests", version="2.32.3", app_type="Python Package"),
    Application(name="git", version="2.45.0", app_type="Chocolatey"),
]
WHOLE = "All captured applications have a package-manager restore path in this bundle."
LXSS = r"Software\Microsoft\Windows\CurrentVersion\Lxss"


def warning_for(key):
    return f"WARNING: The scan couldn't fully read {SCAN_SOURCES[key]}, so apps may be missing here."


def scan_without(key, problem):
    """Scan with one source that raises problem and nothing else to report."""
    def broken(*_args):
        raise problem

    if key == "winget":
        scanner = make_scanner()
        scanner._read_winget_details = broken
    else:
        scanner = make_scanner(**{key: broken})
        scanner._read_winget_details = lambda: [{"Id": "Acme.Alpha", "Name": "Alpha", "Version": "1.0", "LocalId": ""}]
        scanner._build_upgrade_map = scanner._build_pin_map = dict
    with redirect_stderr(StringIO()):
        return scanner.scan(skip_hashing=True, skip_last_used=True)


class RestoreFileTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def bundle(self, diagnostics, apps=APPS):
        """Write a bundle and return the first thing each of its restore files says, by source, and its report."""
        folder = self.root / "bundle"
        write_restore_bundle_export(apps, str(folder), diagnostics, overwrite=True)
        script = (folder / "restore-commands.ps1").read_text(encoding="utf-8-sig")
        first = {
            "winget": next(iter(json.loads((folder / "winget-packages.json").read_text(encoding="utf-8")).items()))[1],
            "pip": (folder / "requirements.txt").read_text(encoding="utf-8").splitlines()[0],
            "chocolatey": (folder / "packages.config").read_text(encoding="utf-8").partition("<packages>")[2].strip(),
        }
        return first, script, (folder / "unmatched-skipped.md").read_text(encoding="utf-8")

    def test_every_source_that_fails_is_named(self):
        for key in SCAN_SOURCES:
            for problem, reason in (
                (OSError("It broke"), "An error stopped it."),
                (ScanCommandTimeout("Contoso inventory", ["contoso"], 30), "An error stopped it."),
            ):
                with self.subTest(source=key, problem=type(problem).__name__):
                    result = scan_without(key, problem)
                    self.assertEqual([d.key for d in result.diagnostics if d.incomplete], [key])
                    warning = f"{warning_for(key)} {reason}"
                    first, script, report = self.bundle(result.diagnostics)
                    self.assertTrue(report.startswith(f"# Unmatched and Skipped Applications\n\n> {warning}\n\n"), report)
                    self.assertNotIn(WHOLE, report)
                    self.assertIn("couldn't read everything", report)
                    for source, text in first.items():
                        self.assertEqual(warning in text, source == key, text)
                    # The script runs what the other files hold, so it opens with their sources.
                    self.assertEqual(f"# {warning}" in script.splitlines()[:3], key in first, script[:400])

                    path = self.root / "install.ps1"
                    write_powershell_export(APPS, str(path), result.diagnostics)
                    opening = path.read_text(encoding="utf-8-sig").splitlines()[:3]
                    self.assertEqual(f"# {warning}" in opening, key in {*first, "scoop"}, opening)
                    self.assertEqual(
                        describe_gaps(result.diagnostics, "bundle"),
                        f"The scan couldn't fully read {SCAN_SOURCES[key]}, so apps may be missing.",
                    )

    def test_a_scan_that_read_everything_adds_nothing(self):
        diagnostics = [ScanDiagnostic(name, "ok", row_count=1, key=key) for key, name in SCAN_SOURCES.items()]
        # A step after the sources can't hide an app, and neither can a source someone left out.
        diagnostics += [
            ScanDiagnostic("Directory size measurement", "failed", key="sizes"),
            ScanDiagnostic("Drivers", "skipped", key="drivers"),
        ]
        first, script, report = self.bundle(diagnostics)
        self.assertNotIn("WARNING", "".join(first.values()) + script + report)
        self.assertIn(WHOLE, report)
        self.assertEqual(describe_gaps(diagnostics, "bundle"), "")

    def test_what_counts_as_a_gap(self):
        slow = [{"program": "winget", "outcome": "timed out"}]
        done = [{"program": "winget", "outcome": "finished"}]
        for incomplete, diagnostic in (
            (True, ScanDiagnostic("winget", "failed")),
            (True, ScanDiagnostic("winget", "cancelled", row_count=5)),
            (True, ScanDiagnostic("winget", "warning")),
            (True, ScanDiagnostic("winget", "warning", row_count=5, commands=slow)),
            (True, ScanDiagnostic("winget", "warning", row_count=5, dropped=True)),
            (False, ScanDiagnostic("winget", "warning", row_count=5, commands=done)),
            (False, ScanDiagnostic("winget", "ok", commands=done)),
            (False, ScanDiagnostic("winget", "skipped")),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.assertIs(diagnostic.incomplete, incomplete)
                self.assertEqual(bool(describe_gaps([diagnostic], "winget")), incomplete)

    def test_files_still_load_with_a_warning_in_them(self):
        diagnostics = [ScanDiagnostic(SCAN_SOURCES[key], "failed", key=key) for key in ("winget", "pip", "chocolatey")]
        paths = [self.root / name for name in ("winget.json", "requirements.txt", "packages.config")]
        write_winget_export(APPS, str(paths[0]), diagnostics)
        write_pip_requirements_export(APPS, str(paths[1]), diagnostics)
        write_choco_export(APPS, str(paths[2]), diagnostics)
        package = json.loads(paths[0].read_text(encoding="utf-8"))["Sources"][0]["Packages"][0]
        self.assertEqual(package["PackageIdentifier"], "Acme.Alpha")
        lines = paths[1].read_text(encoding="utf-8").splitlines()
        self.assertEqual([line for line in lines if not line.startswith("#")], ["requests==2.32.3"])
        self.assertEqual([package.get("id") for package in ET.parse(paths[2]).getroot()], ["git"])

    def test_nothing_to_export_names_the_source_too(self):
        diagnostics = [ScanDiagnostic(name, "failed", key=key) for key, name in SCAN_SOURCES.items()]
        for writer, keys in (
            (write_winget_export, ("winget",)),
            (write_pip_requirements_export, ("pip",)),
            (write_choco_export, ("chocolatey",)),
            (write_powershell_export, ("winget", "chocolatey", "scoop", "pip")),
        ):
            with self.subTest(writer=writer.__name__), self.assertRaises(ValueError) as caught:
                writer([Application(name="By hand")], str(self.root / "file"), diagnostics)
            self.assertCountEqual(str(caught.exception).splitlines()[1:], [warning_for(key) for key in keys])

    def test_a_long_list_of_gaps_is_cut_short(self):
        names = list(SCAN_SOURCES.values())
        for count, expected in (
            (2, "Windows Registry and Microsoft Store"),
            (4, "Windows Registry, Microsoft Store, Program Files and Chocolatey"),
            (5, "Windows Registry, Microsoft Store, Program Files and 2 more sources"),
        ):
            diagnostics = [ScanDiagnostic(name, "failed") for name in names[:count]]
            self.assertEqual(
                describe_gaps(diagnostics, "bundle"), f"The scan couldn't fully read {expected}, so apps may be missing."
            )


class EmptyAnswerTests(unittest.TestCase):
    """A program that ends well but says nothing hasn't answered."""

    def run_source(self, key, **answer):
        scanner = ApplicationScanner()
        answer = mock.Mock(**{"returncode": 0, "stdout": "", "stderr": "", **answer})
        with redirect_stderr(StringIO()), mock.patch.object(scanner, "_run_command", return_value=answer):
            scanner._run_diagnostic_step(key, getattr(scanner, COLLECTORS[key]))
        return scanner.scan_diagnostics[0]

    def test_an_empty_answer_is_a_gap(self):
        for key in ("store", "drivers", "features", "scheduled_tasks", "provisioned"):
            for silence in ("", " \r\n"):
                with self.subTest(source=key, silence=silence):
                    diagnostic = self.run_source(key, stdout=silence)
                    self.assertIn("gave an empty answer", "".join(diagnostic.warnings))
                    self.assertTrue(diagnostic.incomplete)

    def test_an_empty_list_is_an_answer(self):
        for key in ("store", "features", "scheduled_tasks", "provisioned"):
            with self.subTest(source=key), mock.patch("applist.scanner.is_administrator", return_value=True):
                diagnostic = self.run_source(key, stdout="[\r\n\r\n]\r\n")
                self.assertEqual((diagnostic.status, diagnostic.warnings), ("ok", []))

    def test_only_provisioned_packages_need_an_administrator(self):
        with mock.patch("applist.scanner.is_administrator", return_value=False):
            reasons = {key: self.run_source(key, stdout="[]").coverage_reason for key in ("features", "provisioned")}
        self.assertEqual(reasons, {"features": "Read without problems", "provisioned": "It needs administrator rights"})

    def test_winget_saying_nothing_is_a_gap(self):
        scanner = make_scanner()
        silent = mock.Mock(returncode=0, stdout="", stderr="")
        with redirect_stderr(StringIO()), mock.patch.object(scanner, "_run_command", return_value=silent):
            result = scanner.scan(skip_hashing=True, skip_last_used=True)
        (diagnostic,) = [d for d in result.diagnostics if d.key == "winget"]
        self.assertEqual(len(diagnostic.warnings), 1, diagnostic.warnings)
        self.assertIn('"winget list" gave an empty answer', diagnostic.warnings[0])
        self.assertTrue(diagnostic.incomplete)

    def test_wsl_with_nothing_registered_is_not_a_problem(self):
        distro = {"{0a1b2c3d-1111-2222-3333-444455556666}": {"DistributionName": "Ubuntu"}}
        refused = {"returncode": 0xFFFFFFFF, "stdout": "Windows Subsystem for Linux has no installed distributions."}
        for registry, answer, words in (
            ({}, refused, ""),
            ({LXSS: {}}, refused, ""),
            ({LXSS: {"AppxInstallerCache": {}}}, {}, ""),
            ({LXSS: distro}, refused, "WSL inventory"),
            ({LXSS: distro}, {}, "gave an empty answer"),
        ):
            with self.subTest(registry=registry, answer=answer), \
                    mock.patch.object(scanner_module, "winreg", FakeWinreg(registry)):
                diagnostic = self.run_source("wsl", **answer)
                self.assertEqual(diagnostic.incomplete, bool(words))
                self.assertIn(words, "".join(diagnostic.warnings))
                if not words:
                    self.assertEqual((diagnostic.status, diagnostic.warnings), ("ok", []))
                    self.assertEqual(diagnostic.coverage_reason, "This user has no WSL distributions")

    def test_wsl_refusing_an_empty_list_is_not_reported_either(self):
        scanner = ApplicationScanner()
        run = scanner._run_command

        def refuse(_arguments, **options):
            return run([sys.executable, "-c", "raise SystemExit('There is nothing here')"], **options)

        with redirect_stderr(StringIO()) as printed, mock.patch.object(scanner, "_run_command", side_effect=refuse), \
                mock.patch.object(scanner_module, "winreg", FakeWinreg({})):
            scanner._run_diagnostic_step("wsl", scanner.scan_wsl_distros)
        self.assertEqual(scanner.scan_diagnostics[0].commands[0]["return_code"], 1)
        self.assertEqual((scanner.scan_diagnostics[0].warnings, printed.getvalue()), ([], ""))

    def test_a_pc_without_python_has_no_python_gap(self):
        scanner = ApplicationScanner()
        with redirect_stderr(StringIO()), mock.patch.object(scanner, "_find_pip_interpreter", return_value=None):
            scanner._run_diagnostic_step("pip", scanner.scan_pip)
        (diagnostic,) = scanner.scan_diagnostics
        self.assertEqual((diagnostic.status, diagnostic.coverage_reason), ("skipped", "Python isn't on this PC"))
        self.assertFalse(diagnostic.incomplete)

    def test_a_command_that_fails_in_windows_powershell_is_a_gap(self):
        """Run each script for real, with its command swapped for one Windows refuses."""
        missing = r"Get-Item C:\AppList-has-no-such-folder"
        for key, *commands in (
            ("features", "Get-CimInstance Win32_OptionalFeature", "Get-WindowsOptionalFeature -Online"),
            ("scheduled_tasks", "Get-ScheduledTask"),
            ("provisioned", "Get-AppxProvisionedPackage -Online"),
            ("store", "Get-AppxPackage"),
        ):
            with self.subTest(source=key), redirect_stderr(StringIO()):
                scanner = ApplicationScanner()
                run, scripts = scanner._run_command, []

                def run_refused(arguments, **options):
                    script = arguments[-1]
                    for command in commands:
                        self.assertEqual(script.count(command), 1)
                        script = script.replace(command, missing)
                    # The Store script asks Windows itself first.
                    scripts.append(script.replace("$manager.FindPackagesForUser('')", "@()"))
                    return run([*arguments[:-1], scripts[-1]], **options)

                with mock.patch.object(scanner, "_run_command", side_effect=run_refused):
                    scanner._run_diagnostic_step(key, getattr(scanner, COLLECTORS[key]))
                (diagnostic,) = scanner.scan_diagnostics
                self.assertEqual(diagnostic.commands[0]["return_code"], 1)
                self.assertTrue(diagnostic.warnings)
                self.assertTrue(diagnostic.incomplete)


class DropTests(unittest.TestCase):
    """A source that suddenly finds far less is marked in the scan, not just in the ledger."""

    def compare(self, before, after, key="services", status="ok", reason="Read without problems", warnings=()):
        first = ScanDiagnostic(key, "ok", row_count=before, key=key, ended="2026-12-22T09:00:00.000Z")
        second = ScanDiagnostic(key, status, row_count=after, key=key, coverage_reason=reason, warnings=list(warnings))
        record = ledger.build_record(ScanResult([], [second]), ledger.build_record(ScanResult([], [first])))
        self.assertEqual(record["sources"][0]["warnings"], second.warnings)
        self.assertEqual(record["sources"][0]["status"], second.status)
        self.assertEqual(second.last_good, {"ended": first.ended, "row_count": before})
        return second

    def test_less_than_half_is_a_gap(self):
        diagnostic = self.compare(1040, 519)
        self.assertEqual((diagnostic.status, diagnostic.dropped, diagnostic.incomplete), ("warning", True, True))
        self.assertEqual(diagnostic.warnings, ["It found 1,040 rows the last time it worked, 2026-12-22T09:00:00.000Z"])
        self.assertEqual(diagnostic.coverage_reason, "It found less than half of what it did last time")

    def test_a_drop_with_a_reason_of_its_own_keeps_it(self):
        diagnostic = self.compare(40, 0, status="failed", reason="An error stopped it", warnings=["It broke"])
        self.assertEqual((diagnostic.status, diagnostic.coverage_reason), ("failed", "An error stopped it"))
        self.assertEqual(len(diagnostic.warnings), 2)

    def test_what_is_not_a_drop(self):
        for case in (
            {"before": 40, "after": 20},
            {"before": 0, "after": 0},
            {"before": 40, "after": 0, "status": "skipped", "reason": "It was left out of this scan"},
            {"before": 40, "after": 3, "status": "cancelled", "reason": "The scan was cancelled partway through it"},
            {"before": 40, "after": 0, "key": "chocolatey", "reason": "Chocolatey isn't on this PC"},
            # How many sizes there are to measure depends on which sources were scanned.
            {"before": 400, "after": 3, "key": "sizes"},
        ):
            with self.subTest(**case):
                diagnostic = self.compare(**case)
                self.assertEqual((diagnostic.dropped, diagnostic.warnings), (False, []))
                self.assertEqual(diagnostic.status, case.get("status", "ok"))

    def test_an_edited_ledger_does_not_stop_a_scan(self):
        for last_good in ([], "text", {"services": 3}, {"services": {}}, {"services": {"row_count": "40", "ended": ""}}):
            with self.subTest(last_good=last_good):
                diagnostic = ScanDiagnostic("Services", "ok", row_count=1, key="services", coverage_reason="Read without problems")
                record = ledger.build_record(ScanResult([], [diagnostic]), {"last_good": last_good})
                self.assertFalse(diagnostic.dropped)
                self.assertEqual(record["last_good"]["services"]["row_count"], 1)


class CommandLineTests(AppDataTest):
    def export(self, export_format, scanner, name, *arguments):
        scanner._read_winget_details = lambda: None
        out = self.root / name
        with mock.patch("applist.cli.ApplicationScanner", return_value=scanner), \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err:
            code = run_cli(["--export", export_format, "-o", str(out), "--skip-hashing", "--skip-last-used", *arguments])
        return code, out, err.getvalue()

    def test_each_restore_export_repeats_the_warning(self):
        broken = mock.Mock(side_effect=OSError("It broke"))
        # A requirements file has nothing to do with Chocolatey, and the other way round.
        for export_format, key, warned in (
            ("pip", "chocolatey", False), ("choco", "pip", False), ("ps1", "scoop", True), ("bundle", "drivers", True),
        ):
            pip = [Application(name="requests", version="2.32.3", app_type="Python Package")]
            choco = [Application(name="git", version="2.45.0", app_type="Chocolatey")]
            with self.subTest(export=export_format):
                collectors = {"pip": lambda: list(pip), "chocolatey": lambda: list(choco), key: broken}
                code, out, err = self.export(export_format, make_scanner(**collectors), export_format)
                self.assertEqual(code, 0, err)
                said = f"Warning: The scan couldn't fully read {SCAN_SOURCES[key]}, so apps may be missing.\n"
                self.assertEqual(said in err, warned, err)
                file = out / "unmatched-skipped.md" if out.is_dir() else out
                self.assertEqual(warning_for(key) in file.read_text(encoding="utf-8"), warned)

    def test_its_own_source_is_named_in_the_file_and_on_screen(self):
        for export_format, key, app_type in (("pip", "pip", "Python Package"), ("choco", "chocolatey", "Chocolatey")):
            def partial():
                scanner._log_warning("Part of it broke")
                scanner._active_diagnostic.commands.append({"program": "python", "outcome": "timed out"})
                return [Application(name="requests", version="2.32.3", app_type=app_type)]

            with self.subTest(export=export_format):
                scanner = make_scanner(**{key: partial})
                code, out, err = self.export(export_format, scanner, export_format)
                self.assertEqual(code, 0, err)
                self.assertIn(f"Warning: The scan couldn't fully read {SCAN_SOURCES[key]}, so apps may be missing.\n", err)
                opening = "\n".join(out.read_text(encoding="utf-8").splitlines()[:4])
                self.assertIn(f"{warning_for(key)} A program it asked took too long.", opening)

    def test_a_drop_since_the_last_scan_reaches_the_file(self):
        packages = [Application(name=f"package{n}", version="1", app_type="Python Package") for n in range(10)]
        for count, warned in ((10, False), (4, True), (4, False)):
            scanner = make_scanner(pip=lambda: packages[:count])
            code, out, err = self.export("pip", scanner, "requirements.txt")
            self.assertEqual(code, 0, err)
            text = out.read_text(encoding="utf-8")
            self.assertEqual("It found less than half of what it did last time." in text, warned, text)
            self.assertEqual("apps may be missing" in err, warned, err)

    def test_an_export_left_empty_by_a_failure_says_why(self):
        code, out, err = self.export("winget", make_scanner(), "winget.json")
        self.assertNotEqual(code, 0)
        self.assertFalse(out.exists())
        self.assertNotIn("couldn't fully read", err)

        scanner = make_scanner(pip=mock.Mock(side_effect=OSError("It broke")))
        code, out, err = self.export("pip", scanner, "requirements.txt")
        self.assertNotEqual(code, 0)
        self.assertIn(warning_for("pip"), err)


class WindowTests(AppDataTest):
    """The window's export messages, with the widgets left out."""

    def export(self, method, apps, failed):
        window = SimpleNamespace(
            filtered_apps=apps,
            shown_scan=ScanResult(apps, [ScanDiagnostic(SCAN_SOURCES[failed], "failed", key=failed)]),
            scan_diagnostics=[ScanDiagnostic(SCAN_SOURCES[failed], "failed", key=failed)],
            redact_exports_var=SimpleNamespace(get=lambda: False),
            exact_versions_var=SimpleNamespace(get=lambda: False),
            _ensure_exportable_rows=lambda: True,
            _update_status=mock.Mock(),
        )
        path = self.root / f"{method}.file"
        path.unlink(missing_ok=True)
        with mock.patch("applist.ui.filedialog.asksaveasfilename", return_value=str(path)), \
                mock.patch("applist.ui.messagebox") as box:
            getattr(AppListWindow, method)(window)
        box.showerror.assert_not_called()
        (call,) = box.showinfo.call_args_list + box.showwarning.call_args_list
        return call.args[1], path

    def test_every_restore_export_repeats_the_warning(self):
        said = "\n\nThe scan couldn't fully read {}, so apps may be missing."
        for method, key, other in (
            ("_export_winget", "winget", "pip"), ("_export_pip", "pip", "winget"), ("_export_choco", "chocolatey", "pip"),
            ("_export_ps1", "scoop", "drivers"), ("_export_bundle", "drivers", None),
        ):
            with self.subTest(method=method):
                message, path = self.export(method, APPS, key)
                self.assertIn(said.format(SCAN_SOURCES[key]), message)
                if method != "_export_bundle":
                    self.assertIn(warning_for(key), path.read_text(encoding="utf-8"))
                if other:
                    self.assertNotIn("missing", self.export(method, APPS, other)[0])
        for method, key in (("_export_winget", "winget"), ("_export_pip", "pip"), ("_export_choco", "chocolatey")):
            with self.subTest(method=method, apps="none"):
                message, path = self.export(method, [Application(name="By hand")], key)
                self.assertIn(said.format(SCAN_SOURCES[key]), message)
                self.assertFalse(path.exists())

    def test_a_drop_shows_as_soon_as_the_scan_ends(self):
        window = mock.Mock(last_full_scan=None, last_partial_scan=None, shown_scan=None)
        window.scanner._cancelled = False
        for name in ("_on_scan_finished", "_save_scan_log"):
            setattr(window, name, getattr(AppListWindow, name).__get__(window))
        for count, expected in ((40, "Scan complete. Found 0"), (3, "Scan complete with 1 diagnostic notices")):
            result = ScanResult([], [ScanDiagnostic(
                "Services", "ok", row_count=count, key="services", coverage_reason="Read without problems"
            )])
            shown = []
            window._show_scan = lambda scan: shown.append(scan.diagnostics[0].dropped)
            window._on_scan_finished(result)
            self.assertEqual(shown, [count == 3])
            self.assertIn(expected, window._update_status.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
