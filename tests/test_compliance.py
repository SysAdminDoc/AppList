import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from applist import compliance
from applist.cli import run_cli
from applist.compliance import check_requirements, install_scope, read_requirements
from applist.models import Application, ScanDiagnostic

MACHINE_KEY = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Tool"
USER_KEY = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\Tool"


def tool(**fields):
    defaults = {"name": "Contoso Tool 24.1", "publisher": "Contoso, Ltd.", "version": "24.1", "source": "HKLM64",
                "architecture": "64-bit", "uninstall_registry_key": MACHINE_KEY, "winget_id": "Contoso.Tool"}
    return Application(**{**defaults, **fields})


def check(entry, *apps):
    return check_requirements([entry], apps)["results"][0]


def setUpModule():
    """Every scan goes into the scan ledger. Keep these ones out of the real one."""
    folder = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(folder.cleanup)
    patcher = mock.patch.dict("os.environ", APPDATA=folder.name)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


class ReadTests(unittest.TestCase):
    def test_text_lists_come_in_every_encoding_windows_writes(self):
        text = "Contoso Tool\r\n\r\n  # a comment\r\n  Café.App  \r\n"
        for encoding in ("utf-8", "utf-8-sig", "utf-16"):
            with self.subTest(encoding):
                self.assertEqual(read_requirements(text.encode(encoding), False), ["Contoso Tool", "Café.App"])

    def test_a_json_policy_is_a_list_or_has_one_under_required(self):
        entries = ["Contoso Tool", {"id": "Contoso.Tool", "min_version": "24"}]
        for data in (entries, {"required": entries, "owner": "IT"}):
            self.assertEqual(read_requirements(json.dumps(data).encode(), True), entries)

    def test_a_policy_that_cannot_be_used_says_which_entry_and_why(self):
        for entry, words in (
            ({"name": "Tool", "min_version": "latest"}, ("entry 2", '"Tool"', "min_version", '"latest"')),
            ({"name": "Tool", "max_version": "1.0.2k"}, ("max_version", '"1.0.2k"')),
            ({"name": "Tool", "min_version": "1..2"}, ("min_version", '"1..2"')),
            ({"name": "Tool", "min_version": "1" * 30}, ("min_version",)),
            ({"name": "Tool", "min_version": ">=1.2"}, ("min_version", '">=1.2"')),
            ({"name": "Tool", "min_version": 1.1}, ("text in quotes", "min_version")),
            ({"name": "Tool", "min_version": "2.10", "max_version": "2.9"}, ("2.10", "above", "2.9")),
            ({"name": "Tool", "minVersion": "1"}, ("unknown field", "minVersion", "min_version")),
            ({"name": "Tool", "source": "sideload"}, ("source", "sideload", "registry", "HKCU")),
            ({"name": "Tool", "scope": "global"}, ("scope", "global", "machine, user")),
            ({"name": "Tool", "architecture": "sparc"}, ("architecture", "sparc", "x64")),
            ({"publisher": "Contoso"}, ('"name" or an "id"',)),
            ({"name": " "}, ("text in quotes", "name")),
            ("  ", ("empty",)),
            (7, ("name or an object",)),
        ):
            with self.subTest(entry), self.assertRaises(ValueError) as caught:
                read_requirements(json.dumps(["Fine", entry]).encode(), True)
            for word in words:
                self.assertIn(word, str(caught.exception))

    def test_a_file_without_requirements_is_not_a_pass(self):
        for raw, is_json in ((b"# nothing yet\n", False), (b"", False), (b"[]", True), (b"{}", True),
                             (b'{"apps": ["Tool"]}', True), (b'"Tool"', True), (b"[", True), (b"\xff\xfe\xfa", False)):
            with self.subTest(raw), self.assertRaises(ValueError):
                read_requirements(raw, is_json)


class CheckTests(unittest.TestCase):
    def test_versions_compare_by_number(self):
        for installed, limit, order in (
            ("24.1", "24.0", 1), ("24.0", "24", 0), ("24.0.0.0", "24.0", 0), ("9.0", "10.0", -1), ("1.10", "1.9", 1),
            ("v2.3.1", "2.3.1", 0), ("26.06 (x64)", "26.06", 0), ("1.2.3+45", "1.2.3", 0), ("7.1.1-47", "7.1.1.40", 1),
            ("2.0-beta1", "2.0", -1), ("2.0 RC 1", "2.0", -1), ("3.9.1rc1", "3.9.1", -1), ("3.9.1b2", "3.9.1", -1),
            ("2.0.1-beta1", "2.0", 1), ("1.0.2k", "1.0.2", 1), ("1.0.2k", "1.0.3", -1), ("2.0 Release", "2.0", 0),
        ):
            with self.subTest(installed=installed, limit=limit):
                app = tool(version=installed)
                meets = [check({"id": "Contoso.Tool", field: limit}, app)["status"] == "present"
                         for field in ("min_version", "max_version")]
                self.assertEqual(meets, [order >= 0, order <= 0])

    def test_a_version_that_cannot_be_compared_never_passes(self):
        for version, words in (("", "not recorded"), ("Unknown", "Unknown"), ("r12", "r12"), ("1" * 40, "compared"),
                               ("1." + "2" * 40, "compared")):
            for field in ("min_version", "max_version"):
                with self.subTest(version=version, field=field):
                    result = check({"id": "Contoso.Tool", field: "1"}, tool(version=version))
                    self.assertEqual(result["status"], "not_compliant")
                    self.assertIn(words, result["reason"])

    def test_each_condition_passes_or_fails_with_its_reason(self):
        for condition, good, bad, reason in (
            ({"publisher": "contoso*"}, {}, {"publisher": "Fabrikam"}, "publisher is Fabrikam, not contoso*"),
            ({"publisher": "Contoso, Ltd."}, {}, {"publisher": ""}, "publisher is not recorded, not Contoso, Ltd."),
            ({"publisher": "*"}, {}, {"publisher": ""}, "publisher is not recorded, not *"),
            ({"min_version": "24.1"}, {}, {"version": "24.0.9"}, "version 24.0.9 is older than 24.1"),
            ({"max_version": "24.1"}, {}, {"version": "24.1.1"}, "version 24.1.1 is newer than 24.1"),
            ({"source": "registry"}, {}, {"source": "Portable"}, "source is Portable and winget, not registry"),
            ({"source": "hklm64"}, {}, {"source": "HKLM32"}, "source is HKLM32 and winget, not hklm64"),
            ({"source": "winget"}, {}, {"winget_match": "name"}, "source is HKLM64, not winget"),
            ({"source": "choco"}, {"chocolatey_id": "tool"}, {}, "source is HKLM64 and winget, not choco"),
            ({"scope": "machine"}, {}, {"uninstall_registry_key": USER_KEY}, "scope is user, not machine"),
            ({"architecture": "64-bit"}, {}, {"architecture": "32-bit"}, "architecture is 32-bit, not 64-bit"),
            ({"architecture": "x86"}, {"architecture": "32-bit"}, {"architecture": "User"}, "architecture is not recorded, not x86"),
            ({"architecture": "ARM64"}, {"architecture": "Arm64"}, {"architecture": "x64"}, "architecture is x64, not ARM64"),
        ):
            entry = {"id": "Contoso.Tool", **condition}
            with self.subTest(entry):
                passed = check(entry, tool(**good))
                self.assertEqual((passed["status"], passed["matches"][0]["meets"]), ("present", True))
                self.assertIn(f"{next(iter(condition)).split('_')[-1]}", passed["reason"])
                failed = check(entry, tool(**bad))
                self.assertEqual((failed["status"], failed["reason"]), ("not_compliant", f"installed, but {reason}"))

    def test_names_and_ids_match_whole_values_with_stars_for_the_rest(self):
        service = Application(name="Fabrikam Updater", app_type="Service", service_name="FabSvc")
        store = Application(name="Paint", app_type="Store App", package_family="Microsoft.Paint_8wekyb3d8bbwe")
        package = tool(chocolatey_id="contoso-tool.install")
        for entry, app, matches in (
            ("contoso.tool", tool(), True), ("Contoso Tool 24.1", tool(), True), ("Contoso Tool", tool(), False),
            ("Contoso Tool*", tool(), True), ({"name": "Contoso Tool"}, tool(), False), ({"name": "*TOOL*"}, tool(), True),
            ({"name": "Contoso.Tool"}, tool(), False), ({"id": "Contoso.Too?"}, tool(), False), ({"id": "Contoso.Tool"}, tool(winget_id="ContosoXTool"), False),
            ({"id": "Contoso.Tool", "name": "Other*"}, tool(), False), ({"id": "Contoso.Tool", "name": "Contoso*"}, tool(), True),
            ({"id": "contoso-tool.install"}, package, True), ({"id": "fabsvc"}, service, True), ("fabsvc", service, True),
            ({"id": "microsoft.paint_8wekyb3d8bbwe"}, store, True), ("*", Application(name="Anything"), True),
        ):
            with self.subTest(entry=entry, app=app.name):
                self.assertEqual(bool(check(entry, app)["matches"]), matches)

    def test_an_id_that_only_the_name_suggests_says_so(self):
        self.assertIn("(name match)", check("Contoso.Tool", tool(winget_match="name"))["reason"])
        self.assertNotIn("(name match)", check("Contoso.Tool", tool())["reason"])

    def test_one_good_install_is_enough_and_the_others_are_explained(self):
        report = check_requirements(
            [{"id": "Contoso.Tool", "min_version": "24"}, {"id": "Contoso.Tool", "min_version": "30"}, "Gamma"],
            [tool(version="22.0"), tool(version="24.1")],
        )
        first, second, third = report["results"]
        self.assertEqual([m["meets"] for m in first["matches"]], [False, True])
        self.assertIn("22.0 is older than 24", first["matches"][0]["reason"])
        self.assertEqual([r["status"] for r in report["results"]], ["present", "not_compliant", "missing"])
        self.assertEqual((report["present"], report["not_compliant"], report["missing"]), (["Contoso.Tool"], ["Contoso.Tool"], ["Gamma"]))
        self.assertEqual([install["version"] for install in report["installs"]["Contoso.Tool"]], ["24.1"])
        self.assertFalse(report["compliant"])
        self.assertTrue(check_requirements(["Contoso.Tool"], [tool()])["compliant"])
        self.assertFalse(check_requirements([{"id": "Contoso.Tool", "min_version": "30"}], [tool()])["compliant"])
        self.assertIn("nothing installed", third["reason"])

    def test_scope_comes_from_where_windows_keeps_the_program(self):
        profile = {"USERPROFILE": r"C:\Users\Sam"}
        for app, scope in (
            (tool(), "machine"), (tool(uninstall_registry_key=USER_KEY), "user"),
            (Application(name="A", entry_path=USER_KEY.replace("Uninstall", "Run")), "user"),
            (Application(name="A", app_type="Store App"), "user"), (Application(name="A", app_type="Service"), "machine"),
            (Application(name="A", app_type="Provisioned Package"), "machine"),
            (Application(name="A", install_location=r"c:\users\sam\scoop\apps\a"), "user"),
            (Application(name="A", install_location=r"%USERPROFILE%\a"), "user"),
            (Application(name="A", install_location=r"C:\Users\Samantha\a"), "machine"),
            (Application(name="A", install_location=r"C:\Program Files\A"), "machine"),
            (Application(name="A", app_type="Scheduled Task", entry_path=r"\Vendor\A"), ""), (Application(name="A"), ""),
        ):
            with self.subTest(app.location or app.app_type), mock.patch.dict("os.environ", profile):
                self.assertEqual(install_scope(app), scope)

    def test_the_architectures_a_registry_row_answers_to(self):
        self.assertIn("x86", compliance._ARCHITECTURES["32-bit"])
        self.assertEqual(check({"id": "Contoso.Tool", "architecture": "64-bit"}, tool(architecture="x64"))["status"], "present")
        self.assertEqual(check({"id": "Contoso.Tool", "architecture": "arm64"}, tool())["status"], "not_compliant")


class CommandLineTests(unittest.TestCase):
    def run_check(self, content, *arguments, apps=(), failed=(), name="policy.json"):
        with tempfile.TemporaryDirectory() as tmp:
            policy, report = Path(tmp) / name, Path(tmp) / "report.json"
            policy.write_text(content, encoding="utf-8")
            scanner = mock.MagicMock()
            scanner.scan_all.return_value = list(apps)
            scanner.scan_diagnostics = [ScanDiagnostic(source="Drivers", status="ok"), *failed]
            out, err = StringIO(), StringIO()
            with mock.patch("applist.cli.ApplicationScanner", return_value=scanner), redirect_stdout(out), redirect_stderr(err):
                code = run_cli(["--compliance", str(policy), "-o", str(report), *arguments])
            return code, out.getvalue(), err.getvalue(), json.loads(report.read_text(encoding="utf-8")) if report.exists() else None, scanner

    def test_the_report_names_each_install_and_the_reason(self):
        policy = json.dumps([{"name": "Contoso*", "min_version": "24"}, {"name": "Contoso*", "min_version": "30"}, "Gamma"])
        code, out, _err, report, _scanner = self.run_check(policy, apps=[tool()])
        self.assertEqual(code, 1)
        for line in ("1/3 requirements met", "MISSING (1):", "NOT COMPLIANT (1):", "PRESENT (1):", "+ Contoso* (24.1)",
                     "fail: Contoso Tool 24.1 [HKLM64]: version 24.1 is older than 30",
                     "pass: Contoso Tool 24.1 [HKLM64]: name matches; version 24.1 is at least 24"):
            self.assertIn(line, out)
        match = report["results"][1]["matches"][0]
        self.assertEqual((match["name"], match["scope"], match["meets"]), ("Contoso Tool 24.1", "machine", False))
        self.assertEqual(self.run_check('["Contoso.Tool"]', apps=[tool()])[0], 0)

    def test_a_file_that_cannot_be_used_stops_before_the_scan(self):
        code, _out, err, report, scanner = self.run_check('[{"name": "Tool", "min_version": "latest"}]')
        self.assertEqual((code, report), (2, None))
        self.assertIn("latest", err)
        scanner.scan_all.assert_not_called()
        with redirect_stderr(StringIO()):
            self.assertEqual(run_cli(["--compliance", "no-such-file.txt"]), 2)

    def test_an_unknown_include_is_an_error_here_too(self):
        with self.assertRaises(SystemExit) as stopped:
            self.run_check('["Tool"]', "--include", "registri")
        self.assertEqual(stopped.exception.code, 2)

    def test_missing_apps_come_with_what_the_scan_left_out(self):
        failed = [ScanDiagnostic(source="Windows Registry", status="failed")]
        _code, out, _err, report, _scanner = self.run_check('["Tool"]', failed=failed)
        self.assertIn("Couldn't scan Windows Registry", out)
        self.assertEqual(report["failed_sources"], ["Windows Registry"])
        for arguments, warned in ((["--include", "registry"], True), (["--skip-network"], True), ([], False)):
            with self.subTest(arguments):
                self.assertEqual("winget was left out" in self.run_check('["Tool"]', *arguments)[1], warned)
        self.assertNotIn("winget was left out", self.run_check('["Contoso.Tool"]', "--skip-network", apps=[tool()])[1])

    def test_a_report_that_cannot_be_written_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "file"
            blocker.touch()
            code, _out, err, _report, _scanner = self.run_check('["Contoso.Tool"]', "-o", str(blocker / "report.json"), apps=[tool()])
        self.assertEqual(code, 2)
        self.assertIn("Can't write", err)


if __name__ == "__main__":
    unittest.main()
