import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from applist.cli import build_cli_parser, run_cli
from applist.constants import SCAN_SOURCES, parse_include_sources


def setUpModule():
    """Every scan goes into the scan ledger. Keep these ones out of the real one."""
    folder = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(folder.cleanup)
    patcher = mock.patch.dict("os.environ", APPDATA=folder.name)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


class CliTests(unittest.TestCase):
    def test_help_names_every_source_and_group_it_accepts(self):
        help_text = " ".join(build_cli_parser().format_help().split())
        listed = help_text.split("Comma-separated sources to scan: ")[1].split(" --")[0]
        sources, groups = listed.rstrip(".").split(". Or a group: ")
        self.assertEqual(sources.split(", "), list(SCAN_SOURCES))
        for group in groups.split(", "):
            self.assertTrue(parse_include_sources(group), group)

    def test_diff_mode_writes_text_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_path = Path(tmp) / "old.json"
            new_path = Path(tmp) / "new.json"
            report_path = Path(tmp) / "report.txt"
            old_path.write_text(
                json.dumps(
                    {
                        "machine": "oldpc",
                        "generated": "2026-01-01T00:00:00",
                        "applications": [{"name": "Alpha", "version": "1.0"}],
                    }
                ),
                encoding="utf-8",
            )
            new_path.write_text(
                json.dumps(
                    {
                        "machine": "newpc",
                        "generated": "2026-01-02T00:00:00",
                        "applications": [
                            {"name": "Alpha", "version": "2.0"},
                            {"name": "Beta", "version": "1.0"},
                        ],
                    }
                ),
                encoding="utf-8",
            )

            with redirect_stdout(StringIO()):
                exit_code = run_cli(["--diff", str(old_path), str(new_path), "-o", str(report_path)])

            self.assertEqual(exit_code, 0)
            report = report_path.read_text(encoding="utf-8")
            self.assertIn("ADDED (1)", report)
            self.assertIn("VERSION CHANGED (1)", report)


    def test_compliance_reports_missing_apps(self):
        from unittest import mock
        from applist.models import Application

        with tempfile.TemporaryDirectory() as tmp:
            ref_path = Path(tmp) / "required.txt"
            ref_path.write_text("Alpha\nGamma\n# comment\n", encoding="utf-8")
            report_path = Path(tmp) / "compliance.json"

            scanner_mock = mock.MagicMock()
            scanner_mock.scan_all.return_value = [Application(name="Alpha", version="1.0")]
            scanner_mock.scan_diagnostics = []

            with mock.patch("applist.cli.ApplicationScanner", return_value=scanner_mock):
                with redirect_stdout(StringIO()):
                    exit_code = run_cli([
                        "--compliance", str(ref_path),
                        "-o", str(report_path),
                    ])

            self.assertEqual(exit_code, 1)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertFalse(report["compliant"])
            self.assertIn("Alpha", report["present"])
            self.assertIn("Gamma", report["missing"])

    def test_compliance_lists_every_install(self):
        from unittest import mock
        from applist.models import Application

        with tempfile.TemporaryDirectory() as tmp:
            ref_path, report_path = Path(tmp) / "required.txt", Path(tmp) / "report.json"
            ref_path.write_text("Contoso Tool\nGamma\n", encoding="utf-8")
            scanner_mock = mock.MagicMock()
            scanner_mock.scan_all.return_value = [
                Application(name="Contoso Tool", version="1.0", source="HKLM64", architecture="64-bit"),
                Application(name="Contoso tool", version="2.0", source="HKCU", architecture="User"),
            ]
            scanner_mock.scan_diagnostics = []
            output = StringIO()
            with mock.patch("applist.cli.ApplicationScanner", return_value=scanner_mock), redirect_stdout(output):
                run_cli(["--compliance", str(ref_path), "-o", str(report_path)])
            report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertIn("+ Contoso Tool (1.0, 2.0)", output.getvalue())
        self.assertEqual(report["installs"], {"Contoso Tool": [
            {"name": "Contoso Tool", "version": "1.0", "source": "HKLM64", "architecture": "64-bit"},
            {"name": "Contoso tool", "version": "2.0", "source": "HKCU", "architecture": "User"},
        ]})

    def test_compliance_accepts_a_service_by_its_short_name(self):
        from unittest import mock
        from applist.models import Application

        with tempfile.TemporaryDirectory() as tmp:
            ref_path = Path(tmp) / "required.txt"
            ref_path.write_text("fabsvc\n", encoding="utf-8")
            scanner_mock = mock.MagicMock()
            scanner_mock.scan_all.return_value = [
                Application(name="Fabrikam Updater", app_type="Service", service_name="FabSvc")
            ]
            scanner_mock.scan_diagnostics = []
            with mock.patch("applist.cli.ApplicationScanner", return_value=scanner_mock), redirect_stdout(StringIO()):
                exit_code = run_cli(["--compliance", str(ref_path), "-o", str(Path(tmp) / "report.json")])

        self.assertEqual(exit_code, 0)

    def test_winget_export_reports_rows_it_left_out(self):
        from unittest import mock
        from applist.models import Application

        apps = [
            Application(name="Alpha", version="1.0", winget_id="Acme.Alpha"),
            Application(name="Local", version="2.0", winget_id=r"ARP\\Machine\\X64\\Local"),
            Application(name="Manual", version="3.0"),
        ]
        scanner_mock = mock.MagicMock()
        scanner_mock.scan_all.return_value = apps
        scanner_mock.scan_diagnostics = []

        with tempfile.TemporaryDirectory() as tmp:
            for flags, expected in (([], None), (["--exact-versions"], "1.0")):
                with self.subTest(flags=flags):
                    path = Path(tmp) / "winget.json"
                    output = StringIO()
                    with mock.patch("applist.cli.ApplicationScanner", return_value=scanner_mock):
                        with redirect_stdout(output):
                            exit_code = run_cli(["--export", "winget", "-o", str(path), *flags])
                    package = json.loads(path.read_text(encoding="utf-8"))["Sources"][0]["Packages"][0]

                    self.assertEqual(exit_code, 0)
                    self.assertIn("Exported 1 applications", output.getvalue())
                    self.assertIn("Left out 2 of 3 rows", output.getvalue())
                    self.assertEqual(package.get("Version"), expected)

    def test_names_the_console_cannot_show_do_not_stop_a_report(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            for name, apps in (("old.json", []), ("new.json", [{"name": chr(0x5FAE) + chr(0x4FE1), "version": "1"}])):
                (Path(tmp) / name).write_text(json.dumps({"applications": apps}), encoding="utf-8")
            for start in ([str(root / "AppList.py")], ["-m", "applist"]):
                with self.subTest(start=start):
                    result = subprocess.run(
                        [sys.executable, *start, "--diff", "old.json", "new.json"],
                        cwd=tmp, env={**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONPATH": str(root)},
                        capture_output=True, text=True, encoding="cp1252", stdin=subprocess.DEVNULL,
                        creationflags=subprocess.CREATE_NO_WINDOW,
                    )

                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(ascii(chr(0x5FAE) + chr(0x4FE1)).strip("'"), result.stdout)


if __name__ == "__main__":
    unittest.main()
