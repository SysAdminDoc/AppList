import csv
import html
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from applist import JSON_SCHEMA_VERSION
from applist.exports import (
    count_without_winget_package,
    diff_json_snapshots,
    write_diff_report,
    get_markdown_groups,
    redact_applications,
    validate_restore_bundle,
    write_choco_export,
    write_csv_export,
    write_html_export,
    write_json_export,
    write_markdown_export,
    write_pip_requirements_export,
    write_powershell_export,
    write_removal_script_export,
    write_restore_bundle_export,
    write_txt_export,
    write_winget_export,
)
from applist.models import Application, ScanDiagnostic, application_identity

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class ExportTests(unittest.TestCase):
    def test_export_writers_emit_expected_content(self):
        apps = [
            Application(
                name="Alpha",
                publisher="Acme",
                version="1.0",
                last_used_date="2026-06-27 14:30:05",
                executable_path=r"C:\Alpha\alpha.exe",
                sha256_hash="a" * 64,
                virustotal_url="https://www.virustotal.com/gui/file/" + ("a" * 64),
                app_type="Desktop",
                source="HKLM64",
            ),
            Application(name="requests", version="2.32.3", app_type="Python Package", source="Python (pip)"),
            Application(name="git", version="2.45.0", app_type="Chocolatey", source="Chocolatey"),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            csv_path = root / "apps.csv"
            json_path = root / "apps.json"
            md_path = root / "apps.md"
            html_path = root / "apps.html"
            pip_path = root / "requirements.txt"
            choco_path = root / "packages.config"

            write_csv_export(apps, str(csv_path))
            write_json_export(apps, str(json_path))
            write_markdown_export(apps, str(md_path))
            write_html_export(apps, str(html_path))
            pip_count = write_pip_requirements_export(apps, str(pip_path))
            choco_count = write_choco_export(apps, str(choco_path))

            with csv_path.open(encoding="utf-8-sig", newline="") as f:
                rows = list(csv.reader(f))
            self.assertEqual(rows[0][0], "Application Name")
            self.assertIn("Identity Key", rows[0])
            self.assertIn("Last Used", rows[0])
            self.assertIn("SHA-256", rows[0])
            self.assertIn("VirusTotal URL", rows[0])
            self.assertIn("Consistency", rows[0])
            self.assertEqual(rows[1][0], "Alpha")
            self.assertIn("2026-06-27 14:30:05", rows[1])
            self.assertIn("a" * 64, rows[1])

            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["total"], 3)
            self.assertEqual(data["applications"][0]["name"], "Alpha")
            self.assertTrue(data["applications"][0]["identity_key"].startswith("app:"))
            self.assertEqual(data["applications"][0]["last_used_date"], "2026-06-27 14:30:05")
            self.assertEqual(data["applications"][0]["sha256_hash"], "a" * 64)

            markdown = md_path.read_text(encoding="utf-8")
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("Last Used", markdown)
            self.assertIn("2026-06-27 14:30:05", markdown)
            self.assertIn("SHA-256", markdown)
            self.assertIn("Consistency", markdown)
            self.assertIn("Report", markdown)
            self.assertIn("<table", html)
            self.assertIn("Last Used", html)
            self.assertIn("2026-06-27 14:30:05", html)
            self.assertIn("SHA-256", html)
            self.assertIn("Consistency", html)
            self.assertIn("virustotal.com/gui/file", html)
            self.assertEqual(pip_count, 1)
            self.assertIn("requests==2.32.3", pip_path.read_text(encoding="utf-8"))
            self.assertEqual(choco_count, 1)
            self.assertIn('id="git"', choco_path.read_text(encoding="utf-8"))

    def test_report_exports_include_partial_scan_diagnostics(self):
        apps = [Application(name="Alpha", source="HKLM64")]
        diagnostics = [
            ScanDiagnostic(source="Windows Registry", status="ok", row_count=1, duration_seconds=0.1),
            ScanDiagnostic(
                source="Microsoft Store",
                status="failed",
                row_count=0,
                duration_seconds=0.2,
                warnings=["PowerShell unavailable"],
            ),
            ScanDiagnostic(source="Scoop", status="skipped"),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            txt_path = root / "apps.txt"
            json_path = root / "apps.json"
            md_path = root / "apps.md"
            html_path = root / "apps.html"

            write_txt_export(apps, str(txt_path), diagnostics)
            write_json_export(apps, str(json_path), diagnostics)
            write_markdown_export(apps, str(md_path), diagnostics)
            write_html_export(apps, str(html_path), diagnostics)

            self.assertIn("Scan Diagnostics", txt_path.read_text(encoding="utf-8"))
            json_data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(json_data["diagnostics"][1]["source"], "Microsoft Store")
            self.assertEqual(json_data["diagnostics"][1]["status"], "failed")
            self.assertIn("Scoop", md_path.read_text(encoding="utf-8"))
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("Scan Diagnostics", html)
            self.assertIn("PowerShell unavailable", html)

    def test_restore_bundle_export_creates_restore_artifacts_zip(self):
        apps = [
            Application(name="Alpha", publisher="Acme", version="1.0", winget_id="Acme.Alpha", source="HKLM64"),
            Application(name="requests", version="2.32.3", app_type="Python Package", source="Python (pip)"),
            Application(name="git", version="2.45.0", app_type="Chocolatey", source="Chocolatey"),
            Application(name="Manual Tool", publisher="Acme", version="3.0", source="HKLM64"),
        ]
        diagnostics = [ScanDiagnostic(source="Scoop", status="skipped")]

        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = Path(tmp) / "restore.zip"
            manifest = write_restore_bundle_export(apps, str(bundle_path), diagnostics)

            self.assertEqual(manifest["application_count"], 4)
            self.assertTrue(bundle_path.exists())
            with zipfile.ZipFile(bundle_path) as zf:
                names = set(zf.namelist())
                self.assertIn("applist.json", names)
                self.assertIn("winget-packages.json", names)
                self.assertIn("requirements.txt", names)
                self.assertIn("packages.config", names)
                self.assertIn("report.md", names)
                self.assertIn("dashboard.html", names)
                self.assertIn("restore-commands.ps1", names)
                self.assertIn("unmatched-skipped.md", names)
                self.assertIn("manifest.json", names)
                commands = zf.read("restore-commands.ps1").decode("utf-8")
                self.assertIn("winget import", commands)
                self.assertIn("pip install", commands)
                self.assertIn("choco install", commands)
                unmatched = zf.read("unmatched-skipped.md").decode("utf-8")
                self.assertIn("Manual Tool", unmatched)

    def test_restore_bundle_refuses_non_empty_folder(self):
        apps = [Application(name="Alpha", source="HKLM64")]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "existing_bundle"
            folder.mkdir()
            (folder / "user_data.txt").write_text("important", encoding="utf-8")

            with self.assertRaises(ValueError) as ctx:
                write_restore_bundle_export(apps, str(folder))
            self.assertIn("already contains files", str(ctx.exception))

    def test_restore_bundle_overwrites_folder_when_flag_set(self):
        apps = [Application(name="Alpha", source="HKLM64")]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "existing_bundle"
            folder.mkdir()
            (folder / "old_file.txt").write_text("stale", encoding="utf-8")

            manifest = write_restore_bundle_export(apps, str(folder), overwrite=True)
            self.assertEqual(manifest["application_count"], 1)
            self.assertFalse((folder / "old_file.txt").exists())
            self.assertTrue((folder / "applist.json").exists())

    def test_restore_bundle_zip_uses_atomic_write(self):
        apps = [Application(name="Alpha", source="HKLM64")]
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "bundle.zip"
            write_restore_bundle_export(apps, str(zip_path))
            self.assertTrue(zip_path.exists())
            self.assertFalse(zip_path.with_suffix(".zip.tmp").exists())
            with zipfile.ZipFile(zip_path) as zf:
                self.assertIn("applist.json", zf.namelist())

    def test_markdown_groups_preserve_unknown_types(self):
        groups = get_markdown_groups(
            [
                Application(name="Known", app_type="Desktop"),
                Application(name="Mystery", app_type="Custom Type"),
            ]
        )

        self.assertEqual([name for name, _ in groups], ["Desktop Apps", "Custom Type"])

    def test_diff_json_snapshots_reports_add_remove_and_version_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_path = Path(tmp) / "old.json"
            new_path = Path(tmp) / "new.json"
            old_path.write_text(
                json.dumps(
                    {
                        "machine": "oldpc",
                        "applications": [
                            {"name": "Alpha", "version": "1.0"},
                            {"name": "Removed", "version": "1.0"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            new_path.write_text(
                json.dumps(
                    {
                        "machine": "newpc",
                        "applications": [
                            {"name": "Alpha", "version": "2.0"},
                            {"name": "Added", "version": "1.0"},
                        ],
                    }
                ),
                encoding="utf-8",
            )

            diff = diff_json_snapshots(str(old_path), str(new_path))

            self.assertEqual(diff["summary"], {"added": 1, "removed": 1, "version_changed": 1})
            self.assertEqual(diff["added"][0]["name"], "Added")
            self.assertEqual(diff["removed"][0]["name"], "Removed")
            self.assertEqual(diff["version_changed"][0]["name"], "Alpha")

    def _diff(self, old, new):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name, data in (("old.json", old), ("new.json", new)):
                paths.append(str(Path(tmp) / name))
                Path(paths[-1]).write_text(json.dumps(data), encoding="utf-8-sig")
            return diff_json_snapshots(*paths)

    def test_diff_names_sources_only_one_snapshot_has(self):
        def snapshot(**statuses):
            return {"applications": [], "diagnostics": [
                {"source": source.replace("_", " "), "status": status, "row_count": rows, "warnings": []}
                for source, (status, rows) in statuses.items()
            ]}

        diff = self._diff(
            snapshot(Services=("failed", 0), Drivers=("skipped", 0), Microsoft_Store=("warning", 12)),
            snapshot(Services=("ok", 90), Drivers=("skipped", 0), Scheduled_Tasks=("warning", 0)),
        )

        self.assertEqual(diff["old_snapshot"]["missing_sources"], {"Services": "failed"})
        self.assertEqual(diff["new_snapshot"]["missing_sources"], {"Scheduled Tasks": "failed"})
        report = write_diff_report(diff)
        self.assertIn("Has nothing from: Services (failed)\n     Apps from there can show as added", report)
        self.assertIn("Has nothing from: Scheduled Tasks (failed)\n     Apps from there can show as removed", report)

    def test_diff_says_when_a_scan_stopped_early(self):
        partial = {"applications": [], "diagnostics": [
            {"source": "Scan", "status": "cancelled", "warnings": ["The scan was cancelled. This inventory is partial."]},
        ]}
        report = write_diff_report(self._diff(partial, {"applications": []}))
        self.assertEqual(report.count("PARTIAL: The scan was cancelled. This inventory is partial."), 1)
        self.assertLess(report.index("PARTIAL"), report.index("New:"))

    def test_diff_refuses_files_that_are_not_snapshots(self):
        for other in ([], {"Sources": []}, {"applications": {"name": "Alpha"}}, {"applications": ["Alpha"]}):
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, "new.json isn't an AppList JSON export"):
                self._diff({"applications": []}, other)

    @staticmethod
    def _msi(version, product, code="{C0DE}", name="Contoso Agent", source="HKLM64", **fields):
        return {
            "name": name, "publisher": "Contoso", "version": version, "source": source, "architecture": "64-bit",
            "uninstall_registry_key": rf"HKEY_LOCAL_MACHINE\Uninstall\{product}", "upgrade_code": code, **fields,
        }

    def _changes(self, old, new):
        diff = self._diff({"applications": old}, {"applications": new})
        return (
            [record["version"] for record in diff["added"]],
            [record["version"] for record in diff["removed"]],
            [(change["old_version"], change["new_version"], change["matched_by"]) for change in diff["version_changed"]],
        )

    def test_an_updated_msi_is_a_version_change(self):
        for case, old, new, expected in (
            ("renamed", self._msi("1.0", "{A}", name="Contoso 1"), self._msi("2.0", "{B}", name="Contoso 2"), "upgrade code"),
            ("moved to 64-bit", self._msi("1.0", "{A}", source="HKLM32"), self._msi("2.0", "{B}"), "upgrade code"),
            ("old snapshot", self._msi("1.0", "{A}", code=""), self._msi("2.0", "{B}"), "name and publisher"),
            ("same key", self._msi("1.0", "{A}"), self._msi("2.0", "{A}"), "identity"),
        ):
            with self.subTest(case):
                self.assertEqual(self._changes([old], [new]), ([], [], [("1.0", "2.0", expected)]))

    def test_updates_of_32_and_64_bit_copies_stay_apart(self):
        old = [self._msi("1.0", "{A}"), self._msi("1.1", "{B}", source="HKLM32")]
        new = [self._msi("2.0", "{C}"), self._msi("2.1", "{D}", source="HKLM32")]
        added, removed, changed = self._changes(old, new)
        self.assertEqual((added, removed), ([], []))
        self.assertCountEqual(changed, [("1.0", "2.0", "upgrade code"), ("1.1", "2.1", "upgrade code")])

    def test_store_apps_from_an_older_applist_are_the_same_apps(self):
        def package(name, version, folder=""):
            return f"{folder}{name}_{version}_x64__abcdefghjkmnp"

        def store(version, name="Contoso.Notes", **fields):
            return {"name": "[Store] Contoso Notes", "publisher": "Contoso", "version": version,
                    "source": "Microsoft Store", "app_type": "Store App", **fields}

        folder = "C:\\Program Files\\WindowsApps\\"
        new = store("2.0", package_family="Contoso.Notes_abcdefghjkmnp", architecture="x64",
                    install_location=package("Contoso.Notes", "2.0", folder))
        for case, old in (
            ("removal command", store("1.0", name="[Store] Notes", architecture="UWP",
                                      uninstall_command="Remove-AppxPackage " + package("Contoso.Notes", "1.0"))),
            ("folder, which a redacted export keeps",
             store("1.0", architecture="UWP", install_location=package("Contoso.Notes", "1.0", folder))),
            ("part of Windows", store("1.0", architecture="UWP",
                                      install_location=r"C:\Windows\SystemApps\Contoso.Notes_abcdefghjkmnp")),
        ):
            with self.subTest(case):
                self.assertEqual(self._changes([old], [new]), ([], [], [("1.0", "2.0", "package family")]))
        for case, old in (
            ("another app", store("1.0", architecture="UWP", install_location=package("Contoso.Mail", "1.0", folder))),
            ("another publisher", store("1.0", architecture="UWP",
                                        install_location=r"C:\Windows\SystemApps\Contoso.Notes_zzzzzzzzzzzzz")),
            ("nothing recorded", store("1.0", architecture="UWP")),
            ("not a Store app", store("1.0", architecture="UWP", app_type="Desktop (Unregistered)",
                                      install_location=r"D:\Contoso.Notes_abcdefghjkmnp")),
        ):
            with self.subTest(case):
                self.assertEqual(self._changes([old], [new]), (["2.0"], ["1.0"], []))

    def test_a_store_update_is_a_version_change(self):
        old, new = ({
            "name": "[Store] Contoso Notes", "version": version, "source": "Microsoft Store", "app_type": "Store App",
            "architecture": "x64", "package_family": "Contoso.Notes_abcdefghjkmnp",
            "install_location": rf"C:\Program Files\WindowsApps\Contoso.Notes_{version}_x64__abcdefghjkmnp",
        } for version in ("1.0", "2.0"))
        self.assertEqual(self._changes([old], [new]), ([], [], [("1.0", "2.0", "identity")]))
        other = {**new, "architecture": "x86"}
        self.assertEqual(self._changes([old], [new, other])[0], ["2.0"])

    def test_tasks_and_startup_items_from_an_older_applist_are_the_same_entries(self):
        def entry(name, kind, source, **fields):
            return {"name": name, "app_type": kind, "source": source, **fields}

        run, startup = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", r"C:\Users\me\Startup"
        old = [
            entry("Update", "Scheduled Task", "Scheduled Task", install_location="\\"),
            entry("Update", "Scheduled Task", "Scheduled Task", install_location="\\Vendor\\"),
            entry("Report", "Scheduled Task", "Scheduled Task", install_location="\\Vendor\\"),
            entry("Tray", "Startup", "HKCU Run", uninstall_command="tray.exe"),
            entry("Gone", "Startup", "HKCU Run", uninstall_command="tray.exe"),
            entry("Notes", "Startup", "Startup Folder", install_location=startup, executable_path=startup + r"\Notes.lnk"),
            entry("Notes", "Startup", "Startup Folder", install_location=startup, executable_path=startup + r"\Notes.cmd"),
        ]
        new = [
            entry("Update", "Scheduled Task", "Scheduled Task", entry_path=r"\Update"),
            entry("Update", "Scheduled Task", "Scheduled Task", entry_path=r"\Vendor\Update"),
            entry("Upload", "Scheduled Task", "Scheduled Task", entry_path=r"\Vendor\Upload"),
            entry("Tray", "Startup", "HKCU Run", entry_path=rf"HKEY_CURRENT_USER\{run}\Tray", uninstall_command="new.exe"),
            entry("Tray", "Startup", "HKLM Run", entry_path=rf"HKEY_LOCAL_MACHINE\{run}\Tray"),
            *(entry("Notes", "Startup", "Startup Folder", entry_path=path, executable_path=path)
              for path in (startup + r"\Notes.lnk", startup + r"\Notes.cmd")),
        ]
        for case, before in (("old export", old), ("new export", [
            {**new[0]}, {**new[1]}, {**new[2], "name": "Report", "entry_path": r"\Vendor\Report"}, {**new[3]},
            {**new[3], "name": "Gone", "entry_path": rf"HKEY_CURRENT_USER\{run}\Gone"}, {**new[5]}, {**new[6]},
        ])):
            with self.subTest(case):
                diff = self._diff({"applications": before}, {"applications": new})
                self.assertEqual([(row["name"], row["source"]) for row in diff["added"]],
                                 [("Tray", "HKLM Run"), ("Upload", "Scheduled Task")])
                self.assertEqual([row["name"] for row in diff["removed"]], ["Gone", "Report"])
                self.assertEqual(diff["version_changed"], [])

    def test_an_entry_keeps_its_identity_when_what_it_starts_changes(self):
        path = r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Tray"
        before, after, other = (
            {"name": "Tray", "app_type": "Startup", "source": "HKCU Run", "uninstall_command": command, "entry_path": entry}
            for command, entry in (("old.exe", path), ("new.exe", path), ("old.exe", path + "2"))
        )
        self.assertEqual(application_identity(before), application_identity(after))
        self.assertNotEqual(application_identity(before), application_identity(other))

    def test_redacted_exports_still_tell_entries_apart(self):
        paths = (r"\Vendor\Update", r"\Update", r"\Other\Update")
        old, new = (
            [redact_applications([Application(name="Update", app_type="Scheduled Task", source="Scheduled Task",
                                              entry_path=path)])[0].to_dict() for path in chosen]
            for chosen in (paths[:2], paths[1:])
        )
        diff = self._diff({"applications": old}, {"applications": new})
        self.assertEqual([row["entry_path"] for row in diff["added"]], [r"\Other\Update"])
        self.assertEqual([row["entry_path"] for row in diff["removed"]], [r"\Vendor\Update"])

    def test_side_by_side_versions_never_pair(self):
        one, two, three = self._msi("1.0", "{A}"), self._msi("2.0", "{B}"), self._msi("3.0", "{C}")
        self.assertEqual(self._changes([one], [one, two]), (["2.0"], [], []))
        self.assertEqual(self._changes([one], [two, three]), (["2.0", "3.0"], ["1.0"], []))
        self.assertEqual(self._changes([one, two], [two, three]), (["3.0"], ["1.0"], []))
        self.assertEqual(self._changes([one, two], [three]), (["3.0"], ["1.0", "2.0"], []))

    def test_only_the_same_publisher_source_and_architecture_pair_by_name(self):
        old = self._msi("1.0", "{A}", code="")
        for change in ({"publisher": "Fabrikam"}, {"source": "HKCU"}, {"architecture": "32-bit"}, {"name": "Contoso Agents"}):
            with self.subTest(change):
                new = {**self._msi("2.0", "{B}", code=""), **change}
                self.assertEqual(self._changes([old], [new]), (["2.0"], ["1.0"], []))

    def test_a_reinstall_is_no_change_but_a_task_moved_is(self):
        self.assertEqual(self._changes([self._msi("1.0", "{A}")], [self._msi("1.0", "{B}")]), ([], [], []))
        old = self._msi("", "One", code="", source="Scheduled Task")
        new = self._msi("", "Two", code="", source="Scheduled Task")
        self.assertEqual(self._changes([old], [new]), ([""], [""], []))

    def test_the_report_says_why_two_rows_were_matched(self):
        diff = self._diff({"applications": [self._msi("1.0", "{A}")]}, {"applications": [self._msi("2.0", "{B}")]})
        self.assertIn("~ Contoso Agent: 1.0 -> 2.0 (same upgrade code)", write_diff_report(diff))
        change = diff["version_changed"][0]
        self.assertNotEqual(change["identity_key"], change["old_identity_key"])

    def test_diff_uses_provenance_identity_for_same_name_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_path = Path(tmp) / "old.json"
            new_path = Path(tmp) / "new.json"
            old_apps = [
                {
                    "name": "Tool",
                    "source": "HKLM64",
                    "uninstall_registry_key": r"HKEY_LOCAL_MACHINE\\Software\\Tool",
                    "version": "1.0",
                },
                {
                    "name": "Tool",
                    "source": "Chocolatey",
                    "install_location": r"C:\\ProgramData\\chocolatey\\lib\\tool",
                    "version": "1.0",
                },
            ]
            new_apps = [
                {**old_apps[0], "version": "1.1"},
                old_apps[1],
            ]
            old_path.write_text(json.dumps({"applications": old_apps}), encoding="utf-8")
            new_path.write_text(json.dumps({"applications": new_apps}), encoding="utf-8")

            diff = diff_json_snapshots(str(old_path), str(new_path))

        self.assertEqual(diff["summary"], {"added": 0, "removed": 0, "version_changed": 1})
        self.assertEqual(diff["version_changed"][0]["name"], "Tool")
        self.assertTrue(diff["version_changed"][0]["identity_key"].startswith("app:"))

    def test_json_export_emits_stable_schema_version(self):
        apps = [Application(name="Alpha")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.json"
            write_json_export(apps, str(path))
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], f"AppList/{JSON_SCHEMA_VERSION}")

    def test_diff_cross_version_v1_0_to_v1_1_fixtures(self):
        diff = diff_json_snapshots(
            str(FIXTURES_DIR / "snapshot_v1_0.json"),
            str(FIXTURES_DIR / "snapshot_v1_1.json"),
        )
        self.assertEqual(diff["summary"]["added"], 1)
        self.assertEqual(diff["summary"]["removed"], 1)
        self.assertEqual(diff["summary"]["version_changed"], 2)
        added_names = {a["name"] for a in diff["added"]}
        removed_names = {a["name"] for a in diff["removed"]}
        changed_names = {c["name"] for c in diff["version_changed"]}
        self.assertIn("Gamma Suite", added_names)
        self.assertIn("Beta Tool", removed_names)
        self.assertIn("Alpha App", changed_names)
        self.assertIn("requests", changed_names)

    def test_diff_handles_missing_optional_fields_gracefully(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_path = Path(tmp) / "old.json"
            new_path = Path(tmp) / "new.json"
            old_path.write_text(json.dumps({
                "applications": [{"name": "A", "version": "1.0"}],
            }), encoding="utf-8")
            new_path.write_text(json.dumps({
                "schema": "AppList/1.1",
                "applications": [
                    {"name": "A", "version": "1.0", "last_used_date": "2026-07-01", "sha256_hash": "abc"},
                ],
            }), encoding="utf-8")

            diff = diff_json_snapshots(str(old_path), str(new_path))
            self.assertEqual(diff["summary"]["version_changed"], 0)
            self.assertEqual(diff["summary"]["added"], 0)
            self.assertEqual(diff["summary"]["removed"], 0)

    def test_validate_bundle_passes_on_valid_zip(self):
        apps = [
            Application(name="Alpha", winget_id="Acme.Alpha", source="HKLM64"),
            Application(name="requests", version="2.32.3", app_type="Python Package", source="Python (pip)"),
            Application(name="git", version="2.45.0", app_type="Chocolatey", source="Chocolatey"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "bundle.zip"
            write_restore_bundle_export(apps, str(zip_path))
            result = validate_restore_bundle(str(zip_path))
            self.assertTrue(result["valid"])
            self.assertEqual(result["errors"], [])

    def _winget_file(self, apps, **options):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "winget.json"
            count = write_winget_export(apps, str(path), **options)
            return count, json.loads(path.read_text(encoding="utf-8"))

    def test_winget_export_writes_a_file_winget_can_import(self):
        apps = [
            Application(name="Alpha", version="1.0", winget_id="Acme.Alpha", source="HKLM64"),
            Application(name="Alpha (user)", version="1.0", winget_id="acme.alpha", source="HKCU"),
            Application(name="Store Tool", version="2.0", winget_id="9NBLGGH4NNS1", app_type="Store App"),
            Application(name="Store Installer", version="3.0", winget_id="XP99VR1BPSBQJ2"),
            Application(name="Local", version="4.0", winget_id=r"ARP\Machine\X64\Local.App.Name"),
            Application(name="Packaged", version="5.0", winget_id=r"MSIX\Acme.Packaged_1.0_x64__abc"),
            Application(name="Cut off", version="6.0", winget_id="Acme.VeryLongNam" + chr(0x2026)),
            Application(name="A service", winget_id="Acme.Sync.Service", app_type="Service"),
        ]

        count, data = self._winget_file(apps)

        self.assertEqual(count, 3)
        self.assertRegex(
            data["CreationDate"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d$"
        )
        by_source = {
            source["SourceDetails"]["Name"]: source["Packages"] for source in data["Sources"]
        }
        # winget reads PackageIdentifier and Version and ignores every other field.
        self.assertEqual(by_source, {
            "winget": [{"PackageIdentifier": "Acme.Alpha"}],
            "msstore": [
                {"PackageIdentifier": "9NBLGGH4NNS1"},
                {"PackageIdentifier": "XP99VR1BPSBQJ2"},
            ],
        })
        self.assertEqual(data["Sources"][1]["SourceDetails"]["Identifier"], "StoreEdgeFD")

    def test_winget_export_asks_for_exact_versions_only_when_told(self):
        apps = [
            Application(name="Alpha", version="1.0", winget_id="Acme.Alpha"),
            Application(name="Beta", version="2.0", winget_id="Acme.Beta"),
            Application(name="Beta old", version="1.9", winget_id="Acme.Beta"),
            Application(name="Gamma", version="", winget_id="Acme.Gamma"),
        ]

        _, data = self._winget_file(apps, exact_versions=True)

        self.assertEqual(data["Sources"][0]["Packages"], [
            {"PackageIdentifier": "Acme.Alpha", "Version": "1.0"},
            {"PackageIdentifier": "Acme.Beta"},
            {"PackageIdentifier": "Acme.Gamma"},
        ])

    def test_winget_export_with_only_local_ids_is_refused(self):
        with self.assertRaises(ValueError):
            self._winget_file([Application(name="Local", winget_id=r"ARP\User\X64\Local")])

    def test_unmatched_report_lists_every_row_without_a_restore_command(self):
        apps = [
            Application(name="Twin", version="1.0", winget_id="Acme.Twin", source="HKLM64"),
            Application(name="Twin", version="9.9", source="HKCU"),
            Application(name="Local Only", version="4.0", winget_id=r"ARP\Machine\X64\Local.App"),
            Application(name="requests", version="2.32.3", app_type="Python Package"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "bundle"
            write_restore_bundle_export(apps, str(folder))
            unmatched = (folder / "unmatched-skipped.md").read_text(encoding="utf-8")
            commands = (folder / "restore-commands.ps1").read_text(encoding="utf-8")

        rows = [line for line in unmatched.splitlines() if re.match(r"\| (?!Name|-)", line)]
        self.assertEqual([row.split("|")[1:4] for row in rows], [
            [" Local Only ", "  ", " 4.0 "],
            [" Twin ", "  ", " 9.9 "],
        ])
        self.assertIn("--ignore-unavailable", commands)

    def test_validate_bundle_explains_how_to_repair_an_old_winget_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "old_bundle"
            write_restore_bundle_export(
                [Application(name="Alpha", version="1.0", winget_id="Acme.Alpha")], str(folder)
            )
            winget_path = folder / "winget-packages.json"
            data = json.loads(winget_path.read_text(encoding="utf-8"))
            # What v1.2.0 to v1.9.1 wrote.
            data["CreationDate"] = "2026-08-01T10:00:00.123456"
            data["Sources"][0]["Packages"] = [
                {"PackageIdentifier": "Acme.Alpha", "PackageVersion": "1.0"},
                {"PackageIdentifier": r"ARP\Machine\X64\Local", "PackageVersion": "4.0"},
            ]
            winget_path.write_text(json.dumps(data), encoding="utf-8")
            manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
            manifest["schema"] = "AppListRestoreBundle/1.9.1"
            manifest["files"] = {
                key: entry["path"] for key, entry in manifest["files"].items() if key != "manifest"
            }
            (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            (folder / "restore-commands.ps1").write_text(
                'winget import -i ".\\winget-packages.json" --accept-package-agreements\n', encoding="utf-8"
            )

            before = validate_restore_bundle(str(folder))
            repaired = winget_path.read_text(encoding="utf-8").replace(
                "2026-08-01T10:00:00.123456", "2026-08-01T10:00:00.123456+00:00"
            )
            winget_path.write_text(repaired, encoding="utf-8")
            after = validate_restore_bundle(str(folder))

        self.assertFalse(before["valid"])
        self.assertEqual(len(before["errors"]), 1)
        self.assertIn('"2026-08-01T10:00:00.123456+00:00"', before["errors"][0])
        self.assertIn("--ignore-unavailable", before["errors"][0])
        warnings = "\n".join(before["warnings"])
        self.assertIn("newest versions", warnings)
        self.assertIn("1 of 2 entries", warnings)
        self.assertIn("restore-commands.ps1", warnings)
        self.assertTrue(after["valid"], after["errors"])

    def test_validate_bundle_reports_unusable_winget_files(self):
        cases = {
            "[]": "list of sources",
            '{"Sources": "none"}': "list of sources",
            '{"Sources": [], "CreationDate": "yesterday"}': "isn't a date",
            "{": "Malformed",
        }
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "bundle"
            write_restore_bundle_export(
                [Application(name="Alpha", winget_id="Acme.Alpha")], str(folder)
            )
            for content, expected in cases.items():
                with self.subTest(content=content):
                    (folder / "winget-packages.json").write_text(content, encoding="utf-8")
                    result = validate_restore_bundle(str(folder))
                    self.assertFalse(result["valid"])
                    self.assertIn(expected, result["errors"][0])

    def test_validate_bundle_catches_missing_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "bad_bundle"
            folder.mkdir()
            (folder / "applist.json").write_text("{}", encoding="utf-8")
            result = validate_restore_bundle(str(folder))
            self.assertFalse(result["valid"])
            self.assertTrue(any("manifest.json" in e for e in result["errors"]))

    def test_validate_bundle_catches_missing_declared_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "partial_bundle"
            folder.mkdir()
            manifest = {"files": {"winget": "winget-packages.json"}, "skipped": {}}
            (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            (folder / "applist.json").write_text(
                json.dumps({"applications": []}), encoding="utf-8"
            )
            result = validate_restore_bundle(str(folder))
            self.assertFalse(result["valid"])
            self.assertTrue(any("winget-packages.json" in e for e in result["errors"]))

    def test_validate_bundle_reports_nonexistent_path(self):
        result = validate_restore_bundle("/nonexistent/bundle.zip")
        self.assertFalse(result["valid"])
        self.assertTrue(any("not found" in e for e in result["errors"]))

    def test_powershell_export_emits_install_commands(self):
        apps = [
            Application(name="Alpha", version="1.0", winget_id="Acme.Alpha", source="HKLM64"),
            Application(name="requests", version="2.32.3", app_type="Python Package", source="Python (pip)"),
            Application(name="git", version="2.45.0", app_type="Chocolatey", source="Chocolatey"),
            Application(name="jq", app_type="Scoop", source="Scoop"),
            Application(name="Manual Tool", publisher="Acme", version="3.0", source="HKLM64"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "install.ps1"
            count = write_powershell_export(apps, str(path))
            content = path.read_text(encoding="utf-8")
            self.assertEqual(count, 4)
            self.assertIn("winget install --id Acme.Alpha", content)
            self.assertIn("pip install 'requests==2.32.3'", content)
            self.assertIn("choco install 'git'", content)
            self.assertIn("scoop install 'jq'", content)
            self.assertIn("# Manual: Manual Tool", content)

    def test_redact_applications_strips_sensitive_fields(self):
        from unittest import mock
        apps = [
            Application(
                name="Alpha",
                install_location=r"C:\Users\TestUser\AppData\Alpha",
                executable_path=r"C:\Users\TestUser\AppData\Alpha\alpha.exe",
                uninstall_registry_key=r"HKLM\SOFTWARE\Alpha",
                uninstall_command=r"C:\Alpha\uninstall.exe",
                sha256_hash="abc123",
                virustotal_url="https://www.virustotal.com/gui/file/abc123",
            ),
        ]
        with mock.patch.dict("os.environ", {"USERNAME": "TestUser", "USERPROFILE": r"C:\Users\TestUser", "COMPUTERNAME": "TESTPC"}):
            redacted = redact_applications(apps)

        self.assertEqual(len(redacted), 1)
        r = redacted[0]
        self.assertEqual(r.name, "Alpha")
        self.assertNotIn("TestUser", r.install_location)
        self.assertNotIn("TestUser", r.executable_path)
        self.assertEqual(r.uninstall_registry_key, "")
        self.assertEqual(r.uninstall_command, "")
        self.assertEqual(r.sha256_hash, "")
        self.assertEqual(r.virustotal_url, "")
        self.assertEqual(apps[0].sha256_hash, "abc123")

    def test_redacted_writers_strip_metadata_from_every_artifact(self):
        from unittest import mock

        sensitive_registry = r"HKLM\SOFTWARE\Private Tool"
        sensitive_command = r'C:\Users\TestUser\AppData\Private Tool\uninstall.exe /quiet'
        apps = [
            Application(
                name="Private Tool",
                publisher="Private Publisher",
                install_location=r"C:\Users\TestUser\AppData\Private Tool",
                executable_path=r"C:\Users\TestUser\AppData\Private Tool\private.exe",
                uninstall_registry_key=sensitive_registry,
                uninstall_command=sensitive_command,
                sha256_hash="abc123" * 11,
                virustotal_url="https://www.virustotal.com/gui/file/abc123",
                source="HKLM64",
            ),
            Application(name="Private Store", app_type="Store App", uninstall_command=sensitive_command),
            Application(name="requests", version="2.32.3", app_type="Python Package"),
            Application(name="git", version="2.45.0", app_type="Chocolatey"),
            Application(name="Alpha", version="1.0", winget_id="Acme.Alpha"),
        ]
        diagnostics = [
            ScanDiagnostic(
                source="TESTPC scanner",
                status="warning",
                warnings=[f"{sensitive_command} failed for TestUser"],
            )
        ]
        with mock.patch.dict(
            "os.environ",
            {
                "USERNAME": "TestUser",
                "USERPROFILE": r"C:\Users\TestUser",
                "COMPUTERNAME": "TESTPC",
            },
        ), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = {
                "txt": root / "apps.txt",
                "csv": root / "apps.csv",
                "markdown": root / "apps.md",
                "json": root / "apps.json",
                "html": root / "apps.html",
                "winget": root / "winget.json",
                "pip": root / "requirements.txt",
                "choco": root / "packages.config",
                "ps1": root / "install.ps1",
                "removal": root / "removal.ps1",
                "bundle": root / "bundle.zip",
            }
            write_txt_export(apps, str(paths["txt"]), diagnostics, redacted=True)
            write_csv_export(apps, str(paths["csv"]), redacted=True)
            write_markdown_export(apps, str(paths["markdown"]), diagnostics, redacted=True)
            write_json_export(apps, str(paths["json"]), diagnostics, redacted=True)
            write_html_export(apps, str(paths["html"]), diagnostics, redacted=True)
            write_winget_export(apps, str(paths["winget"]), redacted=True)
            write_pip_requirements_export(apps, str(paths["pip"]), redacted=True)
            write_choco_export(apps, str(paths["choco"]), redacted=True)
            write_powershell_export(apps, str(paths["ps1"]), redacted=True)
            write_removal_script_export(apps, str(paths["removal"]), redacted=True)
            write_restore_bundle_export(apps, str(paths["bundle"]), diagnostics, redacted=True)

            artifact_text = []
            for path in paths.values():
                if path.suffix.lower() == ".zip":
                    with zipfile.ZipFile(path) as archive:
                        artifact_text.extend(
                            member.decode("utf-8")
                            for name in archive.namelist()
                            for member in [archive.read(name)]
                        )
                else:
                    artifact_text.append(path.read_text(encoding="utf-8", errors="replace"))

            combined = "\n".join(artifact_text).casefold()
            for token in (
                "testpc",
                "testuser",
                r"c:\users\testuser",
                sensitive_registry.casefold(),
                "uninstall.exe",
                "abc123",
                "virustotal.com",
                '"identity_key": "app:',
            ):
                self.assertNotIn(token.casefold(), combined)

            data = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertTrue(data["redacted"])
            self.assertEqual(data["machine"], "Redacted")
            self.assertEqual(data["applications"][0]["identity_key"], "")

    def test_redacted_diff_removes_snapshot_paths_and_record_metadata(self):
        from unittest import mock

        record = {
            "name": "Private Tool",
            "install_location": r"C:\Users\TestUser\AppData\Private Tool",
            "uninstall_registry_key": r"HKLM\SOFTWARE\Private Tool",
            "uninstall_command": r"C:\Users\TestUser\uninstall.exe",
            "sha256_hash": "abc123",
            "virustotal_url": "https://www.virustotal.com/gui/file/abc123",
        }
        with mock.patch.dict(
            "os.environ",
            {
                "USERNAME": "TestUser",
                "USERPROFILE": r"C:\Users\TestUser",
                "COMPUTERNAME": "TESTPC",
            },
        ), tempfile.TemporaryDirectory() as tmp:
            old_path = Path(tmp) / "old.json"
            new_path = Path(tmp) / "new.json"
            old_path.write_text(json.dumps({"machine": "TESTPC", "applications": []}), encoding="utf-8")
            new_path.write_text(json.dumps({"machine": "TESTPC", "applications": [record]}), encoding="utf-8")
            diff = diff_json_snapshots(str(old_path), str(new_path), redacted=True)

        self.assertEqual(diff["old_snapshot"]["file"], "<REDACTED_PATH>")
        self.assertEqual(diff["old_snapshot"]["machine"], "Redacted")
        added = diff["added"][0]
        self.assertTrue(added["install_location"].startswith("<REDACTED_PATH>"))
        self.assertEqual(added["uninstall_command"], "")
        self.assertEqual(added["sha256_hash"], "")
        self.assertEqual(added["virustotal_url"], "")

    def test_html_export_includes_bloatware_and_measured_size_columns(self):
        apps = [
            Application(name="Alpha", measured_size="150.0 MB", bloatware="OEM Bloatware"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dashboard.html"
            write_html_export(apps, str(path))
            html = path.read_text(encoding="utf-8")
            self.assertIn("Measured Size", html)
            self.assertIn("Bloatware", html)
            self.assertIn("150.0 MB", html)
            self.assertIn("OEM Bloatware", html)

    def test_validate_bundle_closes_zip_on_missing_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "bad.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("random.txt", "data")
            result = validate_restore_bundle(str(zip_path))
            self.assertFalse(result["valid"])
            self.assertTrue(any("manifest" in e.lower() for e in result["errors"]))

    def test_powershell_export_quotes_special_chars(self):
        apps = [
            Application(name="pkg$(evil)", version="1.0", app_type="Chocolatey", source="Chocolatey"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "install.ps1"
            count = write_powershell_export(apps, str(path))
            content = path.read_text(encoding="utf-8")
            self.assertEqual(count, 1)
            self.assertIn("'pkg$(evil)'", content)

    # ── Removal script (folded in from SoftwareScannerGUI) ──────────────────

    def test_removal_script_covers_each_source_and_defaults_to_dry_run(self):
        apps = [
            Application(name="[Provisioned] Xbox", app_type="Provisioned Package",
                        uninstall_command='Remove-AppxProvisionedPackage -Online -PackageName "Xbox_1"'),
            Application(name="Fabrikam Updater", app_type="Service",
                        uninstall_command='Set-Service -Name "Fabrikam" -StartupType Disabled'),
            Application(name="FabrikamTask", app_type="Scheduled Task",
                        uninstall_command='Disable-ScheduledTask -TaskName "FabrikamTask" -TaskPath "\\"'),
            Application(name="somepkg", app_type="Chocolatey"),
            Application(name="Notepad++", app_type="Desktop", winget_id="Notepad++.Notepad++"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "removal.ps1"
            count = write_removal_script_export(apps, str(path))
            content = path.read_text(encoding="utf-8")
        self.assertEqual(count, 5)
        self.assertIn("$DryRun = $true", content)
        self.assertIn("#Requires -RunAsAdministrator", content)
        self.assertIn("Remove-AppxProvisionedPackage", content)
        self.assertIn("Set-Service", content)
        self.assertIn("Disable-ScheduledTask", content)
        self.assertIn("choco uninstall", content)
        self.assertIn("winget uninstall --id Notepad++.Notepad++", content)

    def test_removal_script_raises_when_nothing_removable(self):
        apps = [Application(name="Mystery", app_type="Windows Feature")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "removal.ps1"
            with self.assertRaises(ValueError):
                write_removal_script_export(apps, str(path))

    def test_csv_export_includes_startup_hint_column(self):
        apps = [Application(name="OneDrive", app_type="Startup", startup_hint="Often heavy")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "apps.csv"
            write_csv_export(apps, str(path))
            with open(path, newline="", encoding="utf-8-sig") as f:
                rows = list(csv.reader(f))
        self.assertEqual(rows[0][-1], "Startup Hint")
        self.assertEqual(rows[1][-1], "Often heavy")

    def test_every_report_says_where_a_last_used_date_comes_from(self):
        app = Application(name="Notes", last_used_date="2026-06-27 14:30:05", last_used_source="Prefetch")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report"
            for write in (write_txt_export, write_markdown_export, write_html_export):
                with self.subTest(write.__name__):
                    write([app], str(path))
                    self.assertIn("2026-06-27 14:30:05 (Prefetch)", path.read_text(encoding="utf-8"))
            write_csv_export([app], str(path))
            with open(path, newline="", encoding="utf-8-sig") as f:
                row = next(csv.DictReader(f))
            write_json_export([app], str(path))
            record = json.loads(path.read_text(encoding="utf-8"))["applications"][0]
        self.assertEqual((row["Last Used"], row["Last Used Source"]), ("2026-06-27 14:30:05", "Prefetch"))
        self.assertEqual((record["last_used_date"], record["last_used_source"]), ("2026-06-27 14:30:05", "Prefetch"))

    def test_store_package_details_reach_the_csv_and_text_reports(self):
        app = Application(name="Notes", app_type="Store App", package_family="Contoso.Notes_abc", signature_kind="Store")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "apps.csv"
            write_csv_export([app], str(path))
            with open(path, newline="", encoding="utf-8-sig") as f:
                row = next(csv.DictReader(f))
            write_txt_export([app], str(path))
            text = path.read_text(encoding="utf-8")
        self.assertEqual((row["Package Family"], row["Signature Kind"]), ("Contoso.Notes_abc", "Store"))
        self.assertRegex(text, r"Package Family: +Contoso\.Notes_abc\n +Signature Kind: +Store\n")

    def test_reports_say_where_windows_keeps_an_entry(self):
        app = Application(name="Nightly", app_type="Scheduled Task", entry_path=r"\Contoso\Nightly")
        environment = {"USERNAME": "Contoso", "USERPROFILE": r"C:\Users\Contoso", "COMPUTERNAME": "PC-01"}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", environment):
            for redacted, shown in ((False, r"\Contoso\Nightly"), (True, r"\<REDACTED_USER>\Nightly")):
                with self.subTest(redacted=redacted):
                    path = Path(tmp) / "report"
                    write_csv_export([app], str(path), redacted=redacted)
                    with open(path, newline="", encoding="utf-8-sig") as f:
                        self.assertEqual(next(csv.DictReader(f))["Entry Path"], shown)
                    write_txt_export([app], str(path), redacted=redacted)
                    self.assertIn(f"Entry Path:       {shown}\n", path.read_text(encoding="utf-8"))
                    write_html_export([app], str(path), redacted=redacted)
                    self.assertIn(f"<td>{html.escape(shown)}</td>", path.read_text(encoding="utf-8"))

    def test_left_out_count_matches_a_redacted_winget_file(self):
        apps = [
            Application(name="Oh My Posh", winget_id="JanDeDobbeleer.OhMyPosh"),
            Application(name="Alpha", winget_id="Acme.Alpha"),
            Application(name="By hand"),
        ]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"USERNAME": "jan"}):
            path = Path(tmp) / "winget.json"
            for redacted, left_out in ((False, 1), (True, 2)):
                with self.subTest(redacted=redacted):
                    exported = write_winget_export(apps, str(path), redacted=redacted)
                    self.assertEqual(count_without_winget_package(apps, redacted), left_out)
                    self.assertEqual(exported + left_out, len(apps))

    def test_old_bundle_advice_counts_every_entry_winget_cannot_use(self):
        ids = ["Acme.Alpha", "9NBLGGH4NNS1", r"ARP\Machine\X64\Local", "Spooler", "Acme.Cut" + chr(0x2026)]
        packages = {"Sources": [{"Packages": [{"PackageIdentifier": value} for value in ids]}],
                    "CreationDate": "2026-08-11T10:00:00"}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("manifest.json", '{"files": {}}')
                archive.writestr("applist.json", '{"applications": []}')
                archive.writestr("winget-packages.json", json.dumps(packages))
            report = validate_restore_bundle(str(path))

        self.assertIn("3 of 5 entries", "\n".join(report["warnings"]))
        self.assertIn("extract the zip, then open the file in Notepad", "\n".join(report["errors"]))


if __name__ == "__main__":
    unittest.main()
