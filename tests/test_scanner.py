import json
import codecs
import hashlib
import io
import os
import platform
import shutil
import struct
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

import applist.scanner as scanner_module
from applist import winget
from applist.commands import removal_action
from applist.compliance import check_requirements
from applist.exports import write_txt_export
from applist.fileinfo import read_version_info
from applist.ledger import build_record, describe_record
from applist.models import Application, ScanDiagnostic, ScanResult
from applist.scanner import ApplicationScanner, keep_known_winget_ids


class FakeKey:
    def __init__(self, kind, payload):
        self.kind = kind
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class FakeWinreg:
    HKEY_LOCAL_MACHINE = object()
    HKEY_CURRENT_USER = object()
    KEY_READ = 1
    KEY_WOW64_64KEY = 2
    KEY_WOW64_32KEY = 4

    def __init__(self, registry):
        self.registry = registry

    def OpenKey(self, hive_or_key, path_or_subkey, *_args):
        if isinstance(hive_or_key, FakeKey):
            subkeys = hive_or_key.payload
            if path_or_subkey not in subkeys:
                raise FileNotFoundError(path_or_subkey)
            return FakeKey("subkey", subkeys[path_or_subkey])
        if path_or_subkey not in self.registry:
            raise FileNotFoundError(path_or_subkey)
        return FakeKey("root", self.registry[path_or_subkey])

    def QueryInfoKey(self, key):
        return (len(key.payload), len(key.payload), 0)

    def EnumKey(self, key, index):
        return list(key.payload.keys())[index]

    def EnumValue(self, key, index):
        name = list(key.payload.keys())[index]
        return name, key.payload[name], None

    def QueryValueEx(self, key, value_name):
        if value_name not in key.payload:
            raise FileNotFoundError(value_name)
        return key.payload[value_name], None


class ScannerTests(unittest.TestCase):
    def _filetime(self, value: datetime) -> int:
        return int((value - scanner_module.FILETIME_EPOCH).total_seconds() * 10_000_000)

    def test_msi_rows_carry_their_upgrade_code(self):
        def program(name):
            return {"DisplayName": name, "DisplayVersion": "1.0", "UninstallString": "setup.exe"}

        fake_winreg = FakeWinreg({
            r"SOFTWARE\TestApps": {
                "{90120000-0011-0000-0000-0000000ff1ce}": program("Contoso Office"),
                "{11111111-2222-3333-4444-555555555555}": program("Contoso Unknown"),
                "Contoso Tool": program("Contoso Tool"),
            },
            r"SOFTWARE\Microsoft\Installer\UpgradeCodes": {
                # Windows Installer writes {12345678-90AB-CDEF-1234-567890ABCDEF} this way.
                "87654321BA09FEDC2143658709BADCFE": {"00002109110000000000000000F01FEC": ""},
                "not a packed code": {"Contoso Tool": ""},
            },
        })
        with mock.patch.object(scanner_module, "winreg", fake_winreg), \
                mock.patch.object(scanner_module, "REGISTRY_PATHS", [
                    (fake_winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\TestApps", "HKLM64"),
                ]):
            apps = ApplicationScanner().scan_registry()

        self.assertEqual({app.name: app.upgrade_code for app in apps}, {
            "Contoso Office": "{12345678-90AB-CDEF-1234-567890ABCDEF}", "Contoso Unknown": "", "Contoso Tool": "",
        })

    def test_command_runner_decodes_output_and_disables_shell(self):
        scanner = ApplicationScanner()
        process = mock.Mock()
        process.stdout = io.BytesIO("runner output".encode("utf-16-le"))
        process.stderr = io.BytesIO(b"")
        process.returncode = 0
        process.poll.return_value = 0
        process.wait.return_value = 0

        executable = scanner_module.shutil.which("cmd.exe")
        self.assertIsNotNone(executable)
        with mock.patch.object(scanner_module.subprocess, "Popen", return_value=process) as popen_mock:
            result = scanner._run_command(
                [executable, "/c", "echo", "runner output"],
                timeout=1,
                label="runner test",
            )

        self.assertEqual(result.stdout, "runner output")
        self.assertEqual(popen_mock.call_args.kwargs["shell"], False)
        self.assertIs(popen_mock.call_args.kwargs["stdin"], scanner_module.subprocess.DEVNULL)

    def test_scan_status_uses_complete_named_stage_count(self):
        statuses = []
        scanner = ApplicationScanner(status_callback=statuses.append)
        with mock.patch.object(scanner, "scan_registry", return_value=[Application(name="Alpha")]), \
                mock.patch.object(scanner, "_apply_last_used_dates"), \
                mock.patch.object(scanner, "_apply_virustotal_hashes"):
            scanner.scan_all(
                include_sources={"registry"},
                skip_network=True,
                skip_hashing=True,
                skip_last_used=True,
            )

        self.assertIn("Phase 1/18: Scanning Windows Registry...", statuses)
        self.assertIn("Phase 18/18: Measuring installed directory sizes...", statuses)
        self.assertFalse(any("/9" in status for status in statuses))

    def test_every_phase_keeps_its_number_on_screen_and_moves_progress_by_one_stage(self):
        statuses, progress = [], []
        scanner = ApplicationScanner(
            progress_callback=lambda value, maximum: progress.append((value, maximum)),
            status_callback=statuses.append,
        )
        starts = {}

        def next_stage(label, real=scanner._next_stage):
            starts[scanner._scan_stage_index + 1] = len(progress)
            return real(label)

        with tempfile.TemporaryDirectory() as tmp:
            for name in ("Alpha", "Beta"):
                (Path(tmp) / name).mkdir()
                (Path(tmp) / name / f"{name}.exe").write_bytes(b"MZ")
            folders = dict.fromkeys(
                ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "APPDATA", "PROGRAMDATA",
                 "USERPROFILE", "ChocolateyInstall", "SCOOP", "SystemRoot"), tmp,
            )
            with mock.patch.dict("os.environ", folders), \
                    mock.patch.object(scanner_module, "winreg", FakeWinreg({})), \
                    mock.patch.object(scanner, "_next_stage", side_effect=next_stage), \
                    mock.patch.object(scanner, "_run_command", side_effect=FileNotFoundError("not here")), \
                    mock.patch("sys.stderr", io.StringIO()):
                scanner.scan_all()

        self.assertEqual({app.name for app in scanner.applications}, {"Alpha", "Beta"})
        self.assertEqual(len(starts), 18)
        for status, stage in zip(statuses, range(1, 19), strict=False):
            self.assertTrue(status.startswith(f"Phase {stage}/18: "), statuses)
        self.assertEqual(len(statuses), 19)
        self.assertEqual({maximum for _value, maximum in progress}, {18})
        values = [value for value, _maximum in progress]
        self.assertEqual(values, sorted(values))
        self.assertEqual([values[starts[stage]] for stage in range(1, 19)], list(range(18)))
        self.assertEqual(values[-1], 18)

    def test_registry_scan_deduplicates_and_parses_fields(self):
        fake_registry = {
            r"SOFTWARE\TestApps": {
                "Alpha": {
                    "DisplayName": "Alpha App",
                    "Publisher": "Acme",
                    "DisplayVersion": "1.0",
                    "InstallDate": "20260627",
                    "EstimatedSize": "2048",
                    "UninstallString": r"C:\Alpha\uninstall.exe",
                    "InstallLocation": r"C:\Alpha",
                },
                "AlphaDuplicate": {
                    "DisplayName": "Alpha-App",
                    "Publisher": "Acme",
                },
            }
        }
        fake_winreg = FakeWinreg(fake_registry)
        scanner = ApplicationScanner()

        with mock.patch.object(scanner_module, "winreg", fake_winreg), mock.patch.object(
            scanner_module,
            "REGISTRY_PATHS",
            [(fake_winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\TestApps", "HKLM64")],
        ):
            apps = scanner.scan_registry()

        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0].name, "Alpha App")
        self.assertEqual(apps[0].install_date, "2026-06-27")
        self.assertEqual(apps[0].estimated_size, "2.0 MB")

    def scan_uninstall_keys(self, **programs):
        """Scan made-up uninstall keys, given as {source: {key name: values}}."""
        base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        paths = {"HKLM64": base, "HKLM32": base.replace("\\", r"\WOW6432Node\\"[:-1], 1), "HKCU": base + "User"}
        fake_winreg = FakeWinreg({paths[source]: keys for source, keys in programs.items()})
        hives = {"HKCU": fake_winreg.HKEY_CURRENT_USER}
        with mock.patch.object(scanner_module, "winreg", fake_winreg), mock.patch.object(
            scanner_module, "REGISTRY_PATHS",
            [(hives.get(source, fake_winreg.HKEY_LOCAL_MACHINE), paths[source], source) for source in programs],
        ):
            return ApplicationScanner().scan_registry()

    def test_installs_that_share_a_name_keep_their_own_rows(self):
        def tool(version="1.0", command="msiexec /x {A}", **values):
            return {"DisplayName": "Contoso Tool", "DisplayVersion": version, "UninstallString": command, **values}

        cases = {
            "two versions": {"HKLM64": {"Tool 1": tool(), "Tool 2": tool("2.0")}},
            "for everyone and for one person": {"HKLM64": {"Tool": tool()}, "HKCU": {"Tool": tool()}},
            "32-bit and 64-bit": {
                "HKLM64": {"Tool": tool(command=r"C:\Program Files\Tool\u.exe")},
                "HKLM32": {"Tool": tool(command=r"C:\Program Files (x86)\Tool\u.exe")},
            },
            "two folders": {"HKLM64": {
                "Tool": tool(InstallLocation=r"C:\One"), "Tool_1": tool(InstallLocation=r"C:\Two"),
            }},
        }
        for label, programs in cases.items():
            with self.subTest(label):
                apps = self.scan_uninstall_keys(**programs)
                self.assertEqual([app.name for app in apps], ["Contoso Tool"] * 2)
                self.assertEqual(len({app.identity_key for app in apps}), 2)

    def test_one_install_seen_twice_is_one_row(self):
        whole = {
            "DisplayName": "Contoso Tool", "DisplayVersion": "1.0",
            "UninstallString": r"C:\Tool\u.exe", "InstallLocation": r"C:\Tool",
        }
        shouting = {**whole, "UninstallString": r"C:\TOOL\U.EXE", "Publisher": "Contoso"}
        stub = {"DisplayName": "Contoso-Tool", "DisplayVersion": "1.0"}
        cases = {
            "both registry views": ({"HKLM64": {"Tool": whole}, "HKLM32": {"Tool": shouting}}, "HKLM64"),
            "a stub first": ({"HKLM64": {"A stub": stub, "Tool": whole}}, "HKLM64"),
            "a stub last": ({"HKLM64": {"Tool": whole}, "HKLM32": {"Z stub": stub}}, "HKLM64"),
        }
        for label, (programs, source) in cases.items():
            with self.subTest(label):
                apps = self.scan_uninstall_keys(**programs)
                self.assertEqual([(app.install_location, app.source) for app in apps], [(r"C:\Tool", source)])

    def test_a_folder_recorded_in_quotes_is_read_without_them(self):
        apps = self.scan_uninstall_keys(HKLM64={
            "Tool": {"DisplayName": "Contoso Tool", "InstallLocation": '"C:\\Contoso Tool" '},
        })

        self.assertEqual(apps[0].install_location, r"C:\Contoso Tool")

    def test_updates_are_not_listed_as_programs(self):
        apps = self.scan_uninstall_keys(HKLM64={
            "Tool": {"DisplayName": "Contoso Tool"},
            "KB1": {"DisplayName": "Contoso Tool update", "ParentKeyName": "Tool"},
            "KB2": {"DisplayName": "Another update", "ParentDisplayName": "Contoso Tool"},
        })

        self.assertEqual([app.name for app in apps], ["Contoso Tool"])

    def test_store_scan_uses_subprocess_json_without_shell(self):
        payload = [
            {
                "Name": "Contoso.PhotoViewer",
                "Publisher": "CN=Contoso, O=Contoso",
                "Version": "3.2.1",
                "InstallLocation": r"C:\Program Files\WindowsApps\Contoso",
                "PackageFullName": "Contoso.PhotoViewer_3.2.1_x64",
            }
        ]
        completed = mock.Mock(returncode=0, stdout=json.dumps(payload))
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "_run_command", return_value=completed) as run_mock:
            apps = scanner.scan_store_apps()

        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0].publisher, "Contoso")
        self.assertEqual(run_mock.call_args.args[0][0], "powershell")
        self.assertEqual(run_mock.call_args.kwargs["timeout"], 60)

    @staticmethod
    def store_package(name, version="1.0.0.0", architecture="X64", publisher_id="abcdefghjkmnp", **values):
        full_name = f"{name}_{version}_{architecture.lower()}__{publisher_id}"
        return {
            "Name": name, "Version": version, "Architecture": architecture, "PackageFullName": full_name,
            "PackageFamilyName": f"{name}_{publisher_id}", "Publisher": "CN=12345678-ABCD", "SignatureKind": "Store",
            "PublisherDisplayName": "Contoso", "InstallLocation": "C:\\Program Files\\WindowsApps\\" + full_name,
            "IsFramework": False, "IsResourcePackage": False, **values,
        }

    def scan_store(self, *packages, scanner=None):
        scanner = scanner or ApplicationScanner()
        completed = mock.Mock(returncode=0, stdout=json.dumps(packages))
        with mock.patch.object(scanner, "_run_command", return_value=completed):
            return scanner.scan_store_apps()

    def test_store_rows_are_told_apart_by_package_family_and_architecture(self):
        apps = self.scan_store(
            self.store_package("Contoso.Notes.App", DisplayName="Contoso Notes"),
            self.store_package("Contoso.Mail.App", DisplayName="Contoso Mail", Architecture="Arm64"),
            self.store_package("Contoso.Codec", DisplayName="Codec", Architecture="X86"),
            self.store_package("Contoso.Codec", DisplayName="Codec", SignatureKind="Developer"),
            self.store_package("Contoso.Codec", DisplayName="Codec", SignatureKind="Developer"),
            self.store_package("Contoso.Fonts", DisplayName="Fonts", Architecture="Neutral"),
        )

        self.assertEqual([(app.name, app.architecture, app.signature_kind, app.publisher) for app in apps], [
            ("[Store] Contoso Notes", "x64", "Store", "Contoso"),
            ("[Store] Contoso Mail", "Arm64", "Store", "Contoso"),
            ("[Store] Codec (Contoso.Codec)", "x86", "Store", "Contoso"),
            ("[Store] Codec (Contoso.Codec)", "x64", "Developer", "Contoso"),
            ("[Store] Fonts", "neutral", "Store", "Contoso"),
        ])
        self.assertEqual(apps[0].package_family, "Contoso.Notes.App_abcdefghjkmnp")
        self.assertEqual(len({app.identity_key for app in apps}), 5)

    def test_store_libraries_are_left_out_by_what_windows_says_they_are(self):
        scanner = ApplicationScanner()
        apps = self.scan_store(
            self.store_package("Contoso.FrameworkDesigner", DisplayName="Framework Designer"),
            self.store_package("Contoso.Runtime", IsFramework=True),
            self.store_package("Contoso.Notes.Language", IsResourcePackage=True),
            scanner=scanner,
        )

        self.assertEqual([app.name for app in apps], ["[Store] Framework Designer"])
        for family, library in {
            "contoso.frameworkdesigner_abcdefghjkmnp": False,
            "contoso.runtime_abcdefghjkmnp": True,
            # Nothing but the name to go by for one the Store scan never saw.
            "Microsoft.VCLibs.140.00_8wekyb3d8bbwe": True,
            "Contoso.Paint_abcdefghjkmnp": False,
        }.items():
            self.assertEqual(scanner._is_store_framework(family), library, family)

    def test_a_store_app_keeps_its_identity_across_an_update(self):
        before, after = (
            self.scan_store(self.store_package("Contoso.Notes", version, DisplayName=name))[0]
            for version, name in (("1.0.0.0", "Contoso Notes"), ("2.0.0.0", "Contoso Notes 2"))
        )

        self.assertEqual(before.identity_key, after.identity_key)
        self.assertNotEqual(before.install_location, after.install_location)

    def test_store_apps_show_under_their_own_names_only_when_windows_knows_them(self):
        for names, expected, warned in (
            ({"DisplayName": "Notes: Café"}, "[Store] Notes: Café", False),
            ({}, "[Store] Quick Notes", True),
        ):
            with self.subTest(names):
                scanner = ApplicationScanner()
                with mock.patch.object(scanner, "_log_warning") as warning:
                    apps = self.scan_store(self.store_package("Contoso.QuickNotes", **names), scanner=scanner)
                self.assertEqual([app.name for app in apps], [expected])
                self.assertEqual(warning.called, warned)

    def test_store_packages_with_one_name_on_screen_say_which_they_are(self):
        apps = self.scan_store(
            self.store_package("Contoso.Shell.One", DisplayName="Shell Pack"),
            self.store_package("Contoso.Shell.Two", DisplayName="Shell Pack"),
        )

        self.assertEqual(
            [app.name for app in apps],
            ["[Store] Shell Pack (Contoso.Shell.One)", "[Store] Shell Pack (Contoso.Shell.Two)"],
        )

    def test_a_part_of_windows_has_no_removal_command(self):
        packages = [
            self.store_package("Contoso.LockScreen", DisplayName="Lock", SignatureKind="System"),
            self.store_package("Contoso.Notes", DisplayName="Notes"),
        ]

        self.assertEqual([app.uninstall_command for app in self.scan_store(*packages)], [
            "", "Remove-AppxPackage Contoso.Notes_1.0.0.0_x64__abcdefghjkmnp",
        ])

    def test_provisioned_libraries_follow_the_store_scan(self):
        scanner = ApplicationScanner()
        self.scan_store(self.store_package("Contoso.FrameworkDesigner", DisplayName="Designer"),
                        self.store_package("Contoso.Runtime", IsFramework=True), scanner=scanner)
        packages = [
            {"DisplayName": name, "PublisherId": "abcdefghjkmnp", "Version": "1.0", "PackageName": f"{name}_1.0"}
            for name in ("Contoso.FrameworkDesigner", "Contoso.Runtime", "Contoso.Camera")
        ]
        completed = mock.Mock(returncode=0, stdout=json.dumps(packages))
        with mock.patch.object(scanner, "_run_command", return_value=completed):
            apps = scanner.scan_provisioned_packages()

        self.assertEqual(
            [app.name for app in apps], ["[Provisioned] Contoso.FrameworkDesigner", "[Provisioned] Contoso.Camera"]
        )

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_windows_answers_the_store_script_both_ways(self):
        with_names, without = ApplicationScanner(), ApplicationScanner()
        apps = with_names.scan_store_apps()
        fallback = scanner_module.STORE_SCRIPT.replace("]::new()", "]::missing()")
        self.assertNotEqual(fallback, scanner_module.STORE_SCRIPT)
        with mock.patch.object(scanner_module, "STORE_SCRIPT", fallback), mock.patch.object(without, "_log_warning"):
            plain = without.scan_store_apps()

        self.assertTrue(apps)
        self.assertEqual(
            {(app.identity_key, app.signature_kind) for app in apps},
            {(app.identity_key, app.signature_kind) for app in plain},
        )
        self.assertEqual(with_names._store_frameworks, without._store_frameworks)
        self.assertTrue(all(app.architecture and app.signature_kind and app.install_location for app in apps))

    def test_program_files_scan_finds_executables_and_skips_seen_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Alpha").mkdir()
            (root / "Alpha" / "alpha.exe").write_text("", encoding="utf-8")
            (root / "Beta").mkdir()

            scanner = ApplicationScanner()
            scanner.seen_apps.add(scanner._normalize_name("Alpha"))
            with mock.patch.dict("os.environ", {"ProgramFiles": str(root), "ProgramFiles(x86)": str(root), "LOCALAPPDATA": str(root)}):
                apps = scanner.scan_program_files()

        self.assertEqual(apps, [])

    def test_programs_that_chocolatey_installed_say_so(self):
        """The snapshot has the shape RegistryService.SaveRegistrySnapshot gives it."""
        uninstall = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"

        def snapshot(*keys):
            rows = "".join(
                f'<key installerType="Msi" displayName="x" displayVersion="1"><RegistryView>{view}</RegistryView>'
                f"<KeyPath>{hive}\\{uninstall}\\{name}</KeyPath><UninstallString><![CDATA[a & b]]></UninstallString></key>"
                for hive, view, name in keys
            )
            return f'<?xml version="1.0" encoding="utf-8"?><registrySnapshot><user>S-1</user><keys>{rows}</keys></registrySnapshot>'

        machine, user = "HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"
        files = {
            "contosotool.1.2.0": snapshot((machine, "Registry64", "Tool"), (user, "Registry32", "Mine")),
            "contosotool.extras.1.0": snapshot((machine, "Registry32", "Extras")),
            "contosotool.old.1.0": snapshot((machine, "Registry64", "Old")),  # that package is gone
            "broken.1.0.0": "<registrySnapshot><keys>",
        }

        def program(name, hive, base, key):
            return Application(name=name, uninstall_registry_key=f"{hive}\\{base}\\{key}", uninstall_command="x")

        native = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        wow = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        rows = [
            program("Tool", machine, native, "TOOL"), program("Tool x86", machine, wow, "Tool"),
            program("Mine", user, native, "Mine"), program("Extras", machine, wow, "Extras"),
            program("Extras x64", machine, native, "Extras"), program("Old", machine, native, "Old"),
            Application(name="No key"),
        ]
        scanner = ApplicationScanner()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "chocolatey"
            for package in ("contosotool", "contosotool.extras", "broken", "plain"):
                (home / "lib" / package).mkdir(parents=True)
            for name, text in files.items():
                (home / ".chocolatey" / name).mkdir(parents=True)
                (home / ".chocolatey" / name / ".registry").write_text(text, encoding="utf-8")
            with mock.patch.dict("os.environ", {"ProgramData": tmp}), \
                    mock.patch.object(scanner, "scan_registry", return_value=rows), \
                    mock.patch("sys.stderr", io.StringIO()):
                scanner.scan_all({"registry", "chocolatey"}, skip_hashing=True, skip_last_used=True)

        self.assertEqual({app.name: app.chocolatey_id for app in scanner.applications if app.app_type == "Desktop"}, {
            "Tool": "contosotool", "Tool x86": "", "Mine": "contosotool", "Extras": "contosotool.extras",
            "Extras x64": "", "Old": "", "No key": "",
        })
        diagnostic = next(d for d in scanner.scan_diagnostics if d.source == "Chocolatey")
        self.assertEqual(len(diagnostic.warnings), 1)
        self.assertIn("broken", diagnostic.warnings[0])

    def scan_folders(self, root, programs, sources=("program_files", "portable"), rows=()):
        """Scan root/Program Files and root/home/Tools against these registered programs."""
        fake_winreg = FakeWinreg({r"SOFTWARE\TestApps": programs})
        scanner = ApplicationScanner()
        scanner.applications = list(rows)
        folders = {
            "ProgramFiles": str(root / "Program Files"), "ProgramFiles(x86)": str(root / "Program Files"),
            "LOCALAPPDATA": str(root / "home" / "local"), "USERPROFILE": str(root / "home"), "HOMEDRIVE": "Z:",
        }
        with mock.patch.dict("os.environ", folders), \
                mock.patch.object(scanner_module, "winreg", fake_winreg), \
                mock.patch.object(scanner_module, "REGISTRY_PATHS", [
                    (fake_winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\TestApps", "HKLM64"),
                ]):
            for source in sources:
                scanner.applications += getattr(scanner, {
                    "program_files": "scan_program_files", "portable": "scan_portable_apps",
                }[source])()
        return scanner.applications[len(rows):]

    @staticmethod
    def add_program(root, *parts):
        path = root.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"MZ")
        return str(path)

    def test_folders_of_registered_programs_are_not_listed_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            files = root / "Program Files"
            self.add_program(files, "Located", "located.exe")
            icon = self.add_program(files, "Iconic", "bin", "iconic.exe")
            self.add_program(files, "Iconic", "start.exe")
            uninstaller = self.add_program(files, "Removable", "remove.exe")
            hidden = self.add_program(files, "Hidden", "hidden.exe")
            self.add_program(files, "Orphan", "orphan.exe")
            self.add_program(files, "Orphan Two", "two.exe")
            programs = {
                "located": {"DisplayName": "One", "InstallLocation": f'"{files / "LOCATED"}\\"'},
                "iconic": {"DisplayName": "Two", "DisplayIcon": f'"{icon}",-101'},
                "removable": {"DisplayName": "Three", "UninstallString": f'"{uninstaller}" /S _?={files}'},
                # A folder above the program's own says nothing about its neighbors.
                "careless": {"DisplayName": "Four", "InstallLocation": str(files)},
                # Windows shows no row for this one, so its folder has to stay.
                "hidden": {"DisplayName": "Five", "SystemComponent": "1", "DisplayIcon": hidden},
                # "Orphan" is not the owner of "Orphan Two", nor the other way round.
                "two": {"DisplayName": "Six", "InstallLocation": str(files / "Orphan Two")},
            }

            apps = self.scan_folders(root, programs)

        self.assertEqual([(app.name, app.app_type) for app in apps], [
            ("Hidden", "Desktop (Unregistered)"), ("Orphan", "Desktop (Unregistered)"),
        ])

    def test_a_folder_is_listed_by_one_folder_scan_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            # Both scans look here.
            self.add_program(root, "home", "local", "Programs", "Shared", "shared.exe")
            self.add_program(root, "home", "local", "Programs", "Packaged", "packaged.exe")
            self.add_program(root, "home", "Tools", "Kept", "kept.exe")
            self.add_program(root, "home", "Tools", "Scooped", "scooped.exe")
            tools = root / "home" / "Tools"
            rows = [
                Application(name="A", source="Scoop", install_location=str(tools / "Scooped" / "current")),
                # What starts with Windows says nothing about how the program got here.
                Application(name="B", source="Startup Folder", executable_path=str(tools / "Kept" / "kept.exe")),
            ]
            packaged = {"p": {"DisplayName": "P", "DisplayIcon": str(
                root / "home" / "local" / "Programs" / "Packaged" / "packaged.exe")}}

            both = self.scan_folders(root, packaged, rows=rows)
            alone = self.scan_folders(root, packaged, sources=("portable",), rows=rows)

        self.assertEqual([(app.name, app.source) for app in both], [
            ("Shared", "Program Files Scan"), ("Kept", "Portable"),
        ])
        self.assertEqual([(app.name, app.source) for app in alone], [("Shared", "Portable"), ("Kept", "Portable")])

    def test_a_leftover_folder_is_named_after_its_main_program(self):
        def describe(path):
            return {
                "suite.exe": {"ProductName": "Contoso Suite", "ProductVersion": "2, 1, 0, 0",
                              "CompanyName": "Contoso"},
                "old.exe": {"FileDescription": "Contoso Old", "FileVersion": "3.0.1+build.5 (release)"},
                "wab.exe": {"ProductName": "Microsoft\xae Windows\xae Operating System", "ProductVersion": "10.0"},
                "unins000.exe": {"ProductName": "Setup"}, "vcredist_x64.exe": {"ProductName": "Runtime"},
            }.get(Path(path).name, {})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            files = root / "Program Files"
            for parts in (("CS2", "suite.exe"), ("CS2", "unins000.exe"), ("Old", "old.exe"), ("Mail", "wab.exe"),
                          ("Bare", "bare.exe"), ("Deep", "unins000.exe"), ("Deep", "vcredist_x64.exe"),
                          ("Deep", "bin", "deep.exe")):
                self.add_program(files, *parts)
            (files / "CS2" / "unins000.exe").write_bytes(b"MZ" * 600_000)

            with mock.patch.object(scanner_module, "read_version_info", side_effect=describe):
                apps = self.scan_folders(root, {})

        self.assertEqual({app.name: (app.version, app.publisher, Path(app.executable_path).name) for app in apps}, {
            "Contoso Suite": ("2.1.0.0", "Contoso", "suite.exe"),
            "Contoso Old": ("3.0.1", "", "old.exe"),
            "Mail": ("10.0", "", "wab.exe"),
            "Bare": ("", "", "bare.exe"),
            "Deep": ("", "", "deep.exe"),
        })

    def test_a_program_that_registers_no_folder_is_matched_by_name_and_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for name in ("njs", "njs-old", "plaintool"):
                self.add_program(root, "Program Files", name, f"{name}.exe")
            details = {
                "njs.exe": {"ProductName": "Contoso.js", "ProductVersion": "24.1.0.0"},
                "njs-old.exe": {"ProductName": "Contoso.js", "ProductVersion": "22.0.0"},
            }
            programs = {
                "{1}": {"DisplayName": "Contoso.js", "DisplayVersion": "24.1.0"},
                "{2}": {"DisplayName": "PlainTool", "DisplayVersion": "5.0"},
            }
            with mock.patch.object(
                scanner_module, "read_version_info", side_effect=lambda path: details.get(Path(path).name, {}),
            ):
                apps = self.scan_folders(root, programs)

        self.assertEqual([(app.name, app.version) for app in apps], [("Contoso.js", "22.0.0")])

    def test_the_main_program_is_the_same_on_every_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            names = [f"tool-{letter}.exe" for letter in "abcdefgh"]
            for name in names:
                (Path(tmp) / name).write_bytes(b"MZ")
            picked = ApplicationScanner()._find_primary_executable(Application(name="Tool", install_location=tmp))

        self.assertEqual(Path(picked).name, "tool-h.exe")

    def test_version_details_come_from_the_program_file(self):
        info = read_version_info(sys.executable)
        self.assertEqual(info["CompanyName"], "Python Software Foundation")
        self.assertEqual(info["ProductName"], "Python")
        self.assertEqual(info["ProductVersion"], platform.python_version())
        self.assertEqual(read_version_info(__file__), {})
        self.assertEqual(read_version_info(str(Path(__file__).with_name("gone.exe"))), {})

    def test_parse_winget_table(self):
        output = "\n".join(
            [
                "Name                  Id                         Version",
                "----------------------------------------------------------",
                "Alpha App             Acme.Alpha                 1.0.0",
                "Beta Tool             Contoso.Beta               2.0.0",
            ]
        )

        packages = ApplicationScanner()._parse_winget_table(output)

        self.assertEqual(packages[0]["Name"], "Alpha App")
        self.assertEqual(packages[0]["Id"], "Acme.Alpha")
        self.assertEqual(packages[1]["Version"], "2.0.0")

    def test_parse_winget_table_handles_localized_headers_by_package_id(self):
        output = "\n".join(
            [
                "Nom                   Identifiant                Version",
                "----------------------------------------------------------",
                "Alpha App             Acme.Alpha                 1.0.0",
                "Beta Tool             Contoso.Beta               2.0.0",
            ]
        )

        packages = ApplicationScanner()._parse_winget_table(output)

        self.assertEqual(packages[0], {"Name": "Alpha App", "Id": "Acme.Alpha", "Version": "1.0.0"})
        self.assertEqual(packages[1], {"Name": "Beta Tool", "Id": "Contoso.Beta", "Version": "2.0.0"})

    def test_winget_map_warns_when_text_output_is_unparseable(self):
        scanner = ApplicationScanner()
        json_failure = mock.Mock(returncode=1, stdout="")
        text_result = mock.Mock(returncode=0, stdout="sortie inconnue sans colonnes ni identifiants")

        with mock.patch.object(scanner, "_run_command", side_effect=[json_failure, text_result]), mock.patch.object(
            scanner, "_log_warning"
        ) as warning_mock:
            packages = scanner._read_winget_table()

        self.assertEqual(packages, [])
        self.assertIn("Update App Installer", warning_mock.call_args.args[0])

    def test_winget_map_handles_missing_stdout_from_decode_failure(self):
        scanner = ApplicationScanner()
        json_failure = mock.Mock(returncode=1, stdout=None)
        text_result = mock.Mock(returncode=0, stdout=None)

        with mock.patch.object(scanner, "_run_command", side_effect=[json_failure, text_result]):
            self.assertEqual(scanner._read_winget_table(), [])

    def test_powershell_output_keeps_every_letter(self):
        # Built from numbers so the script itself stays plain ASCII.
        result = ApplicationScanner()._run_powershell(
            "[string][char]0xE9 + [char]0x434 + [char]0x65E5", timeout=60, label="letters"
        )

        self.assertEqual(result.stdout.strip(), "".join(map(chr, (0xE9, 0x434, 0x65E5))))

    def test_powershell_collectors_read_utf8(self):
        scanner = ApplicationScanner()
        empty = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(scanner, "_run_command", return_value=empty) as run_mock:
            for collect in (
                scanner.scan_store_apps, scanner.scan_scheduled_tasks,
                scanner.scan_windows_features, scanner.scan_provisioned_packages,
            ):
                collect()

        scripts = [call.args[0][-1] for call in run_mock.call_args_list if call.args[0][0] == "powershell"]
        self.assertEqual(len(scripts), 4)
        for script in scripts:
            self.assertTrue(script.startswith("[Console]::OutputEncoding"), script)

    def test_scan_all_records_source_diagnostics(self):
        scanner = ApplicationScanner()

        with mock.patch.object(scanner, "scan_registry", return_value=[Application(name="Alpha")]), \
                mock.patch.object(scanner, "_apply_last_used_dates"), \
                mock.patch.object(scanner, "_apply_virustotal_hashes"):
            apps = scanner.scan_all(include_sources={"registry"})

        self.assertEqual([app.name for app in apps], ["Alpha"])
        diagnostics = {diagnostic.source: diagnostic for diagnostic in scanner.scan_diagnostics}
        self.assertEqual(diagnostics["Windows Registry"].status, "ok")
        self.assertEqual(diagnostics["Windows Registry"].row_count, 1)
        self.assertEqual(diagnostics["Microsoft Store"].status, "skipped")
        self.assertEqual(diagnostics["winget"].status, "skipped")

    def test_scan_all_preserves_same_name_rows_from_distinct_sources(self):
        scanner = ApplicationScanner()
        with mock.patch.object(
            scanner,
            "scan_registry",
            return_value=[Application(name="Alpha", source="HKLM64")],
        ), mock.patch.object(
            scanner,
            "scan_store_apps",
            return_value=[Application(name="Alpha", source="Microsoft Store")],
        ), mock.patch.object(scanner, "_apply_last_used_dates"), mock.patch.object(
            scanner, "_apply_virustotal_hashes"
        ):
            apps = scanner.scan_all(include_sources={"registry", "store"})

        self.assertEqual(len(apps), 2)
        self.assertEqual({app.source for app in apps}, {"HKLM64", "Microsoft Store"})
        self.assertEqual(len({app.identity_key for app in apps}), 2)

    def test_scan_all_records_failed_source_diagnostics(self):
        scanner = ApplicationScanner()

        with mock.patch.object(scanner, "scan_registry", side_effect=OSError("registry denied")), \
                mock.patch.object(scanner, "_apply_last_used_dates"), \
                mock.patch.object(scanner, "_apply_virustotal_hashes"):
            apps = scanner.scan_all(include_sources={"registry"})

        self.assertEqual(apps, [])
        diagnostic = next(d for d in scanner.scan_diagnostics if d.source == "Windows Registry")
        self.assertEqual(diagnostic.status, "failed")
        self.assertEqual(diagnostic.row_count, 0)
        self.assertEqual(diagnostic.warnings, ["registry denied"])

    def test_package_manager_consistency_flags_rows_without_local_evidence(self):
        scanner = ApplicationScanner()
        scanner.applications = [
            Application(name="Alpha App", app_type="Desktop", source="HKLM64"),
            Application(name="Alpha App", app_type="Chocolatey", source="Chocolatey"),
            Application(name="Ghost Tool", app_type="Scoop", source="Scoop"),
        ]

        scanner._apply_package_manager_consistency()

        self.assertEqual(scanner.applications[1].consistency_status, "")
        self.assertEqual(
            scanner.applications[2].consistency_status,
            "No registry, Store, Program Files, or executable evidence",
        )

    def test_winget_client_maps_use_structured_winget_packages(self):
        scanner = ApplicationScanner()
        packages = [
            {
                "Name": "Alpha App",
                "Id": "Acme.Alpha",
                "Source": "winget",
                "InstalledVersion": "1.0.0",
                "IsUpdateAvailable": True,
                "AvailableVersion": "2.0.0",
            },
            {
                "Name": "ARP Only",
                "Id": r"ARP\Machine\X64\ARP Only",
                "Source": None,
                "IsUpdateAvailable": False,
                "AvailableVersion": "",
            },
        ]

        rows = [Application(name=package["Name"], source="HKLM64") for package in packages]
        scanner.applications = rows
        found = winget.read_client(packages)

        pairs = scanner._join_winget_packages(found)

        self.assertEqual([(row.name, package["Id"]) for row, package, _match in pairs], [("Alpha App", "Acme.Alpha")])
        self.assertEqual(list(scanner._newer_versions(found).items()), [(("Acme.Alpha", "1.0.0"), "2.0.0")])

    def test_pip_scan_parses_json_packages(self):
        completed = mock.Mock(
            returncode=0,
            stdout=json.dumps([{"name": "requests", "version": "2.32.3"}]),
        )
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "_run_command", return_value=completed):
            apps = scanner.scan_pip()

        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0].name, "requests")
        self.assertEqual(apps[0].app_type, "Python Package")

    def test_pip_scan_skips_in_frozen_mode_without_interpreter(self):
        scanner = ApplicationScanner()
        with mock.patch.object(scanner_module.sys, "frozen", True, create=True), \
                mock.patch.object(scanner_module.shutil, "which", return_value=None), \
                mock.patch.object(scanner, "_log_warning") as warn_mock:
            apps = scanner.scan_pip()

        self.assertEqual(apps, [])
        warn_mock.assert_called_once()
        self.assertIn("frozen", warn_mock.call_args[0][0])

    def test_pip_scan_uses_external_interpreter_when_frozen(self):
        scanner = ApplicationScanner()
        completed = mock.Mock(
            returncode=0,
            stdout=json.dumps([{"name": "numpy", "version": "1.26.0"}]),
        )
        with mock.patch.object(scanner_module.sys, "frozen", True, create=True), \
                mock.patch.object(scanner_module.shutil, "which", return_value=r"C:\Python312\python.exe"), \
                mock.patch.object(scanner, "_run_command", return_value=completed) as run_mock:
            apps = scanner.scan_pip()

        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0].name, "numpy")
        self.assertEqual(run_mock.call_args.args[0][0], r"C:\Python312\python.exe")

    def test_portable_app_scan_finds_exe_bearing_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            portable_dir = Path(tmp) / "Portable"
            portable_dir.mkdir()
            (portable_dir / "MyTool").mkdir()
            (portable_dir / "MyTool" / "mytool.exe").write_text("", encoding="utf-8")
            (portable_dir / "EmptyDir").mkdir()

            scanner = ApplicationScanner()
            with mock.patch.dict("os.environ", {"LOCALAPPDATA": "", "USERPROFILE": str(tmp), "HOMEDRIVE": "Z:"}):
                apps = scanner.scan_portable_apps()

            names = {a.name for a in apps}
            self.assertIn("MyTool", names)
            self.assertNotIn("EmptyDir", names)
            tool = next(a for a in apps if a.name == "MyTool")
            self.assertEqual(tool.app_type, "Portable")
            self.assertEqual(tool.source, "Portable")

    def test_windows_features_scan_parses_enabled_features(self):
        payload = json.dumps([
            {"FeatureName": "Microsoft-Hyper-V"},
            {"FeatureName": "Containers"},
        ])
        completed = mock.Mock(returncode=0, stdout=payload)
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "_run_command", return_value=completed):
            apps = scanner.scan_windows_features()

        self.assertEqual(len(apps), 2)
        self.assertEqual(apps[0].name, "Microsoft-Hyper-V")
        self.assertEqual(apps[0].app_type, "Windows Feature")

    def test_windows_features_go_by_the_names_windows_shows(self):
        rows = [
            {"FeatureName": "Microsoft-Hyper-V", "Caption": "Hyper-V Platform", "Method": "Win32_OptionalFeature"},
            {"FeatureName": "Containers-HNS", "Caption": None, "Method": "Win32_OptionalFeature"},
            {"FeatureName": "Print-X86", "Caption": "Print Tools", "Method": "Win32_OptionalFeature"},
            {"FeatureName": "Print-X64", "Caption": "Print Tools", "Method": "Win32_OptionalFeature"},
        ]
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "_run_command", return_value=mock.Mock(returncode=0, stdout=json.dumps(rows))):
            apps = scanner._run_diagnostic_step("features", scanner.scan_windows_features)

        self.assertEqual([(app.name, app.service_name) for app in apps], [
            ("Hyper-V Platform", "Microsoft-Hyper-V"), ("Containers-HNS", "Containers-HNS"),
            ("Print Tools (Print-X86)", "Print-X86"), ("Print Tools (Print-X64)", "Print-X64"),
        ])
        # AppList 1.9 knew a feature by this name alone, so a comparison has to pair the two.
        before = Application(name="Microsoft-Hyper-V", source="Windows Feature", app_type="Windows Feature")
        self.assertEqual(apps[0].identity_key, before.identity_key)
        (diagnostic,) = scanner.scan_diagnostics
        self.assertEqual((diagnostic.status, diagnostic.method), ("ok", "Win32_OptionalFeature"))
        report = describe_record(build_record(ScanResult(apps, scanner.scan_diagnostics)))
        self.assertIn("    This PC. Read without problems. Asked Win32_OptionalFeature.\n", report)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "apps.txt"
            write_txt_export([apps[0], Application(name="Fax", service_name="Fax", app_type="Service")], str(path))
            text = path.read_text(encoding="utf-8")
        self.assertIn("Feature Name:     Microsoft-Hyper-V\n", text)
        self.assertIn("Service Name:     Fax\n", text)
        reasons = [result["reason"] for result in check_requirements(["Microsoft-Hyper-V"], apps)["results"]]
        self.assertIn("feature name is Microsoft-Hyper-V", "".join(reasons))

    def test_windows_features_have_a_second_way_to_be_read(self):
        """Run the script for real, with stand-ins for the commands that read this PC."""
        source = r"""
            @([pscustomobject]@{ Name = 'Contoso-Tool'; FeatureName = 'Contoso-Tool'; Caption = 'Contoso Tool'; State = 'Enabled' },
              [pscustomobject]@{ Name = 'Off'; FeatureName = 'Off'; Caption = 'Off'; State = 'Disabled' })"""
        cim, dism = "Get-CimInstance Win32_OptionalFeature -Filter 'InstallState = 1'", "Get-WindowsOptionalFeature -Online"
        broken = r"Get-Item C:\AppList-has-no-such-folder"
        for replies, method, names in (
            ({cim: f"{source}[0..0]", dism: broken}, "Win32_OptionalFeature", ["Contoso Tool"]),
            ({cim: broken, dism: source}, "Get-WindowsOptionalFeature", ["Contoso-Tool"]),
        ):
            with self.subTest(method=method):
                scanner = ApplicationScanner()
                run = scanner._run_command

                def run_with_replies(arguments, **options):
                    script = arguments[-1]
                    for command, reply in replies.items():
                        self.assertEqual(script.count(command), 1)
                        script = script.replace(command, reply)
                    return run([*arguments[:-1], script], **options)

                with mock.patch.object(scanner, "_run_command", side_effect=run_with_replies):
                    apps = scanner._run_diagnostic_step("features", scanner.scan_windows_features)
                self.assertEqual([app.name for app in apps], names)
                (diagnostic,) = scanner.scan_diagnostics
                self.assertEqual((diagnostic.method, diagnostic.warnings), (method, []))

    def test_driver_scan_parses_pnputil_output(self):
        pnputil_output = (
            "Microsoft PnP Utility\n\n"
            "Published Name:     oem42.inf\n"
            "Original Name:      igdlh64.inf\n"
            "Provider Name:      Intel Corporation\n"
            "Class Name:         Display adapters\n"
            "Class GUID:         {4d36e968}\n"
            "Driver Version:     31.0.101.5768\n"
            "Signer Name:        Microsoft Windows Hardware\n\n"
            "Published Name:     oem7.inf\n"
            "Original Name:      e1d.inf\n"
            "Provider Name:      Intel\n"
            "Class Name:         Net\n"
            "Driver Version:     12.18.9.23\n"
            "Signer Name:        Microsoft Windows Hardware\n\n"
        )
        completed = mock.Mock(returncode=0, stdout=pnputil_output)
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "_run_command", return_value=completed):
            apps = scanner.scan_drivers()

        self.assertEqual(len(apps), 2)
        self.assertEqual(apps[0].name, "igdlh64.inf")
        self.assertEqual(apps[0].publisher, "Intel Corporation")
        self.assertEqual(apps[0].version, "31.0.101.5768")
        self.assertEqual(apps[0].app_type, "Driver")

    def test_wsl_scan_parses_distro_list(self):
        wsl_output = (
            "  NAME            STATE           VERSION\n"
            "* Ubuntu-22.04    Running         2\n"
            "  Debian          Stopped         1\n"
        ).encode("utf-16-le")
        completed = mock.Mock(returncode=0, stdout=wsl_output)
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "_run_command", return_value=completed):
            apps = scanner.scan_wsl_distros()

        self.assertEqual(len(apps), 2)
        self.assertEqual(apps[0].name, "Ubuntu-22.04")
        self.assertEqual(apps[0].version, "WSL 2")
        self.assertEqual(apps[0].app_type, "WSL Distro")
        self.assertEqual(apps[1].name, "Debian")
        self.assertEqual(apps[1].consistency_status, "Stopped")

    def test_scan_all_skip_flags_record_skipped_diagnostics(self):
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "scan_registry", return_value=[Application(name="Alpha")]):
            scanner.scan_all(
                include_sources={"registry"},
                skip_network=True,
                skip_hashing=True,
                skip_last_used=True,
            )

        diag_map = {d.source: d.status for d in scanner.scan_diagnostics}
        self.assertEqual(diag_map["winget"], "skipped")
        self.assertEqual(diag_map["Last-used activity"], "skipped")
        self.assertEqual(diag_map["Executable hashing"], "skipped")
        self.assertEqual(diag_map["Windows Registry"], "ok")

    def test_userassist_timestamp_parser_reads_filetime_offset(self):
        scanner = ApplicationScanner()
        payload = bytearray(72)
        struct.pack_into("<Q", payload, 60, self._filetime(datetime(2026, 6, 27, 14, 30, 5)))

        self.assertEqual(scanner._extract_userassist_timestamp(bytes(payload)), "2026-06-27 14:30:05")

    def test_last_used_enrichment_prefers_newest_matching_signal(self):
        scanner = ApplicationScanner()
        scanner.applications = [
            Application(name="Alpha App", executable_path=r"C:\Alpha\alpha.exe"),
            Application(name="BetaTool", executable_path=r"C:\Beta\beta.exe"),
        ]

        alpha_key, beta_key = r"c:\alpha\alpha.exe", r"c:\beta\beta.exe"
        with mock.patch.object(
            scanner,
            "_build_userassist_last_used_map",
            return_value={alpha_key: "2026-06-27 09:00:00", beta_key: "2026-06-26 09:00:00"},
        ), mock.patch.object(
            scanner,
            "_build_prefetch_last_used_map",
            return_value={"alpha.exe": "2026-06-27 11:00:00", "beta.exe": "2026-06-25 10:00:00"},
        ):
            scanner._apply_last_used_dates()

        self.assertEqual(
            [app.last_used for app in scanner.applications],
            ["2026-06-27 11:00:00 (Prefetch)", "2026-06-26 09:00:00 (UserAssist)"],
        )

    def date_rows(self, rows, userassist=(), prefetch=(), icons=None):
        """Return the names of the rows that these launches date."""
        scanner = ApplicationScanner()
        scanner.applications = rows
        entries = [
            (scanner_module.winreg.HKEY_LOCAL_MACHINE, "Uninstall", "HKLM64", name, FakeKey("subkey", {"DisplayIcon": icon}))
            for name, icon in (icons or {}).items()
        ]
        when = "2026-06-27 09:00:00"
        with mock.patch.object(scanner, "_build_userassist_last_used_map", return_value=dict.fromkeys(userassist, when)), \
                mock.patch.object(scanner, "_build_prefetch_last_used_map", return_value=dict.fromkeys(prefetch, when)), \
                mock.patch.object(scanner, "_uninstall_entries", return_value=entries), \
                mock.patch.object(scanner, "_get_registry_value", side_effect=lambda key, name: key.payload.get(name, "")):
            scanner._apply_last_used_dates()
        return [app.name for app in rows if app.last_used_date]

    def test_a_launch_dates_only_the_program_it_started(self):
        def store(name):
            return Application(name=name, app_type="Store App", package_family=f"{name}_8wekyb3d8bbwe",
                               install_location=rf"C:\Program Files\WindowsApps\{name}_1.0_x64__8wekyb3d8bbwe")

        def program(name, folder="", **fields):
            return Application(name=name, install_location=folder, **fields)

        steam, tool = r"C:\Program Files (x86)\Steam", r"C:\Contoso\Tool"
        paths = {"ProgramFiles": r"C:\Program Files", "ProgramFiles(x86)": r"C:\Program Files (x86)", "SystemRoot": r"C:\Windows"}
        cases = {
            "one Microsoft package of two": (
                [store("Microsoft.Paint"), store("Microsoft.WindowsStore")], ["microsoft.paint_8wekyb3d8bbwe!app"],
                ["Microsoft.Paint"],
            ),
            "a family that isn't listed": ([store("Microsoft.Paint")], ["microsoft.photos_8wekyb3d8bbwe!app"], []),
            "a program below its folder": ([program("Tool", tool + "\\")], [r"c:\contoso\tool\bin\tool.exe"], ["Tool"]),
            "a folder that only starts the same": ([program("Tool", tool)], [r"c:\contoso\toolbox\box.exe"], []),
            "the inner of two folders": (
                [program("Steam", steam), program("Game", steam + r"\steamapps\common\Game")],
                [r"c:\program files (x86)\steam\steamapps\common\game\game.exe"], ["Game"],
            ),
            "another program in the maker's folder": (
                [program("Editor", r"C:\Contoso"), program("Notes", r"C:\Contoso\Notes")], [r"c:\contoso\paint\paint.exe"], [],
            ),
            "a program directly in a folder that holds others": (
                [program("Steam", steam), program("Game", steam + r"\steamapps\common\Game")],
                [r"c:\program files (x86)\steam\steam.exe"], ["Steam"],
            ),
            "its own icon file below its folder": (
                [program("Tool", tool, executable_path=tool + r"\bin\tool.exe")], [r"c:\contoso\tool\bin\helper.exe"], ["Tool"],
            ),
            "one folder with two programs": ([program("Office", tool), program("Notes", tool)], [r"c:\contoso\tool\word.exe"], []),
            "its own file in a shared folder": (
                [program("Office", tool), program("Notes", tool, executable_path=tool + r"\Notes.exe")],
                [r"c:\contoso\tool\notes.exe"], ["Notes"],
            ),
            "the folder every program is in": ([program("Odd", r"C:\Program Files")], [r"c:\program files\other\other.exe"], []),
            "an uninstaller": ([program("Tool", tool)], [r"c:\contoso\tool\unins000.exe"], []),
            "a row that isn't a program": (
                [program("Service", tool, app_type="Service")], [r"c:\contoso\tool\tool.exe"], [],
            ),
            "only a name in common": ([program("Contoso Tool"), program("tool.exe")], [r"d:\contoso tool\tool.exe"], []),
        }
        for case, (rows, launched, dated) in cases.items():
            with self.subTest(case), mock.patch.dict("os.environ", paths):
                self.assertEqual(self.date_rows(rows, launched), dated)

    def test_a_program_owns_the_folder_named_after_it_in_the_makers_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            maker = Path(tmp) / "Contoso"
            for name in ("Contoso Paint 2026", "Contoso Notes", "Contoso Draw"):
                (maker / name).mkdir(parents=True)
            for folder, dated in (
                ("Contoso Paint 2026", ["Contoso Paint 2026"]), ("Contoso Notes", ["Contoso Notes"]), ("Contoso Draw", []),
            ):
                with self.subTest(folder):
                    rows = [Application(name=name, install_location=str(maker)) for name in ("Contoso Paint 2026", "Contoso Notes")]
                    launched = ApplicationScanner._program_path(str(maker / folder / "program.exe"))
                    self.assertEqual(self.date_rows(rows, [launched]), dated)
                    (maker / folder / f"{folder}.exe").touch()
                    rows = [Application(name=row.name, install_location=str(maker)) for row in rows]
                    self.assertEqual(self.date_rows(rows, prefetch=[f"{folder}.exe".lower()]), dated)
            for name in ("..", r"\\server\share"):
                with self.subTest(name), mock.patch.object(scanner_module.os.path, "isdir", return_value=False) as looked:
                    self.date_rows([Application(name=name, install_location=str(maker))], [r"c:\other\a.exe"])
                    self.assertFalse([call for call in looked.call_args_list if "server" in str(call)])

    def test_a_registered_icon_says_which_program_a_launch_belongs_to(self):
        for icon, launched, dated in (
            (r"C:\Contoso\tool.exe", r"c:\contoso\tool.exe", True),
            (r'"C:\Contoso\tool.exe",0', r"c:\contoso\tool.exe", True),
            (r"C:\Contoso, Inc\tool.exe,-101", r"c:\contoso, inc\tool.exe", True),
            (r"C:\Contoso, Inc\tool.exe", r"c:\contoso, inc\tool.exe", True),
            (r"C:\Contoso\tool.ico", r"c:\contoso\tool.exe", False),
            ("tool.exe", r"c:\contoso\tool.exe", False),
        ):
            with self.subTest(icon):
                row = Application(name="Tool", uninstall_registry_key=r"HKEY_LOCAL_MACHINE\Uninstall\{A}")
                self.assertEqual(self.date_rows([row], [launched], icons={"{A}": icon}), ["Tool"] * dated)

    def test_a_program_name_counts_only_when_one_row_has_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            folders = [Path(tmp) / name for name in ("One", "Two")]
            for folder, programs in zip(folders, (("helper.exe", "one.exe", "unins000.exe"), ("helper.exe", "A" * 40 + ".exe"))):
                (folder / "bin").mkdir(parents=True)
                for program in programs:
                    (folder / program).touch()
            (folders[0] / "bin" / "inner").mkdir()
            (folders[0] / "bin" / "inner" / "inner.exe").touch()
            (folders[0] / "bin" / "stray.exe").touch()
            for launched, dated in (
                ("one.exe", ["One"]), ("helper.exe", []), ("inner.exe", ["Inner"]), ("a" * 29, ["Two"]), ("unins000.exe", []), ("two.exe", []),
                ("stray.exe", []),
            ):
                with self.subTest(launched):
                    rows = [
                        *(Application(name=folder.name, install_location=str(folder)) for folder in folders),
                        Application(name="Inner", install_location=str(folders[0] / "bin" / "inner")),
                    ]
                    self.assertEqual(self.date_rows(rows, prefetch=[launched]), dated)

    def test_userassist_is_read_by_full_path_and_store_id(self):
        def value(when=datetime(2026, 1, 15, 3, 30), size=72):
            payload = bytearray(size)
            struct.pack_into("<Q", payload, 60, self._filetime(when) if when else 0)
            # An older layout had a time here. Today it's a counter.
            struct.pack_into("<Q", payload, 8, self._filetime(datetime(2020, 1, 1)))
            return bytes(payload)

        system, unknown = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", "{00000000-0000-0000-0000-000000000001}"
        count = {
            r"C:\Contoso\Tool.exe": value(), system + r"\cmd.exe": value(), unknown + r"\lost.exe": value(),
            "Contoso.Notes_8wekyb3d8bbwe!App": value(), "MSEdge": value(), "UEME_CTLSESSION": value(size=1612),
            r"C:\Contoso\Never.exe": value(None), r"C:\Contoso\Old.exe": value(size=16 + 60),
            r"C:\Contoso\Tool.lnk": value(),
        }
        root = {"{CEBFF5CD}\\Count": {codecs.encode(name, "rot_13"): payload for name, payload in count.items()}}
        fake_winreg = FakeWinreg({scanner_module.USERASSIST_ROOT: root})
        fake_winreg.EnumKey = lambda key, index: "{CEBFF5CD}"
        with mock.patch.object(scanner_module, "winreg", fake_winreg), \
                mock.patch.object(ApplicationScanner, "_local_time", side_effect=lambda utc: utc.replace("15 03:", "14 22:")):
            launched = ApplicationScanner()._build_userassist_last_used_map()

        command_line = os.path.normcase(os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe"))
        self.assertEqual(launched, dict.fromkeys(
            (r"c:\contoso\tool.exe", command_line, "contoso.notes_8wekyb3d8bbwe!app"), "2026-01-14 22:30:00"
        ))

    def test_launch_times_are_shown_on_this_pcs_clock(self):
        for utc in ("2026-01-15 03:30:00", "2026-07-15 23:30:00"):
            expected = datetime.fromisoformat(utc + "+00:00").astimezone().strftime("%Y-%m-%d %H:%M:%S")
            self.assertEqual(ApplicationScanner._local_time(utc), expected)
        self.assertEqual(ApplicationScanner._local_time(""), "")

    def test_a_scan_says_when_prefetch_cannot_be_read(self):
        for error, words in ((PermissionError(13, "denied"), "administrator"), (FileNotFoundError(2, "gone"), "gone")):
            with self.subTest(words):
                scanner = ApplicationScanner()
                scanner.applications = [Application(name="Tool")]
                with mock.patch.object(scanner_module, "Prefetch", mock.Mock()), \
                        mock.patch.object(scanner_module.os, "listdir", side_effect=error), \
                        mock.patch.object(scanner, "_build_userassist_last_used_map", return_value={}), \
                        mock.patch.object(scanner, "_log_warning") as warning:
                    scanner._apply_last_used_dates()
                self.assertIn("Prefetch", warning.call_args.args[0])
                self.assertIn(words, warning.call_args.args[0])

    def test_virustotal_hash_enrichment_hashes_and_reuses_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe_path = root / "Alpha.exe"
            exe_path.write_bytes(b"alpha executable")
            cache_path = root / "wingetlist-sha-cache.json"
            expected_hash = hashlib.sha256(b"alpha executable").hexdigest()

            scanner = ApplicationScanner()
            scanner.applications = [Application(name="Alpha", executable_path=str(exe_path))]

            with mock.patch.object(scanner, "_hash_cache_path", return_value=cache_path):
                scanner._apply_virustotal_hashes()

            app = scanner.applications[0]
            self.assertEqual(app.sha256_hash, expected_hash)
            self.assertEqual(app.virustotal_url, f"https://www.virustotal.com/gui/file/{expected_hash}")
            self.assertTrue(cache_path.is_file())

            app.sha256_hash = ""
            app.virustotal_url = ""
            with mock.patch.object(scanner, "_hash_cache_path", return_value=cache_path), mock.patch.object(
                scanner, "_hash_file_sha256", side_effect=AssertionError("cache was not reused")
            ):
                scanner._apply_virustotal_hashes()

            self.assertEqual(app.sha256_hash, expected_hash)

    def test_bloatware_flags_publisher_and_name_patterns(self):
        scanner = ApplicationScanner()
        scanner.applications = [
            Application(name="Alpha", publisher="McAfee, Inc.", app_type="Desktop"),
            Application(name="Candy Crush Saga", publisher="King", app_type="Store App"),
            Application(name="WildTangent Games", publisher="Unknown Publisher", app_type="Desktop"),
            Application(name="Legit App", publisher="Legit Corp", app_type="Desktop"),
        ]
        scanner._apply_bloatware_flags()

        self.assertEqual(scanner.applications[0].bloatware, "OEM Bloatware")
        self.assertEqual(scanner.applications[1].bloatware, "OEM Bloatware")
        self.assertEqual(scanner.applications[2].bloatware, "Suspected Bloatware")
        self.assertEqual(scanner.applications[3].bloatware, "")

    def test_normalize_name_strips_nonword_chars(self):
        scanner = ApplicationScanner()
        self.assertEqual(scanner._normalize_name("Alpha App"), "alphaapp")
        self.assertEqual(scanner._normalize_name("Alpha-App"), "alphaapp")
        self.assertEqual(scanner._normalize_name(""), "")

    def test_format_size_handles_all_ranges(self):
        scanner = ApplicationScanner()
        self.assertEqual(scanner._format_size(0), "")
        self.assertEqual(scanner._format_size(-5), "")
        self.assertEqual(scanner._format_size(512), "512 KB")
        self.assertEqual(scanner._format_size(2048), "2.0 MB")
        self.assertEqual(scanner._format_size(2 * 1024 * 1024), "2.00 GB")

    def test_filetime_rejects_future_and_ancient_dates(self):
        scanner = ApplicationScanner()
        self.assertEqual(scanner._filetime_to_string(0), "")
        self.assertEqual(scanner._filetime_to_string(-1), "")
        ancient = int((datetime(1800, 1, 1) - scanner_module.FILETIME_EPOCH).total_seconds() * 10_000_000)
        self.assertEqual(scanner._filetime_to_string(ancient), "")

    # ── Folded-in SoftwareScannerGUI sources ────────────────────────────────

    def test_scheduled_tasks_skip_microsoft_and_disabled(self):
        payload = [
            {"TaskName": "FabrikamUpdate", "TaskPath": "\\", "State": "Ready", "Author": "Fabrikam"},
            {"TaskName": "OneDrive Standalone Update", "TaskPath": "\\Microsoft\\Windows\\OneDrive\\", "State": "Ready", "Author": "MS"},
        ]
        completed = mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "_run_command", return_value=completed):
            apps = scanner.scan_scheduled_tasks()
        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0].name, "FabrikamUpdate")
        self.assertIn("Disable-ScheduledTask", apps[0].uninstall_command)

    def test_task_states_are_words(self):
        for state, word in (
            (0, "Unknown"), (1, "Disabled"), (2, "Queued"), (3, "Ready"), (4, "Running"),
            ("Ready", "Ready"), (5, "5"), (None, ""),
        ):
            scanner = ApplicationScanner()
            payload = json.dumps([{"TaskName": "Update", "TaskPath": "\\", "State": state}])
            with mock.patch.object(scanner, "_run_command", return_value=mock.Mock(returncode=0, stdout=payload)):
                self.assertEqual(scanner.scan_scheduled_tasks()[0].consistency_status, word)

    def test_tasks_are_told_apart_by_their_full_path(self):
        paths = [("\\", "Update"), ("\\", "Up-date"), ("\\Vendor\\", "Update"), ("\\Vendor\\", "Report")]
        tasks = [{"TaskName": name, "TaskPath": folder, "State": "Ready", "Author": "Vendor"} for folder, name in paths]
        runs = []
        for payload in (tasks, tasks[::-1][:3]):
            scanner = ApplicationScanner()
            completed = mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")
            with mock.patch.object(scanner, "_run_command", return_value=completed):
                runs.append({app.identity_key: app for app in scanner.scan_scheduled_tasks()})

        self.assertEqual(
            [app.entry_path for app in runs[0].values()],
            [r"\Update", r"\Up-date", r"\Vendor\Update", r"\Vendor\Report"],
        )
        self.assertEqual({app.install_location for app in runs[0].values()}, {""})
        gone = runs[0].keys() - runs[1].keys()
        self.assertEqual([runs[0][identity].entry_path for identity in gone], [r"\Update"])
        self.assertLessEqual(runs[1].keys(), runs[0].keys())

    def test_startup_items_are_told_apart_by_where_windows_keeps_them(self):
        run = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"

        class RunKeys(FakeWinreg):
            def OpenKey(self, hive, path, *args):
                return super().OpenKey(None, ("machine" if hive is self.HKEY_LOCAL_MACHINE else "user", path))

            def EnumValue(self, key, index):
                try:
                    return super().EnumValue(key, index)
                except IndexError:
                    raise OSError("no more values")

        fake_winreg = RunKeys({
            ("machine", run): {"Tray": r"C:\Tool\tray.exe", "Contoso Tool": r"C:\Tool\tool.exe"},
            ("user", run): {"Tray": r"C:\Tool\tray.exe", "": r"C:\Tool\tray.exe"},
            ("user", run + "Once"): {"Tray": r"C:\Tool\tray.exe"},
        })
        with tempfile.TemporaryDirectory() as tmp:
            folders = [Path(tmp) / name / r"Microsoft\Windows\Start Menu\Programs\Startup" for name in ("me", "all")]
            for folder in folders:
                folder.mkdir(parents=True)
                (folder / "Notes.lnk").touch()
            (folders[0] / "Notes.cmd").touch()
            scanner = ApplicationScanner()
            scanner.seen_apps.add(scanner._normalize_name("Contoso Tool"))
            with mock.patch.object(scanner_module, "winreg", fake_winreg), mock.patch.dict(
                "os.environ", {"APPDATA": str(Path(tmp) / "me"), "PROGRAMDATA": str(Path(tmp) / "all")}
            ):
                apps = scanner.scan_startup_items()

        machine, user = (rf"{hive}\{run}" for hive in ("HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"))
        self.assertEqual([(app.name, app.entry_path) for app in apps], [
            ("Tray", rf"{machine}\Tray"), ("Contoso Tool", rf"{machine}\Contoso Tool"),
            ("Tray", rf"{user}\Tray"), ("(Default)", rf"{user}\(Default)"), ("Tray", rf"{user}Once\Tray"),
            ("Notes", str(folders[0] / "Notes.cmd")), ("Notes", str(folders[0] / "Notes.lnk")),
            ("Notes", str(folders[1] / "Notes.lnk")),
        ])
        self.assertEqual(len({app.identity_key for app in apps}), 8)
        self.assertEqual({app.install_location for app in apps}, {""})
        self.assertIn("Remove-Item", removal_action(apps[-1]).script)
        # An entry isn't a program, so its name must not hide a portable app.
        self.assertEqual(scanner.seen_apps, {scanner._normalize_name("Contoso Tool")})

    def test_only_a_folder_below_a_root_is_measured(self):
        scanner = ApplicationScanner()
        measured = (r"C:\Tool", "C:/tool/", r"\\nas\share\Tool")
        others = (
            "", "\\", "\\Vendor\\", "/Vendor", "C:\\", "C:/", r"C:\Tool\..", "C:", "C:Tool", "\\\\nas\\share\\",
            r"%ProgramFiles%\Tool", "Tool",
        )
        scanner.applications = [Application(name="x", install_location=path) for path in measured + others]
        with mock.patch.object(scanner, "_measure_directory_size_kb", return_value=(2048, True)) as measure:
            scanner._apply_measured_sizes()

        self.assertEqual({call.args[0] for call in measure.call_args_list}, {measured[0], measured[2]})
        self.assertEqual(measure.call_count, 2)
        self.assertEqual([bool(app.measured_size) for app in scanner.applications], [True] * 3 + [False] * len(others))

    def test_registry_scan_offers_no_uninstall_where_windows_hides_its_own(self):
        command = r"C:\Acme\setup.exe --uninstall"
        fake_winreg = FakeWinreg({r"SOFTWARE\TestApps": {
            "Built In": {"DisplayName": "Built In", "UninstallString": command, "NoRemove": 1},
            "Normal": {"DisplayName": "Normal", "UninstallString": command, "NoRemove": 0},
        }})
        with mock.patch.object(scanner_module, "winreg", fake_winreg), mock.patch.object(
            scanner_module, "REGISTRY_PATHS", [(fake_winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\TestApps", "HKLM64")],
        ):
            apps = ApplicationScanner().scan_registry()

        self.assertEqual(
            {app.name: app.uninstall_command for app in apps}, {"Built In": "", "Normal": command}
        )

    def test_recorded_task_commands_quote_names_literally(self):
        scanner = ApplicationScanner()
        task = [{"TaskName": "Tick $(calc)", "TaskPath": "\\O'Neil\\", "State": "Ready"}]
        for payload, scan, expected in (
            (task, scanner.scan_scheduled_tasks,
             "Disable-ScheduledTask -TaskName 'Tick $(calc)' -TaskPath '\\O''Neil\\'"),
        ):
            completed = mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")
            with mock.patch.object(scanner, "_run_command", return_value=completed):
                self.assertEqual(scan()[0].uninstall_command, expected)

    def test_provisioned_scan_builds_remove_command(self):
        payload = [{
            "DisplayName": "Microsoft.XboxGamingOverlay", "PublisherId": "8wekyb",
            "Version": "5.0.0", "PackageName": "Microsoft.XboxGamingOverlay_5.0.0_x64__8wekyb",
        }]
        completed = mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "_run_command", return_value=completed):
            apps = scanner.scan_provisioned_packages()
        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0].app_type, "Provisioned Package")
        self.assertIn("Remove-AppxProvisionedPackage", apps[0].uninstall_command)
        self.assertTrue(apps[0].name.startswith("[Provisioned]"))

    def test_provisioned_scan_skips_frameworks(self):
        payload = [{"DisplayName": "Microsoft.VCLibs.140.00", "PackageName": "x", "Version": "1"}]
        completed = mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")
        scanner = ApplicationScanner()
        with mock.patch.object(scanner, "_run_command", return_value=completed):
            apps = scanner.scan_provisioned_packages()
        self.assertEqual(apps, [])

    def test_startup_hint_comes_from_the_name(self):
        scanner = ApplicationScanner()
        scanner.applications = [
            Application(name="OneDrive", app_type="Startup"),
            Application(name="MyLittleNote", app_type="Startup"),
            Application(name="Some Desktop App", app_type="Desktop"),
        ]
        scanner._apply_startup_hint()
        self.assertEqual(scanner.applications[0].startup_hint, "Often heavy")
        self.assertEqual(scanner.applications[1].startup_hint, "")
        self.assertEqual(scanner.applications[2].startup_hint, "")

    def test_directory_size_measurement_counts_small_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "alpha.bin").write_bytes(b"a" * 1024)
            (root / "nested").mkdir()
            (root / "nested" / "beta.bin").write_bytes(b"b" * 2048)

            self.assertEqual(ApplicationScanner()._measure_directory_size_kb(tmp), (3, True))

    def test_a_folder_over_the_file_limit_gives_what_was_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("alpha.bin", "beta.bin", "gamma.bin"):
                Path(tmp, name).write_bytes(b"x" * 1024)

            scanner = ApplicationScanner()
            for limit, expected in ((2, (2, False)), (3, (3, True))):
                with mock.patch.object(scanner_module, "DIRECTORY_SIZE_MAX_FILES", limit):
                    self.assertEqual(scanner._measure_directory_size_kb(tmp), expected)

    def test_a_folder_over_the_time_limit_gives_what_was_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("alpha.bin", "beta.bin", "gamma.bin"):
                Path(tmp, name).write_bytes(b"x" * 1024)

            scanner = ApplicationScanner()
            for deadline in ((), (0.75,)):
                clock = [0.0, 0.5, 0.8 if deadline else 1.0]
                with self.subTest(deadline=deadline), \
                        mock.patch.object(scanner_module, "DIRECTORY_SIZE_MAX_SECONDS", 1.0), \
                        mock.patch.object(scanner_module, "monotonic", side_effect=clock):
                    self.assertEqual(scanner._measure_directory_size_kb(tmp, *deadline), (1, False))


class ProgramLookupTests(unittest.TestCase):
    """A program in the folder AppList was started from must never run."""
    SYSTEM32 = Path(os.environ["SystemRoot"]) / "System32"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.current, self.real = self.root / "Downloads", self.root / "real"
        self.current.mkdir()
        self.real.mkdir()
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.current)
        # The plant and the real program print different things.
        for name in ("powershell", "pnputil", "wsl", "winget", "pwsh", "py"):
            shutil.copy(self.SYSTEM32 / "whoami.exe", self.current / f"{name}.exe")
        self.enterContext(mock.patch.dict("os.environ", {
            "PATH": os.pathsep.join((".", "", "Downloads", r"\Downloads", str(self.real))),
            "LOCALAPPDATA": str(self.root),
        }))
        # Unset, as on a normal PC, Windows looks in the current folder first.
        os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)

    def test_the_planted_copies_would_run_from_a_plain_lookup(self):
        for name in ("powershell", "winget"):
            self.assertEqual(Path(shutil.which(name)).resolve(), self.current / f"{name}.exe")

    def test_windows_tools_start_from_system32(self):
        result = ApplicationScanner()._run_command(
            ["powershell", "-NoProfile", "-Command", "'real'; (Get-Location).Path"], timeout=60
        )

        self.assertEqual(result.stdout.split(), ["real", str(self.SYSTEM32)])
        for name in ("powershell", "pnputil", "wsl"):
            with self.subTest(name=name):
                self.assertTrue(
                    scanner_module.find_program(name).lower().startswith(str(self.SYSTEM32).lower())
                )

    def test_winget_comes_from_path_and_not_the_current_folder(self):
        shutil.copy(self.SYSTEM32 / "hostname.exe", self.real / "winget.exe")

        result = ApplicationScanner()._run_command(["winget"], timeout=60)

        self.assertEqual(scanner_module.find_program("winget").lower(), str(self.real / "winget.exe").lower())
        self.assertEqual(result.returncode, 0)
        self.assertNotIn("\\", result.stdout)  # whoami prints computer\user

    def test_store_programs_are_found_when_path_lost_them(self):
        aliases = self.root / "Microsoft" / "WindowsApps"
        aliases.mkdir(parents=True)
        (aliases / "winget.exe").write_bytes(b"MZ")

        self.assertEqual(scanner_module.find_program("winget").lower(), str(aliases / "winget.exe").lower())

    def test_a_program_that_is_only_planted_counts_as_missing(self):
        scanner = ApplicationScanner()
        with mock.patch.object(scanner_module.subprocess, "Popen") as popen:
            for command in ("winget", "pwsh", r".\winget.exe", r"..\Downloads\winget.exe"):
                with self.subTest(command=command), self.assertRaises(FileNotFoundError):
                    scanner._run_command([command], timeout=1)
            popen.assert_not_called()
        with mock.patch.object(scanner_module.sys, "frozen", True, create=True):
            self.assertIsNone(scanner._find_pip_interpreter())


class ScanResultTests(unittest.TestCase):
    def _scanner(self, **steps):
        """A scanner whose collectors all find nothing unless steps says otherwise."""
        scanner = ApplicationScanner()
        for name in (
            "scan_registry", "scan_store_apps", "scan_program_files", "scan_chocolatey", "scan_scoop", "scan_pip",
            "scan_startup_items", "scan_portable_apps", "scan_drivers", "scan_windows_features", "scan_wsl_distros",
            "scan_services", "scan_scheduled_tasks", "scan_provisioned_packages",
        ):
            setattr(scanner, name, steps.get(name, list))
        return scanner

    def test_only_full_paths_can_be_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = {
                tmp: False, tmp + r"\gone": True, tmp.replace("\\", "/") + "/gone": True, tmp[:3]: False,
                "\\Vendor of nothing\\": False, r"%AppListTestFolder%\Tool": False, "Tool": False, "": False,
            }
            scanner = self._scanner(scan_registry=lambda: [
                Application(name=path or "none", install_location=path) for path in cases
            ])
            result = scanner.scan(skip_network=True, skip_hashing=True, skip_last_used=True)

        self.assertEqual({app.install_location: app.ghost for app in result.applications}, cases)

    def test_cancelled_scan_keeps_its_rows_and_lists_every_source(self):
        def registry():
            return [Application(name="Alpha")]

        def store():
            scanner.cancel()
            return [Application(name="Beta")]

        scanner = self._scanner(scan_registry=registry, scan_store_apps=store)
        result = scanner.scan()

        self.assertFalse(result.complete)
        self.assertEqual(result.problem, "The scan was cancelled")
        self.assertEqual([app.name for app in result.applications], ["Alpha", "Beta"])
        states = [(diagnostic.source, diagnostic.status) for diagnostic in result.diagnostics]
        self.assertEqual(states[:4], [
            ("Scan", "cancelled"), ("Windows Registry", "ok"), ("Microsoft Store", "cancelled"),
            ("Program Files", "cancelled"),
        ])
        self.assertEqual([source for source, _ in states[1:]], list(ApplicationScanner.SCAN_STAGES))
        self.assertEqual({status for _, status in states[3:]}, {"cancelled"})

    def test_cancel_before_the_thread_starts_still_counts(self):
        registry = mock.Mock(return_value=[Application(name="Alpha")])
        scanner = self._scanner(scan_registry=registry)
        scanner.cancel()

        result = scanner.scan()

        registry.assert_not_called()
        self.assertEqual(result.problem, "The scan was cancelled")

    def test_failed_scan_keeps_what_it_found(self):
        scanner = self._scanner(scan_registry=lambda: [Application(name="Alpha")])
        with mock.patch.object(scanner, "_apply_package_manager_consistency", side_effect=RuntimeError("boom")):
            result = scanner.scan(skip_network=True, skip_hashing=True, skip_last_used=True)

        self.assertEqual(result.problem, "The scan failed: boom")
        self.assertEqual([app.name for app in result.applications], ["Alpha"])
        self.assertEqual((result.diagnostics[0].source, result.diagnostics[0].status), ("Scan", "failed"))

    def test_cancelling_a_hash_saves_the_finished_ones(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"APPDATA": tmp}):
            paths = [Path(tmp) / f"{name}.exe" for name in ("one", "two")]
            for path in paths:
                path.write_bytes(b"MZ" * 10)
            scanner = ApplicationScanner()
            scanner.applications = [Application(name=path.stem) for path in paths]
            hash_file = scanner._hash_file_sha256

            def cancel_during_the_second(path):
                if path.endswith("two.exe"):
                    scanner.cancel()
                return hash_file(path)

            with mock.patch.object(scanner, "_find_primary_executable", side_effect=[str(path) for path in paths]), \
                    mock.patch.object(scanner, "_hash_file_sha256", side_effect=cancel_during_the_second):
                scanner._apply_virustotal_hashes()
            cache = json.loads((Path(tmp) / "AppList" / "wingetlist-sha-cache.json").read_text(encoding="utf-8"))

        self.assertTrue(scanner.applications[0].sha256_hash)
        self.assertEqual(scanner.applications[1].sha256_hash, "")
        self.assertEqual([Path(path).name for path in cache], ["one.exe"])

    def test_winget_outage_keeps_the_ids_from_the_last_scan(self):
        def rows(winget_id=""):
            return [
                Application(name="Alpha", uninstall_registry_key="HKLM\\Alpha", winget_id=winget_id),
                Application(name="New", uninstall_registry_key="HKLM\\New"),
            ]

        def scan(apps, status="warning"):
            return ScanResult(apps, [ScanDiagnostic("winget", status)])

        previous = scan(rows("Acme.Alpha"), "ok")
        outage = scan(rows())
        self.assertEqual(keep_known_winget_ids(outage, previous), 1)
        self.assertEqual([app.winget_id for app in outage.applications], ["Acme.Alpha", ""])
        self.assertIn("1 winget IDs were kept", outage.diagnostics[0].warnings[0])

        working = scan([*rows(), Application(name="Gamma", winget_id="Acme.Gamma")])
        self.assertEqual(keep_known_winget_ids(working, previous), 0)
        self.assertEqual(keep_known_winget_ids(scan(rows(), "skipped"), previous), 0)
        self.assertEqual(keep_known_winget_ids(scan(rows()), None), 0)


if __name__ == "__main__":
    unittest.main()
