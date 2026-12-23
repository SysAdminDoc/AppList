import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from applist.commands import ScriptAction, build_script, launchable_uninstall, ps_quote, removal_action
from applist.exports import (
    write_powershell_export,
    write_removal_script_export,
    write_restore_bundle_export,
)
from applist.models import Application

GUID = "{12345678-90AB-CDEF-1234-567890ABCDEF}"
STORE_PACKAGE = "Acme.Tool_1.0.0.0_x64__8wekyb3d8bbwe"
RIGHT_QUOTE = chr(0x2019)
# Each of these creates a file named pwned if PowerShell ever evaluates it.
BREAKOUTS = [
    "it's; New-Item pwned #",
    "$(New-Item pwned)",
    '"; New-Item pwned; "',
    "`$(New-Item pwned)",
    f"smart{RIGHT_QUOTE}; New-Item pwned #",
    "line\nNew-Item pwned\r\nNew-Item pwned",
    "} ; New-Item pwned ; {",
    # Read as code page 1252, the second byte of this letter closes a quoted string.
    f"{chr(0x451)}; New-Item pwned #",
]

# Stands in for every command the scripts may call and records its arguments.
HARNESS = r"""
$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$global:calls = New-Object System.Collections.ArrayList
$global:signedIn = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$global:exitCode = 0
$commands = 'winget', 'choco', 'scoop', 'py', 'Set-Service', 'Disable-ScheduledTask',
    'Remove-AppxPackage', 'Remove-AppxProvisionedPackage', 'Remove-Item'
foreach ($command in $commands) {
    Set-Item "function:global:$command" ([scriptblock]::Create(
        "[void]`$global:calls.Add(@('$command') + @(`$args | ForEach-Object { `"`$_`" })); `$global:LASTEXITCODE = `$global:exitCode"))
}
function global:Start-Process {
    [void]$global:calls.Add(@('Start-Process') + @($args | ForEach-Object { "$_" }))
    [pscustomobject]@{ ExitCode = 0 }
}
function global:Get-CimInstance { [pscustomobject]@{ Name = 'explorer.exe' } }
function global:Invoke-CimMethod { [pscustomobject]@{ Sid = $global:signedIn } }

$runs = [ordered]@{}
foreach ($run in (Get-Content -Raw -Encoding UTF8 'runs.json' | ConvertFrom-Json)) {
    $global:calls.Clear()
    $global:LASTEXITCODE = 0
    $global:exitCode = $run.exitCode
    if ($run.otherAccount) { $global:signedIn = 'S-1-5-21-1-2-3-1001' }
    $switches = @{}
    foreach ($name in $run.switches) { $switches[$name] = $true }
    $output = & $run.script @switches 6>&1 3>&1 | Out-String -Width 4000
    $runs[$run.name] = @{ calls = @($global:calls); exit = $LASTEXITCODE; output = $output }
}
[IO.File]::WriteAllText((Join-Path $PWD 'result.json'), ($runs | ConvertTo-Json -Depth 5))
"""


def run_scripts(folder: Path, runs):
    """Run generated scripts in Windows PowerShell and return what each one called."""
    (folder / "runs.json").write_text(json.dumps([
        {"exitCode": 0, "otherAccount": False, "switches": [], **run} for run in runs
    ]), encoding="utf-8")
    (folder / "harness.ps1").write_text(HARNESS, encoding="utf-8-sig")
    environment = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
    result = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", "harness.ps1"],
        cwd=folder, env=environment, capture_output=True, text=True, errors="replace",
        creationflags=subprocess.CREATE_NO_WINDOW, check=False,
    )
    if result.returncode != 0:
        raise AssertionError(f"PowerShell failed:\n{result.stdout}\n{result.stderr}")
    return json.loads((folder / "result.json").read_text(encoding="utf-8"))


def without_admin_requirement(path: Path) -> str:
    """Drop the line that stops a removal script in a normal window, after checking it's first."""
    text = path.read_text(encoding="utf-8-sig")
    first, rest = text.split("\n", 1)
    if first != "#Requires -RunAsAdministrator":
        raise AssertionError(first)
    path.write_text(rest, encoding="utf-8-sig")
    return str(path)


class GeneratedScriptTests(unittest.TestCase):
    def test_removal_script_runs_only_what_was_armed_and_never_evaluates_names(self):
        startup = r"C:\Users\O'Neil\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
        apps = [
            Application(name=name, winget_id=f"Acme.App{index}", uninstall_command=name)
            for index, name in enumerate(BREAKOUTS)
        ]
        apps += [
            Application(name=name, uninstall_command=f"C:\\x.exe {name}", uninstall_registry_key="HKLM\\x")
            for name in BREAKOUTS
        ]
        apps += [
            Application(name="Msi", uninstall_command=f"MsiExec.exe /I{GUID}", source="HKLM64"),
            Application(name="Mine", winget_id="Acme.Mine", architecture="User"),
            Application(name="Store", app_type="Store App", uninstall_command=f"Remove-AppxPackage {STORE_PACKAGE}"),
            Application(name="pkg'$(New-Item)`t", app_type="Chocolatey"),
            Application(name="Svc", app_type="Service",
                        uninstall_command=f"Set-Service -Name {ps_quote(BREAKOUTS[0])} -StartupType Disabled"),
            Application(name="Task", app_type="Scheduled Task", uninstall_command=(
                f"Disable-ScheduledTask -TaskName {ps_quote(BREAKOUTS[1])} -TaskPath {ps_quote(chr(92))}")),
            Application(name="$(ni pwned)", app_type="Startup", source="Startup Folder", install_location=startup,
                        executable_path=startup + r"\$(ni pwned).lnk"),
        ]
        winget_calls = [
            ["winget", "uninstall", "--id", f"Acme.App{index}", "--exact", "--silent", "--accept-source-agreements"]
            for index in range(len(BREAKOUTS))
        ]
        mine = ["winget", "uninstall", "--id", "Acme.Mine", "--exact", "--silent", "--accept-source-agreements"]
        store = ["Remove-AppxPackage", "-Package", STORE_PACKAGE, "-ErrorAction", "Stop"]
        choco = ["choco", "uninstall", "pkg'$(New-Item)`t", "-y"]
        windows_only = [
            ["Set-Service", "-Name", BREAKOUTS[0], "-StartupType", "Disabled", "-ErrorAction", "Stop"],
            ["Disable-ScheduledTask", "-TaskName", BREAKOUTS[1], "-TaskPath", "\\", "-ErrorAction", "Stop"],
            ["Remove-Item", "-LiteralPath", startup + r"\$(ni pwned).lnk", "-Force", "-ErrorAction", "Stop"],
            ["Start-Process", os.path.join(os.environ["SystemRoot"], r"System32\msiexec.exe"),
             "-ArgumentList", f"/x {GUID} /passive /norestart", "-Wait", "-PassThru"],
        ]

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            count = write_removal_script_export(apps, str(folder / "removal.ps1"))
            script = without_admin_requirement(folder / "removal.ps1")
            both = ["Run", "AllowPackageManagers"]
            runs = run_scripts(folder, [
                {"name": "dry", "script": script},
                {"name": "dry with managers", "script": script, "switches": ["AllowPackageManagers"]},
                {"name": "run", "script": script, "switches": ["Run"]},
                {"name": "all", "script": script, "switches": both},
                {"name": "failing", "script": script, "switches": both, "exitCode": 5},
                {"name": "other account", "script": script, "switches": both, "otherAccount": True},
            ])
            self.assertFalse((folder / "pwned").exists())

        def calls(name):
            return sorted(runs[name]["calls"])

        self.assertEqual(count, len(BREAKOUTS) + 7)
        self.assertEqual(calls("dry"), [])
        self.assertEqual(calls("dry with managers"), [])
        self.assertIn("[dry run] Svc: Set-Service", runs["dry"]["output"])
        self.assertEqual(calls("run"), sorted(windows_only + [store]))
        self.assertEqual(calls("all"), sorted(windows_only + winget_calls + [store, mine, choco]))
        self.assertEqual(runs["all"]["exit"], 0)
        self.assertEqual(runs["failing"]["exit"], 1)
        self.assertIn("exit code 5", runs["failing"]["output"])
        self.assertEqual(calls("other account"), sorted(windows_only + winget_calls + [choco]))

    def test_install_and_restore_scripts_stay_dry_until_run(self):
        apps = [Application(name=name, winget_id=f"Acme.App{i}", version="1.0") for i, name in enumerate(BREAKOUTS)]
        apps += [Application(name=name, version=name, publisher=name) for name in BREAKOUTS]
        apps += [
            Application(name="requests", version="2.32.3", app_type="Python Package"),
            Application(name="git", version="1.0 $(New-Item pwned)", app_type="Chocolatey"),
            Application(name="Store Tool", winget_id="9NBLGGH4NNS1", app_type="Store App"),
        ]
        options = ["--accept-package-agreements", "--accept-source-agreements"]

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            newest, exact, bundle = folder / "newest.ps1", folder / "exact.ps1", folder / "it's a $(New-Item pwned) bundle"
            write_powershell_export(apps, str(newest))
            write_powershell_export(apps, str(exact), exact_versions=True)
            write_restore_bundle_export(apps, str(bundle))
            restore = str(bundle / "restore-commands.ps1")
            runs = run_scripts(folder, [
                {"name": "dry", "script": str(newest)},
                {"name": "newest", "script": str(newest), "switches": ["Run"]},
                {"name": "exact", "script": str(exact), "switches": ["Run"]},
                {"name": "restore dry", "script": restore},
                {"name": "restore", "script": restore, "switches": ["Run"]},
            ])
            self.assertFalse((folder / "pwned").exists())

        self.assertEqual(runs["dry"]["calls"], [])
        self.assertEqual(runs["restore dry"]["calls"], [])
        newest_calls = runs["newest"]["calls"]
        self.assertEqual(len(newest_calls), len(BREAKOUTS) + 3)
        self.assertIn(["winget", "install", "--id", "Acme.App0", "--exact", "--source", "winget", *options], newest_calls)
        self.assertIn(["winget", "install", "--id", "9NBLGGH4NNS1", "--exact", "--source", "msstore", *options], newest_calls)
        self.assertIn(["py", "-m", "pip", "install", "requests==2.32.3"], newest_calls)
        self.assertIn(["choco", "install", "git", "-y"], newest_calls)
        self.assertIn(
            ["winget", "install", "--id", "Acme.App0", "--version", "1.0", "--exact", "--source", "winget", *options],
            runs["exact"]["calls"],
        )
        self.assertEqual(runs["restore"]["calls"], [
            ["winget", "import", "--import-file", str(bundle / "winget-packages.json"), "--ignore-unavailable", *options],
            ["py", "-m", "pip", "install", "-r", str(bundle / "requirements.txt")],
            ["choco", "install", str(bundle / "packages.config"), "-y"],
        ])

    def test_steps_run_away_from_the_folder_the_script_was_started_in(self):
        """py -m pip runs a pip.py from the current folder before the real pip."""
        where = "$script:where = (Get-Location).Path"
        script = build_script([], [("", [("a", ScriptAction(where)), ("b", ScriptAction("throw 'no'"))])])
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp).resolve()
            (tmp / "steps.ps1").write_text(
                script.replace("if ($script:failed) { exit 1 }", "$script:where; (Get-Location).Path"),
                encoding="utf-8-sig",
            )
            result = run_scripts(tmp, [{"name": "run", "script": "./steps.ps1", "switches": ["Run"]}])

        lines = result["run"]["output"].splitlines()
        self.assertEqual(lines[-2].lower(), str(Path(os.environ["SystemRoot"], "System32")).lower())
        self.assertEqual(Path(lines[-1]), tmp)

    def test_redacting_keeps_the_guard_for_other_accounts(self):
        app = Application(
            name="Contoso Notes", source="HKCU", architecture="User", winget_id="Contoso.Notes",
            uninstall_registry_key="HKEY_CURRENT_USER\\Notes", uninstall_command="notes.exe /u",
        )
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"USERNAME": "User"}):
            script = Path(tmp) / "remove.ps1"
            write_removal_script_export([app], str(script), redacted=True)
            self.assertIn("-PerUser -Action { winget uninstall", script.read_text(encoding="utf-8-sig"))

    def test_a_name_that_turns_off_parsing_stays_an_ordinary_name(self):
        # PowerShell reads --% as "stop parsing here", even inside quotes.
        payload = "x | Out-Null; New-Item pwned #"
        folder_payload = "\\a && Out-Null; New-Item pwned #\\"
        service, task = "Set-Service -Name {} -StartupType Disabled", "Disable-ScheduledTask -TaskName {} -TaskPath {}"
        apps = [
            Application(name="--%", app_type="Service", uninstall_command=service.format(ps_quote(payload))),
            Application(name="--%", app_type="Scheduled Task",
                        uninstall_command=task.format(ps_quote("Plain"), ps_quote(folder_payload))),
            Application(name="Stops", app_type="Service", uninstall_command=service.format("'--%'")),
            Application(name="--%", winget_id="Acme.App"),
            Application(name="--%", app_type="Chocolatey"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            write_removal_script_export(apps, str(folder / "removal.ps1"))
            write_powershell_export(apps, str(folder / "install.ps1"))
            script, install = without_admin_requirement(folder / "removal.ps1"), str(folder / "install.ps1")
            runs = run_scripts(folder, [
                {"name": "dry", "script": script},
                {"name": "all", "script": script, "switches": ["Run", "AllowPackageManagers"]},
                {"name": "install", "script": install, "switches": ["Run"]},
            ])
            self.assertFalse((folder / "pwned").exists())

        self.assertEqual(runs["dry"]["calls"], [])
        self.assertEqual(runs["dry"]["output"].count("[dry run]"), 4)
        self.assertEqual(sorted(call[:3] for call in runs["all"]["calls"]), [
            ["Disable-ScheduledTask", "-TaskName", "Plain"],
            ["Set-Service", "-Name", "--%"],
            ["Set-Service", "-Name", payload],
            ["winget", "uninstall", "--id"],
        ])
        self.assertEqual([call[:2] for call in runs["install"]["calls"]], [["winget", "install"]])


class RemovalActionTests(unittest.TestCase):
    def test_commands_that_cannot_be_rebuilt_become_review_notes(self):
        rows = [
            Application(name="Vendor", uninstall_command=r'"C:\Acme\unins000.exe" /SILENT'),
            Application(name="Msi extra", uninstall_command=f"MsiExec.exe /X{GUID} TRANSFORMS=evil.mst"),
            Application(name="Wildcard", app_type="Service",
                        uninstall_command='Set-Service -Name "*" -StartupType Disabled'),
            Application(name="Chained", app_type="Service",
                        uninstall_command="Set-Service -Name 'a' -StartupType Disabled; calc"),
            Application(name="No package name", app_type="Store App"),
            Application(name="all", app_type="Chocolatey"),
            Application(name="-y", app_type="Python Package"),
            Application(name="Run value", app_type="Startup", source="HKCU Run", uninstall_command=r"C:\Acme\tray.exe"),
            Application(name="Elsewhere", app_type="Startup", source="Startup Folder",
                        install_location=r"C:\Windows", executable_path=r"C:\Windows\Elsewhere.exe"),
        ]

        for app in rows:
            with self.subTest(app=app.name):
                action = removal_action(app)
                self.assertEqual(action.script, "")
                self.assertTrue(action.note.startswith(f"REVIEW: {app.name}: "), action.note)

    def test_a_program_windows_will_not_remove_is_not_handed_to_winget(self):
        action = removal_action(Application(
            name="Edge", winget_id="Microsoft.Edge", uninstall_registry_key=r"HKLM\...\Microsoft Edge"
        ))

        self.assertEqual(action.script, "")
        self.assertIn("no way to remove", action.note)

    def test_a_part_of_windows_is_left_out_of_the_removal_script(self):
        for command in ("", f"Remove-AppxPackage {STORE_PACKAGE}"):
            action = removal_action(Application(
                name="Lock screen", app_type="Store App", signature_kind="System", uninstall_command=command
            ))
            self.assertEqual((action.script, action.note), (
                "", "REVIEW: Lock screen: Windows lists no way to remove this program"
            ))

    def test_redacting_does_not_make_a_program_removable(self):
        edge = Application(name="Edge", winget_id="Microsoft.Edge", uninstall_registry_key=r"HKLM\...\Microsoft Edge")
        with tempfile.TemporaryDirectory() as tmp:
            for redacted in (False, True):
                path = Path(tmp) / "removal.ps1"
                with self.subTest(redacted=redacted):
                    self.assertEqual(write_removal_script_export([edge], str(path), redacted=redacted), 0)
                    self.assertIn("REVIEW: Edge: Windows lists no way to remove", path.read_text(encoding="utf-8-sig"))

    def test_steps_that_may_be_someone_elses_are_marked(self):
        for app, per_user in (
            (Application(name="requests", app_type="Python Package"), True),
            (Application(name="Unknown owner", winget_id="Acme.App", app_type="Winget"), True),
            (Application(name="For everyone", winget_id="Acme.App", architecture="x64"), False),
            (Application(
                name="From winget alone", winget_id="Acme.App", app_type="Winget",
                uninstall_registry_key=r"HKEY_LOCAL_MACHINE\SOFTWARE\App", uninstall_command="setup.exe /u",
            ), False),
        ):
            with self.subTest(app=app.name):
                self.assertEqual(removal_action(app).per_user, per_user)


class LaunchableUninstallTests(unittest.TestCase):
    def test_only_msi_product_codes_and_store_packages_can_be_started(self):
        msiexec = os.path.join(os.environ["SystemRoot"], "System32", "msiexec.exe")
        for command in (
            f"MsiExec.exe /X{GUID}",
            f"MsiExec.exe /I{GUID.lower()}",
            f'"C:\\Windows\\System32\\msiexec.exe" /x "{GUID}" /qn /norestart',
        ):
            with self.subTest(command=command):
                self.assertEqual(
                    launchable_uninstall(Application(name="Msi", uninstall_command=command)),
                    [msiexec, f"/X{GUID}"],
                )

        store = launchable_uninstall(Application(
            name="Store", app_type="Store App", uninstall_command=f"Remove-AppxPackage {STORE_PACKAGE}"
        ))
        self.assertEqual(store[0], os.path.join(
            os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
        ))
        self.assertEqual(store[-1], f"Remove-AppxPackage -Package '{STORE_PACKAGE}' -ErrorAction Stop")

    def test_other_recorded_commands_are_never_started(self):
        for app_type, command in (
            ("Desktop", r'"C:\Acme\unins000.exe" /SILENT'),
            ("Desktop", f"MsiExec.exe /X{GUID} & calc"),
            ("Desktop", f"MsiExec.exe /X{GUID} TRANSFORMS=evil.mst"),
            ("Desktop", f"C:\\Acme\\msiexec.exe /X{GUID}"),
            ("Desktop", f"cmd /c msiexec /X{GUID}"),
            ("Desktop", "powershell -c calc"),
            ("Store App", f"Remove-AppxPackage {STORE_PACKAGE}; calc"),
            ("Store App", "Remove-AppxPackage *"),
            ("Startup", f"MsiExec.exe /X{GUID}"),
            ("Service", "Set-Service -Name 'a' -StartupType Disabled"),
        ):
            with self.subTest(command=command):
                self.assertEqual(
                    launchable_uninstall(Application(name="x", app_type=app_type, uninstall_command=command)), []
                )


if __name__ == "__main__":
    unittest.main()
