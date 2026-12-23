# AppList

![Version](https://img.shields.io/badge/version-v1.9.1-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Platform](https://img.shields.io/badge/platform-Python-lightgrey)

<p align="center">
  <a href="https://ko-fi.com/X8K126YVER">
    <img height="42" src="https://storage.ko-fi.com/cdn/kofi2.png?v=3" alt="Buy me a coffee on Ko-fi" />
  </a>
</p>

<p align="center">
  <sub><em>If this project helps you, a coffee helps me keep working on it.</em></sub>
</p>

A Windows application inventory tool for scanning, cataloging, comparing, and exporting installed software before migrations, rebuilds, audits, and reinstall planning.

![Screenshot](screenshot.png)

## Features

### Comprehensive Scanning
- Registry uninstall keys from HKLM 64-bit, HKLM 32-bit, and HKCU
- Microsoft Store apps and other packaged apps, under the names Windows shows for them
- Program Files folders that no installed program owns, named after the program inside
- Chocolatey, Scoop, and Python pip package inventories
- Winget package IDs, updates and pins, matched to each program by its uninstall key or Store package rather than its name
- Last-used dates from UserAssist and Windows Prefetch, each marked with the one it came from
- SHA-256 hashing of discovered executables with cached VirusTotal report links
- Diagnostics for every source, with how long it took, how many rows it found and why anything is missing
- Centralized command execution with cancellation, timeouts, encoding fallbacks, bounded stderr, and accurate scan-stage progress
- Package-manager consistency audit for Chocolatey/Scoop rows without local app evidence
- Startup items from the 64-bit, 32-bit and per-user Run keys and both Startup folders, showing which ones are switched off. The Startup Hint column marks names that often slow down signing in (it goes by the name and doesn't measure anything)
- Windows services with their start mode and whether they're running (and a safe disable command per service)
- Scheduled-task inventory (non-Microsoft, non-disabled tasks)
- AppX provisioned-package scan — the system-wide debloat surface that reinstalls for new users (needs admin)
- Portable apps in your own tools folders, leaving out anything an installed program already owns
- Driver inventory via pnputil, with each driver's newest version and its date
- Windows optional features that are turned on, by the names Windows shows for them, without administrator rights
- WSL distribution inventory
- Rows of their own for winget packages that no other source lists
- OEM bloatware flagging with curated publisher signatures, for programs and Store apps but not drivers or services
- Measured directory size alongside estimated size, with "More than" for folders too big to count in 2 seconds

### Detailed Information Captured
- Application name, publisher, version, install date, last-used date, source, type, architecture, and size
- Privacy-safe stable identity key derived from source-native IDs or installation evidence
- Install location, executable path, registry uninstall key, and uninstall command
- Winget package ID, upgrade status, pin status, missing-path flag, and package-manager consistency status
- SHA-256 hash and VirusTotal report URL when a primary executable can be identified

### Premium Interface
- Catppuccin Mocha dark theme
- DPI-aware Windows title bar integration
- Threaded scans with live progress and cancellation
- Sortable table with Application, Publisher, Version, Installed, Last Used, Type, Source, State, Upgrade, Pin, Winget ID, SHA-256, VirusTotal, Consistency, Size, Arch, Location, and Registry Key columns
- 500-row table pagination for large inventories while exports still include the full filtered result set
- Optional source-grouped view with expandable/collapsible source sections
- Live search across names, publishers, versions, paths, sources, types, and Winget IDs
- Filters for every app type and scan source, plus updates, pins and missing folders
- Export and Tools menus that stay reachable in the smallest window (1200 x 700)
- First-run, scanning, no-match, error, and empty-result states
- Warning status when a scan completes with skipped or degraded sources
- Right-click menu for copying details, opening folders and registry keys, and uninstalling
- Group-by dropdown for Source, Publisher, Install Year, and Drive
- Column chooser with persistent layout saved to AppData
- Baselines that hold the whole scan, whatever the filters show, and a comparison report you can copy or save
- A diagnostics panel you can copy, or save as text or JSON
- A scan ledger with your last 50 scans, so you can see when a source last worked

### Export Options
- TXT report
- CSV spreadsheet export
- Markdown grouped report
- JSON snapshot for machine-readable diffing
- HTML self-contained searchable dashboard
- Winget import file, with Microsoft Store apps listed under their own source
- pip `requirements.txt`
- Chocolatey `packages.config`
- Restore bundle ZIP with inventory, restore files, commands, and unmatched report
- PowerShell install script using winget, pip, Chocolatey and Scoop
- PowerShell removal script that uninstalls programs and disables services and scheduled tasks
- Privacy-safe redacted exports via `--redact` flag
- Compliance report with `--compliance`, which checks required apps, versions, publishers, sources and scopes, and gives the reason for every pass and fail

### Diff / Compare
- Compare two AppList JSON snapshots and report Added, Removed, and VersionChanged entries
- An update that gives a program a new uninstall key, as most MSI updates do, counts as a version change. AppList matches the two by the MSI's upgrade code, or by name and publisher when only one program fits
- In the window, **Tools > Compare with File** takes one snapshot to compare with your scan, or two to compare with each other. That's how you compare two PCs
- The report says when a scan stopped early or a source failed, because apps from there look added or removed when they aren't
- Run from CLI: `python AppList.py --diff old.json new.json`
- Output to file: `python AppList.py --diff old.json new.json -o diff_report.txt`
- Output as JSON: `python AppList.py --diff old.json new.json -o diff_report.json`

## Installation

### Prerequisites
- Windows 10/11
- Python 3.11 or higher

### Run the Application

```bash
py -m pip install -r requirements.txt
py AppList.py
```

That installs the four packages AppList needs and what they depend on.

Or double-click `AppList.py` in Windows Explorer after dependencies are installed.

## Usage

1. Launch the application
2. Click **Scan System** to begin comprehensive scanning. If you cancel, the last full scan stays on screen and you can switch to the partial rows
3. Use search and filters to narrow the inventory
4. Click column headers to sort
5. Right-click any item for context menu actions
6. Double-click to open the install location
7. Open the **Export** menu to save the filtered view as a report, a package list, a restore bundle or a script. Turn on **Use Exact Winget Versions** there to get the versions you have now instead of the newest ones
8. Use the **Tools** menu to pick columns, save a baseline, compare it or another PC's export with your scan, or see what each scan source reported
9. Enable **Redact machine data** beside the Export menu before sharing an artifact; it removes host/account/profile metadata, registry and uninstall details, hashes, VirusTotal URLs, and diagnostic payloads from every writer

### CLI Mode

```bash
python AppList.py --export csv --output apps.csv --include store,winget
python AppList.py --export html --output dashboard.html
python AppList.py --export pip --output requirements.txt --include pip
python AppList.py --export choco --output packages.config --include choco
python AppList.py --export winget --output winget-packages.json
python AppList.py --export bundle --output restore-bundle.zip
python AppList.py --export bundle --output restore-bundle.zip --exact-versions
python AppList.py --export ps1 --output install.ps1
python AppList.py --export removal --output removal.ps1 --include debloat
python AppList.py --export csv --output debloat.csv --include services,scheduled_tasks,provisioned
python AppList.py --diff old_snapshot.json new_snapshot.json
python AppList.py --diff old.json new.json -o report.json
python AppList.py --validate-bundle restore-bundle.zip
python AppList.py --compliance required-apps.txt -o compliance.json
python AppList.py --compliance policy.json -o compliance.json
python AppList.py --export json --output apps.json --skip-network --skip-hashing --redact
```

Supported export formats: `txt`, `csv`, `md`, `json`, `winget`, `html`, `pip`, `choco`, `ps1`, `removal`, `bundle`.

#### Required apps

A text file for `--compliance` has one name or ID per line. Lines that start with `#` are comments. A JSON file can ask for more:

```json
{
  "required": [
    "Mozilla.Firefox",
    {"name": "7-Zip*", "publisher": "Igor Pavlov", "min_version": "24.0"},
    {"id": "Contoso.Agent", "min_version": "3.1", "max_version": "3.9", "source": "registry", "scope": "machine", "architecture": "x64"}
  ]
}
```

| Field | What it checks |
|---|---|
| `name` | The name in the Application column |
| `id` | A winget ID, Chocolatey package, service or feature name, or Store package family |
| `publisher` | The publisher the installer wrote down, which isn't a check of who signed it |
| `min_version`, `max_version` | The lowest and highest version allowed, as numbers and dots. 24.5 is above a `max_version` of 24, and a beta counts as older than its release |
| `source` | Where AppList found it: any name `--include` takes, or a value from the Source column |
| `scope` | `machine` for everyone on the PC, `user` for one person |
| `architecture` | `x64`, `x86`, `arm64`, `neutral`, `64-bit` or `32-bit`. A program from the registry under your own account doesn't record one |

Each entry needs a `name` or an `id`. In names, IDs and publishers, `*` stands for anything and case doesn't matter. When several installs match, one that meets every condition is enough, and the report lists the others with what's wrong.

The exit code is 0 when every requirement is met, 1 when one isn't, and 2 when the file can't be used.

`--redact` applies to every export writer, restore-bundle member, emitted diagnostics sidecar, and diff output. Without it, JSON, Markdown, and HTML include the local machine label by design.

A scan can leave out its slower steps. `--skip-network` turns off winget, `--skip-hashing` the SHA-256 hashes, `--skip-last-used` the last-used dates, and `--skip-sizes` measuring folders, which stops by itself after 60 seconds.

Sources for `--include`: `registry`, `store`, `program_files`, `chocolatey`, `scoop`, `pip`, `startup`, `portable`, `drivers`, `features`, `wsl`, `services`, `scheduled_tasks`, `provisioned`, `winget`. There are three groups too. `all` is the default, `desktop` covers the registry and Program Files, and `debloat` covers Store apps, provisioned packages, services, scheduled tasks and startup items.

### Tests and Local Build

```bash
python -m unittest discover -s tests
powershell -ExecutionPolicy Bypass -File tools/verify_release_dependencies.ps1
powershell -ExecutionPolicy Bypass -File tools/build_exe.ps1
```

`requirements.txt` holds what the app needs to run. `requirements-build.txt` holds PyInstaller and pip-audit, pinned with hashes. To change those, edit `requirements-build.in` and run the command written at its top.

Both scripts need Python 3.13 and tell you how to get it if it's missing. They set up a clean environment first, so nothing from your own Python ends up in the exe. The verifier runs pip-audit on both files, then the tests.

The build script makes an unsigned `dist/AppList.exe`, then starts it on a hidden desktop to check that `--version` works and the window opens and closes. If either check fails, the build fails and no checksum is written.

## Export Formats

### TXT Format
Human-readable report with generation timestamp, total count, and full details for each application.

### CSV Format
Spreadsheet-ready rows with application identity, install metadata, source/type data, Winget ID, update status, and pin status.

### Markdown Format
GitHub-ready grouped report for Desktop, Store, Unregistered, Chocolatey, Scoop, Python, and any other detected app types.

### JSON Format
Full AppList schema 1.4 with machine name, generation timestamp, privacy-safe identity keys, and application records for round-trippable snapshot diffing. Older snapshots without identity keys remain diff-compatible through deterministic legacy identity resolution.

### Winget Import File
Import it on the new PC with:

```powershell
winget import -i winget-packages.json --ignore-unavailable --accept-package-agreements --accept-source-agreements
```

Keep `--ignore-unavailable`. Without it, one package that winget can't find stops the whole import. Programs winget has no package for are left out, and AppList tells you how many.

A few programs share nothing with their winget package except the name. The Winget ID column marks those "(name match)". They're in the import file, so look them over first. The install and removal scripts only list them as `REVIEW` comments, and a restore bundle names them in `unmatched-skipped.md`.

You get the newest version of each package. Add `--exact-versions` to ask for the versions you had. winget skips any version it no longer carries.

Files made by v1.9.1 and earlier are refused with "JSON file is not valid". Run `--validate-bundle` on an old bundle and it tells you which line to change.

### Restore Bundle
ZIP or folder output containing AppList JSON, Winget import JSON, pip requirements, Chocolatey config, Markdown and HTML reports, `restore-commands.ps1`, `manifest.json`, and `unmatched-skipped.md`.

If the scan couldn't fully read a source, for example because winget took too long, the restore files that depend on it open with a warning that names it. `unmatched-skipped.md` lists every such source. Scan again before you rely on those files.

Each app gets one way back. When Chocolatey's own records show that it installed a program, the bundle leaves that program to Chocolatey, even if winget knows it too. AppList tells you how many apps the bundle can restore and which tools do it.

Check a bundle before you use it on another PC:

```powershell
python AppList.py --validate-bundle restore-bundle.zip
```

This reads the bundle without extracting it. It reports files that were changed, added or lost since the export, file names that could land outside the folder, and restore files that don't match the inventory. The checksums in `manifest.json` catch damage and stray edits, but they aren't a signature: someone who changes a file on purpose can update the manifest too. Bundles from v1.9.1 and earlier still work, with a warning that they have no checksums.

### Install, Removal and Restore Scripts
Every PowerShell script AppList writes is a dry run. It prints each step and changes nothing until you add `-Run`:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1 -Run
powershell -ExecutionPolicy Bypass -File removal.ps1 -Run -AllowPackageManagers
```

The removal script has to run as administrator. Its winget, Chocolatey, Scoop and pip steps also need `-AllowPackageManagers`. Services and scheduled tasks are disabled, never deleted. If you signed in with one account and gave another one's password to get administrator rights, it skips apps that only the first account has.

Many programs record their own uninstall command. Another program could have changed it, so AppList never runs one. The removal script lists them as `REVIEW` comments, and the right-click menu copies the command and offers to open Installed apps in Windows Settings. Windows Installer (MSI) and Microsoft Store apps can be uninstalled straight from the menu.

## Tips for Windows Reinstallation

1. Run a full scan before reinstalling Windows
2. Export Markdown for reading and JSON for diffing
3. Use Winget IDs to reinstall apps with `winget install <ID>`
4. Use CSV in Excel to track reinstall progress
5. Keep install locations for apps that require custom paths

## Technical Notes

- Modular package layout with scanner, export, CLI, model, constants, and GUI modules
- Runs with elevated privileges for complete registry access
- Filters system components, Windows updates, framework packages, and duplicate entries
- Reads UserAssist (what you started from the desktop, taskbar or Start menu) and, with administrator rights, Prefetch for last-used dates. A launch only counts when it can belong to one app
- An empty last-used date means Windows has no record that fits the app. It doesn't mean nobody uses it. Services, background programs and anything another program starts often have no date
- Caches executable SHA-256 hashes in `%APPDATA%\AppList\wingetlist-sha-cache.json`
- Records every scan, from the window or the command line, in `%APPDATA%\AppList\scan-ledger.json`. It lists the programs a scan ran, never their full command lines, and hides passwords, tokens and your account name in error messages. The file stays on your PC
- Reads packages from `winget list --details`, whatever language Windows is set to. A winget older than 1.28.190 can't say where a program is installed, so AppList asks the `Microsoft.WinGet.Client` module or the plain list, and every match is then a name match
- JSON, TXT, Markdown, CSV, and HTML exports include package-manager consistency status
- JSON, TXT, Markdown, and HTML exports include scan diagnostics when an inventory source is skipped or degraded
- Restore bundle export packages reinstall artifacts and unmatched/manual review notes together
- DPI-aware rendering
- Thread-safe scanning with cancellation support
- Pinned release dependency lock with local `pip-audit` verification and PyInstaller build enforcement
- Local PyInstaller build script for single-file Windows executable generation

## License

MIT License - Free for personal and commercial use.

---

*AppList v1.9.1*
