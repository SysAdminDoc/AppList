# Changelog

All notable changes to AppList will be documented in this file.

## Unreleased

### Added
- "Compare with File" in the Tools menu compares your scan with a saved AppList JSON export, or two exports with each other, so you can compare two PCs.
- AppList keeps a scan ledger of your last 50 scans in `%APPDATA%\AppList\scan-ledger.json`. For every source it has the start and end time, how many rows came back, which programs were asked, how they ended, and why anything is missing. Scan Diagnostics shows it and saves it as text or JSON.
- Restore files say when the scan couldn't fully read a source they depend on. The Winget, pip, Chocolatey and PowerShell files open with a warning that names it, so do `restore-commands.ps1` and `unmatched-skipped.md` in a bundle, and the export message repeats it.
- A source that finds less than half of what it did the last time it worked counts as not fully read, and Scan Diagnostics gives both numbers.
- `--compliance` takes a JSON policy that can ask for a publisher, a lowest and highest version, a source, a scope and an architecture. The report gives the matching install and the reason for every pass and fail.
- winget packages that no other source lists get a row of their own on every PC. That used to need the `Microsoft.WinGet.Client` module.
- `--exact-versions` makes Winget and restore bundle exports ask for the versions you had. Without it winget installs the newest ones, as before.
- The Export menu has a "Use Exact Winget Versions" switch, which only the command line had before.
- You can filter the window by any scan source, including services, scheduled tasks, drivers and startup items.
- Restore bundles say how many apps they can bring back and with which tools, both when you export one and when you check it.
- `--validate-bundle` finds files that were changed, added or lost since the bundle was made, and restore files that don't match the inventory. It also refuses zips with links, duplicates, oversized files or names that could land outside the folder. Older bundles still pass, with a warning that they carry no checksums.
- `--skip-sizes` leaves out measuring folders, for a quicker scan.

### Changed
- Measuring folders takes seconds where it used to take minutes. Each folder is measured once, four at a time, and the step stops after a minute and tells you how many it skipped. A folder too big to count in 2 seconds says "More than" the size found so far, where it used to stay blank.
- Startup items have a State column that says Enabled or Disabled, the way Task Manager shows them. Entries you had switched off used to look the same as the rest. The column is in every export too.
- The Startup Impact column is now Startup Hint, and `startup_impact` is `startup_hint` in the JSON. It says "Often heavy" when the name matches a list of programs known to slow down signing in, and stays empty for the rest. It never measured anything, so it doesn't rate them High or Low anymore.
- Windows features go by the names you see in Windows, such as "Hyper-V Platform". The name that `Enable-WindowsOptionalFeature` wants is in the Service Name column of the CSV and JSON exports.
- `--compliance` shows the version of every install it finds, on screen and in the report. It exits with 2, not 1, when it can't use the file, and an empty list is an error now instead of a pass.
- A leftover folder takes its name, version and publisher from the program inside it, so `nodejs` reads "Node.js 24.22.3". The "[Folder]" prefix is gone, since the Type column already says it.
- Comparison reports and scan diagnostics open in a panel in the window, where you can copy or save them.
- A comparison says when either scan stopped early or a source failed on one side. Apps from that source look added or removed even if nothing changed.
- A winget package is matched to a program by where it's installed, not by what it's called. When only the name fits, the Winget ID column says "(name match)", and the install and removal scripts leave that program for you to check. The JSON schema is now 1.4.
- Install, removal and restore scripts all start as a dry run. Add `-Run` to make changes. The removal script also needs `-AllowPackageManagers` before it uses winget, Chocolatey, Scoop or pip.
- Exports moved into one Export menu. Columns, baselines and diagnostics are in a Tools menu beside it.
- A cancelled or failed scan no longer empties the window. The last full scan stays, and you can switch to the rows the unfinished one found. Those are labeled as partial, exports of them have PARTIAL in the file name, and they can't be saved or compared as a baseline.
- AppList no longer runs a program's own uninstall command, because any other program could have changed it. The right-click menu copies the command for you to check and can open Installed apps in Windows Settings. MSI and Microsoft Store apps still uninstall from the menu, and AppList now tells you whether it worked.
- Store apps show the name and publisher you see in Windows, and x64, x86, Arm64 or neutral in the Architecture column instead of "UWP". The CSV, text and JSON exports also have the package family and who signed the package.
- Buttons, check marks and the Group menu are easier to read, with dark text on the light blue. Scan System turns grey while a scan runs, and selected rows are a darker blue.
- Every last-used date says where it came from, UserAssist or Prefetch. The CSV export has a Last Used Source column, and a scan without administrator rights tells you Prefetch was left out.
- The CSV and text exports say where Windows keeps each scheduled task and startup item. Those rows no longer fill in an install location, since the folder isn't theirs.
- Services have a Service Name column in the CSV export. Their short names used to sit in the Winget ID column, where the "Winget Matched" filter counted them as matches.
- The PowerShell install script gets the newest version of each winget package. Add `--exact-versions` for the versions you had.

### Fixed
- A normal scan lists the Windows features you have turned on. Before, that took administrator rights and the list was empty without them.
- Startup items from 32-bit programs are listed. Windows keeps them in a separate Run key that AppList didn't read.
- Scheduled tasks say "Ready", "Running" or "Queued" where they used to show a number.
- Drivers show their version and their date in separate columns, with the date as year, month and day. When Windows still has older packages of a driver, you get the newest one, not whichever came first. This works on PCs that aren't in English too.
- Drivers, services and scheduled tasks from Dell, HP and others are no longer marked as OEM bloatware. Only programs and Store apps can be.
- `unmatched-skipped.md` no longer says every app can be restored when part of the scan failed.
- When Windows answers a question about drivers, features, tasks, Store apps or WSL with nothing at all, the scan says so. It used to look the same as having none. A PC with no WSL distributions doesn't get a warning for that anymore.
- Programs you installed normally no longer show up a second time as "Desktop (Unregistered)" or "Portable". AppList now checks each folder against the install location, icon and uninstaller that every installed program registers. Packages that register no folder at all are matched by name and version.
- Every Store app is listed. AppList used to go by the last word of the package name, so apps that shared one hid each other, and an app with "framework" in its name was taken for a shared library.
- Shared libraries that Store apps bring along stay out of the list. Many of them used to get in.
- A Store app that updates itself shows as a version change in a comparison instead of one app removed and another added.
- The removal script no longer tries to remove packages that are part of Windows, such as the lock screen. Windows refuses, so each one only gave an error.
- Opening one app no longer puts a last-used date on others. Opening one Microsoft app could date most of them, because AppList matched on words in the name. Now a launch counts only when the program's full path, its Store ID, or a file name no other app has points to one app, so expect fewer dates.
- Last-used times are in your own time zone. They were in UTC.
- AppList no longer reads ShimCache for last-used dates. The time in it is when a file last changed, not when it ran.
- Scheduled tasks and startup items each count as their own entry in a comparison. Tasks in one folder used to look like a single app, so a new one could go unnoticed.
- Two startup items with the same name are both listed, such as one for you and one for everyone.
- Scheduled tasks no longer say "Missing path", and AppList no longer measures the whole system drive because of them. The Location column shows the task's own path.
- An install folder that a program recorded in quotes is read correctly.
- Services come straight from the registry in well under a second. One slow PowerShell call used to leave the list empty on a busy PC.
- Services that Windows copies for each sign-in, such as `CDPUserSvc_1f3a9`, are listed once under their real name. Every comparison used to show the old copies as removed and the new ones as added.
- A folder inside `AppData\Local\Programs` is listed once instead of by both folder scans.
- AppList picks the same main program for a folder on every scan, and never the uninstaller or a bundled Visual C++ runtime.
- Updating an MSI program shows as a version change in a comparison. It used to show as one app removed and another added.
- A redacted comparison also cleans the names in its version changes.
- Save Baseline and Compare with Baseline use every scanned app. With a search or filter on, they used to save only the rows you could see, and the next comparison listed the rest as added.
- The comparison report shows every change. It used to stop at 2,000 characters.
- `--diff` explains when a file isn't an AppList export.
- Two programs with the same name no longer share one winget ID, which could have put the wrong one in an install or removal script. Services, scheduled tasks and other rows that aren't programs don't get IDs at all.
- Microsoft Store apps get their winget IDs, so winget exports and restore bundles include them.
- Two versions of a program each get a row, and so do two copies of one version when they're installed for different people or in different places. AppList used to keep the first one it found and drop the rest.
- With two versions of a program installed, only the older one shows an update.
- The removal script says which version to remove when winget has several installs of one package. winget stops when it has to choose. If the versions can't tell them apart, the script leaves that program for you to check.
- Program updates that name their parent only by its registry key no longer show up as programs.
- Updates show up again. AppList asked winget for a kind of output it doesn't have, so the Upgrade column stayed empty on every PC without the optional `Microsoft.WinGet.Client` module.
- winget's lists read correctly in any Windows language, including names in Japanese, Chinese, Thai or Persian and names with emoji. A package ID that an older winget cut short is reported instead of used.
- When winget fails, Diagnostics gives its own explanation and what to try next. It used to show a bare number such as 2316632066.
- A blocking or gating winget pin says so. Every pin read "Pinned" before.
- Store apps, services, scheduled tasks and Windows features keep names that aren't plain English. Letters such as é came out as a stray comma, and Japanese or Cyrillic names turned into question marks.
- A program with the same name as a Windows tool, sitting in the folder you start AppList from, no longer runs during a scan. That covers PowerShell, winget, pip and the rest. Downloads folders are where this could have hurt.
- Opening an install location never starts a program. Some apps record their .exe there instead of their folder.
- "Open Registry Key in Regedit" works without running AppList as administrator. Windows asks for permission the usual way.
- Every button fits in the window. Restore Bundle, Diagnostics, Baseline, Compare and Columns used to sit past the right edge, even at the default size.
- The Service, Scheduled Task and Provisioned Package filters work. They showed every row before.
- The scan keeps its phase number on screen, and the percentage follows it. Measuring folder sizes, usually the longest part, used to sit still.
- Hidden columns take up no space.
- App names can't run as code in the scripts AppList writes. A line break, a quote or a name like `--%` was enough before.
- "Uninstall" on a startup item no longer starts the program. The menu now offers to copy its startup command instead.
- The removal script leaves out programs that Windows itself won't uninstall, such as Microsoft Edge on some PCs. That holds with older versions of winget too. It also stopped guessing at Store apps by part of their name, which could have removed the wrong ones.
- Cancel waits for the running step to stop, so two scans can't run at once. Closing the window during a scan stops it too.
- When winget lists nothing at all, as it does in an outage, the window keeps the package IDs from the scan before, along with the programs that only winget knows about.
- Diagnostics list every source after a cancelled scan, including the ones it never reached.
- AppList.exe opens its window again. The v1.8.0 download stopped at an error that ended in `KeyError: 'bg_input'`.
- AppList.exe is built with PyInstaller 6.22.3. If you run the v1.8.0 exe as administrator, please update, because the PyInstaller it was built with had a flaw that could let another program on the PC run its own code with those rights ([GHSA-9fxf-4qw3-ghmr](https://github.com/pyinstaller/pyinstaller/security/advisories/GHSA-9fxf-4qw3-ghmr)).
- `winget import` accepts the files AppList writes. Every earlier file was refused with "JSON file is not valid" because its date had no time zone. If you still have an old restore bundle, `--validate-bundle` says which line to change so you can use it.
- Winget exports no longer include IDs that only exist on the old PC, or service names. One of those was enough to stop the whole import. Microsoft Store apps are now listed under the Store source.
- `restore-commands.ps1` carries on when winget can't find a package.
- A program that Chocolatey installed goes back through Chocolatey only. AppList reads Chocolatey's own records to tell, so restore bundles and install scripts no longer install it a second time with winget.
- Replacing a bundle folder keeps the old one until the new one is complete. A full disk could have cost you both. If another program gets in the way of the swap, the message says where your old bundle is.
- The Winget export says how many rows it left out, in the window and on the command line.
- `--validate-bundle` counts every entry in an old bundle that winget can't use, and says to extract a zip before you repair it.
- `--validate-bundle` reports a damaged zip instead of crashing on it, and refuses one that hides a second file name behind the one you see.
- Redacting no longer changes words that only look like your user name. On an account called "User", the removal script lost its check for programs that belong to one account. A package whose real name contains your user name is listed for you to reinstall by hand.
- The scripts AppList writes run each step from the Windows system folder, so a file called `pip.py` sitting next to a script can't run in place of pip.
- `unmatched-skipped.md` lists every program you'll have to reinstall by hand. It used to skip one that shared its name with a program winget knew.
- `--diff` and the other commands finish when an app name holds characters the console can't show. Sending the report to a file used to stop with an encoding error.
- Running from source installs only the four packages AppList uses, on Python 3.11 or newer. The old list also brought in build tools, some of them with known security holes.

## [v1.9.1] - 2026-08-11

### Changed
- Debounced search, type, source, and upgrade filter refreshes to keep large inventories responsive during rapid input changes.
- Bounded measured directory-size scans to 100,000 files or two seconds; incomplete measurements are omitted and surfaced as diagnostics instead of reporting partial totals.
- Re-ran the release dependency verifier and end-to-end PyInstaller build after the scanner and UI changes.
- Upgraded setuptools to 83.0.0 for PYSEC-2026-3447 and made native-command failures fail the release verifier.
- Release builds are explicitly unsigned; local certificate discovery and Authenticode signing are no longer part of the build path.
- Added privacy-safe provenance identity keys, source-local deduplication, and identity-based snapshot diffs; JSON schema is now 1.3 with deterministic legacy fallback.
- Centralized scanner subprocess execution with resolved executables, shell isolation, cancellation, bounded output, encoding fallbacks, checked failures, and an 18-stage progress model.
- Applied `--redact` consistently across all export writers, diagnostics sidecars, restore-bundle members, snapshot diffs, and the GUI export controls; redacted diagnostics no longer preserve command output.

## [v1.9.0] - 2026-07-10

Merged the retired **SoftwareScannerGUI** (PowerShell/WPF debloat-aid) into AppList.
Its unique scan sources and removal-script generation are now part of AppList's
Python engine, CLI, and GUI.

### Added
- **Windows services** scan source (`services`) — each row carries a safe
  `Set-Service … -StartupType Disabled` command.
- **Scheduled tasks** scan source (`scheduled_tasks`) — non-Microsoft, non-disabled
  tasks, each with a `Disable-ScheduledTask` command.
- **AppX provisioned packages** scan source (`provisioned`) — the system-wide debloat
  surface that reinstalls for new users, with `Remove-AppxProvisionedPackage`
  commands. Needs administrator rights; degrades gracefully with a diagnostic warning.
- **Startup impact rating** — Startup items are now rated High/Low against a curated
  heavy-hitter list, exposed as a new `Startup Impact` column (CSV + GUI) and model field.
- **Removal / disable script export** (`--export removal`, GUI "Removal" button) — a
  per-source uninstall/disable PowerShell script. Ships as a **dry run by default**
  (`$DryRun = $true`, `#Requires -RunAsAdministrator`); services and scheduled tasks
  are disabled rather than deleted.
- `debloat` source alias (store + provisioned + services + scheduled_tasks + startup)
  mirroring SoftwareScannerGUI's default surface.
- New type filters: Service, Scheduled Task, Provisioned Package.

### Changed
- JSON schema version bumped to 1.2 (adds `startup_impact`; new app types).

## [v1.8.0] - 2026-07-01

- Added: WSL distribution inventory via `wsl --list --verbose` with version and state
- Added: Portable-app detection scanning `%LOCALAPPDATA%\Programs`, `%USERPROFILE%\Portable`, `Tools`, `Apps`, and `C:\PortableApps`
- Added: Driver inventory via `pnputil /enum-drivers` with provider, version, and date
- Added: Windows optional feature inventory via `Get-WindowsOptionalFeature -Online`
- Added: Column chooser dialog with persistent layout saved to `%APPDATA%\AppList\layout.json`
- Added: AppCompatCache (ShimCache) as third last-used signal source alongside UserAssist and Prefetch
- Added: Start Menu and Taskbar pin detection annotating matching apps in pin_status
- Added: Intune-style compliance report via `--compliance` flag checking installed apps against a reference list
- Added: CLI sources `--include wsl`, `--include portable`, `--include drivers`, `--include features`

## [v1.7.0] - 2026-07-01

- Fixed: pip scanner no longer relaunches the packaged executable in frozen (PyInstaller) builds; uses an external Python interpreter or skips with a diagnostic
- Fixed: Restore bundle export no longer deletes existing non-empty folders; refuses by default with a clear error, supports `--overwrite` flag in CLI
- Changed: Bundle writes use a staging directory with atomic replace for both zip and folder destinations
- Added: Versioned JSON schema (1.1) with cross-version migration test fixtures
- Added: Restore bundle validator via `--validate-bundle` CLI and `validate_restore_bundle()` API
- Added: Scan mode controls (`--skip-network`, `--skip-hashing`, `--skip-last-used`) for fast/private/offline scans
- Added: Privacy-safe redacted exports via `--redact` flag stripping machine names, paths, registry keys, hashes, and URLs
- Added: GUI diagnostics panel with Diag button and durable scan log saved to `%APPDATA%\AppList\last_scan.json`
- Added: CLI `--emit-diagnostics` writes scan diagnostics as JSON
- Added: Release checksum and signature manifest in build script (`release-manifest.json`, `AppList.exe.sha256`)
- Added: PowerShell install script export (`--export ps1`) with winget/pip/choco/scoop one-liners per app
- Added: Searchable group-by dropdown (Source, Publisher, Install Year, Drive) replacing the Group by Source checkbox
- Added: Before-vs-After baseline mode with Baseline/Compare buttons for install/uninstall session diffing
- Added: Standalone winget-only entries for apps installed via winget but not present in registry
- Added: Measured directory size enrichment for apps with install locations (independent of EstimatedSize)
- Added: OEM bloatware flagging with curated publisher signature list (McAfee, Norton, WildTangent, CyberLink, etc.)
- Added: Startup-item scanner for registry Run keys and Startup folders

## [v1.6.10] - 2026-06-28

- Added: Package-manager consistency audit for Chocolatey and Scoop rows with no matching registry, Store, Program Files, path, or executable evidence
- Added: Consistency status in GUI table search/sort, TXT, CSV, Markdown, JSON, and HTML exports
- Changed: Restore bundle AppList JSON/report artifacts now carry package-manager consistency state for manual review

## [v1.6.9] - 2026-06-28

- Added: Restore bundle export as a ZIP or folder containing AppList JSON, Winget import JSON, pip requirements, Chocolatey config, Markdown/HTML reports, restore commands, manifest, and unmatched/skipped report
- Added: CLI `--export bundle` and GUI Bundle export action for migration-ready reinstall packages
- Changed: Bundle exports reuse scan diagnostics in report artifacts and manifest data when sources are skipped or degraded

## [v1.6.8] - 2026-06-28

- Added: Per-source scan diagnostics with status, warnings, durations, and row counts for source phases, winget matching, last-used enrichment, and hashing
- Added: JSON, TXT, Markdown, and HTML exports now include diagnostics when a scan source is skipped, degraded, or failed
- Changed: GUI status now warns when a scan completes with diagnostic notices instead of presenting a silently complete inventory

## [v1.6.7] - 2026-06-28

- Added: Exact-pinned release dependency lock with `pip-audit` included in local release verification
- Added: Clean-venv dependency verifier that installs the lock file, audits it, runs tests, and imports the GUI against customtkinter 5.2.2
- Changed: PyInstaller build script installs from the pinned dependency lock before producing `dist/AppList.exe`

## [v1.6.6] - 2026-06-28

- Fixed: Winget fallback parsing now handles nested JSON shapes and localized table headers by package identifier
- Changed: Unparseable winget text output now emits an explicit warning instead of silently producing an empty match set

## [v1.6.5] - 2026-06-27

- Added: Optional source-grouped Treeview mode with expandable source parent rows and per-source counts
- Changed: App context actions are suppressed on group parent rows while remaining available on application rows

## [v1.6.4] - 2026-06-27

- Added: Treeview pagination that inserts 500 filtered rows at a time with Previous/Next controls
- Changed: Status/count text now reports the visible page range while exports continue to use the full filtered result set

## [v1.6.3] - 2026-06-27

- Changed: Winget package ID and upgrade cross-reference now prefers structured `Microsoft.WinGet.Client` / `Get-WinGetPackage` output on PowerShell 7+
- Changed: Existing `winget.exe` JSON/text parsing remains as the fallback when PS7 or the module is unavailable

## [v1.6.2] - 2026-06-27

- Added: SHA-256 hashing for discovered primary executables with cached results in `%APPDATA%\AppList\wingetlist-sha-cache.json`
- Added: VirusTotal report deep-links in GUI context actions plus TXT, CSV, Markdown, JSON, and HTML exports
- Changed: GUI table now exposes SHA-256 and VirusTotal columns for rows with hashable executables

## [v1.6.1] - 2026-06-27

- Added: Last-used date enrichment from UserAssist launch history and Windows Prefetch parser data when accessible
- Changed: TXT, CSV, Markdown, JSON, HTML, and GUI table output now include a `Last Used` field/column

## [v1.6.0] - 2026-06-27

- Changed: Split the tracked application into `applist` modules for scanner, model, export, CLI, constants, and GUI code with a thin `AppList.py` entrypoint
- Added: Unit tests for scanner parsing/deduplication, subprocess-backed scanners, export writers, JSON diffing, and CLI diff mode
- Added: Local PyInstaller build script with a multiprocessing runtime hook and optional local certificate signing
- Changed: Runtime dependency setup now follows normal Python packaging via `requirements.txt` instead of installing packages at launch

## [v1.5.0] - 2026-06-19

- Added: HTML single-file dashboard export with sortable, searchable table and Catppuccin Mocha styling
- Added: JSON snapshot diff via CLI (`--diff old.json new.json`) with Added/Removed/VersionChanged report (text or JSON output)
- Added: Pin awareness column showing Pinned/Gating/Blocking status from `winget pin list`
- Added: pip `requirements.txt` export for Python package restoration
- Added: Chocolatey `packages.config` export for choco-first environments
- Added: "Pinned" option in the upgrade/data-quality filter dropdown
- Changed: Theme replaced with Catppuccin Mocha color palette for consistency with global design standard
- Changed: CLI now supports `--export html`, `--export pip`, `--export choco`, and `--diff` modes
- Changed: Export toolbar buttons use shorter labels to accommodate the expanded format menu
- Changed: CSV export now includes "Pin Status" column
- Changed: Treeview includes "Pin" column between Upgrade and Winget ID

## [v1.4.1] - 2026-06-16

- Changed: Refined the GUI with a tighter dark theme, compact stat cards, a clearer command bar, and a more polished table shell
- Added: Type, source, and upgrade/data-quality filters in the GUI
- Added: First-run, scanning, no-match, error, and zero-result empty states
- Added: Source column visibility and package-manager source labels for Chocolatey, Scoop, and Python package rows
- Changed: Export buttons now stay disabled until the filtered view has rows, with clearer no-data feedback
- Changed: Context-menu actions now disable when unavailable and report copy/open feedback in the status bar

## [v1.4.0] - 2026-06-16

- Added: Headless CLI mode with `--export`, `--output`, and `--include` for scripted inventory exports without opening the GUI
- Added: Source filtering for CLI scans (`all`, `desktop`, `registry`, `store`, `program_files`, `chocolatey`, `scoop`, `pip`, `winget`)
- Changed: GUI and CLI exports now use shared writer functions for TXT, CSV, Markdown, JSON, and winget import formats

## [v1.3.1] - 2026-06-16

- Fixed: Uninstall commands no longer execute through `cmd.exe`; registry commands are parsed and launched with `shell=False`
- Fixed: Markdown export now includes Chocolatey, Scoop, Python, and any other detected app types instead of silently omitting them
- Fixed: Version strings are synced to v1.3.1
- Fixed: Removed duplicated v1.0.0 content from README.md
- Changed: Recoverable scanner failures now use narrower exception handling and write warnings to stderr
- Fixed: Context-menu actions now resolve selected rows by treeview item ID instead of display name
- Fixed: First-run dependency setup no longer crashes on CP1252 consoles while printing Unicode banner characters

## [v1.3.0] - 2026-05-03

- Added: Upgrade-available column — shows "Update Available (X.Y.Z)" when `winget upgrade` detects newer versions
- Added: Ghost entry detection — flags applications with registry entries but missing install locations with "⚠ Missing" badge
- Added: "Uninstall" context menu item — invokes the app's uninstall command with confirmation dialog
- Changed: CSV export now includes "Update Available" column
- Changed: Treeview column for upgrade status with visual indicator badges

## [v1.2.0] - 2026-05-01

- Added: Chocolatey scanner (Phase 4/7) — scans `%PROGRAMDATA%\chocolatey\lib\` and parses `.nuspec` for name/version/publisher
- Added: Scoop scanner (Phase 5/7) — scans `~\scoop\apps\` and reads `current\manifest.json` for version
- Added: pip scanner (Phase 6/7) — runs `python -m pip list --format=json` and adds Python packages
- Added: Export Winget — exports matched apps as official `winget import`-compatible JSON (`winget-packages.schema.2.0.json`)
- Added: "Lookup on Winget" context menu — opens winstall.app (if winget ID known) or winget.run search
- Added: Filter dropdown options for Chocolatey, Scoop, and Python (pip)
- Changed: Stats panel "Unregistered" card now counts all non-Desktop/non-Store apps (Unregistered + Chocolatey + Scoop + pip); relabeled "Unregistered / Other"
- Changed: Scan pipeline updated to Phase 1/7–7/7 messaging with rescaled progress percentages

## [v1.1.0] - 2026-04-26

- Added: winget cross-reference (Phase 4 scan) — populates Winget ID on matched registry apps
- Added: Export Markdown — grouped report (Desktop / Store / Unregistered) with pipe tables
- Added: Export JSON — full AppList schema, round-trippable
- Added: Size, Architecture, and Winget ID columns in the application table
- Added: "Copy Uninstall Command" context menu item
- Added: "Open Registry Key in Regedit" context menu item (navigates Regedit to the app's key)
- Changed: CSV export now includes Winget ID column
- Changed: Scan pipeline updated to Phase 1/4–4/4 messaging

## [v1.0.0] - 2025-01-01

- Added: Registry scanning (HKLM 64-bit, HKLM 32-bit WOW6432Node, HKCU)
- Added: Microsoft Store / UWP app scanning via Get-AppxPackage
- Added: Program Files directory scanning for unregistered apps
- Added: TXT and CSV export
- Added: Dark theme GUI with sortable columns, live search, and category filter
- Added: Stats dashboard (total, desktop, store, unregistered counts)
- Added: Context menu (copy name/location/registry key, open install location)

## Roadmap archive — 2026-08-10 — ROADMAP.md

<details>
<summary>Original roadmap snapshot</summary>

```markdown
# AppList Roadmap

Remaining incomplete work only. Completed items are deleted. Blocked items belong in `Roadmap_Blocked.md`.

## Audit Findings (deferred)

- [ ] P2 — Verify release build scripts with end-to-end PyInstaller build after audit changes
  Why: `tools/build_exe.ps1` and `tools/verify_release_dependencies.ps1` were reviewed but not re-run after audit modifications.
  Where: `tools/build_exe.ps1`, `tools/verify_release_dependencies.ps1`

- [ ] P3 — Debounce filter dropdown changes
  Why: Type, source, and upgrade filter dropdown changes trigger immediate `_apply_filters` without debounce (unlike search which is now debounced). Large inventories could stutter on rapid filter switching.
  Where: `applist/ui.py` `_on_filter_changed`

- [ ] P3 — Measure and bound directory size scan time
  Why: `_measure_directory_size_kb` walks entire install trees with no file-count or timeout guard. Very large installs (game directories) could cause long scan pauses.
  Where: `applist/scanner.py` `_measure_directory_size_kb`
```

</details>
