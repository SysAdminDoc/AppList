"""Configuration constants for AppList."""

import winreg

# Catppuccin Mocha Theme Colors
# https://github.com/catppuccin/catppuccin
COLORS = {
    "bg_primary": "#1e1e2e",       # Base
    "bg_secondary": "#181825",     # Mantle
    "bg_tertiary": "#11111b",      # Crust
    "bg_card": "#181825",          # Mantle
    "bg_elevated": "#313244",      # Surface0
    "bg_hover": "#45475a",         # Surface1
    "bg_pressed": "#11111b",       # Crust
    "bg_input": "#181825",         # Mantle (input fields)
    "accent_primary": "#89b4fa",   # Blue
    "accent_secondary": "#74c7ec", # Sapphire
    "accent_glow": "#7287fd",      # Lavender
    "accent_success": "#a6e3a1",   # Green
    "accent_warning": "#f9e2af",   # Yellow
    "accent_error": "#f38ba8",     # Red
    "text_primary": "#cdd6f4",     # Text
    "text_secondary": "#bac2de",   # Subtext1
    "text_muted": "#a6adc8",       # Subtext0
    "text_on_accent": "#11111b",   # Crust
    "border_subtle": "#313244",    # Surface0
    "border_strong": "#45475a",    # Surface1
    "border_accent": "#89b4fa",    # Blue
    "table_header": "#181825",     # Mantle
    "table_row_alt": "#1e1e2e",    # Base
    "table_selected": "#34436a",   # Blue mixed into Base, dark enough for every row color
}

# Registry paths for installed applications
REGISTRY_PATHS = [
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM64"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM32"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
]

SERVICES_PATH = r"SYSTEM\CurrentControlSet\Services"
# Bits of a service's Type value.
SERVICE_PROGRAM = 0x30
SERVICE_PER_USER = 0x40
SERVICE_PER_SIGN_IN_COPY = 0x80
SERVICE_START_MODES = {"0": "Boot", "1": "System", "2": "Auto", "3": "Manual", "4": "Disabled"}

# Every scan source in the order it runs: command-line name -> name people see.
SCAN_SOURCES = {
    "registry": "Windows Registry",
    "store": "Microsoft Store",
    "program_files": "Program Files",
    "chocolatey": "Chocolatey",
    "scoop": "Scoop",
    "pip": "Python (pip)",
    "startup": "Startup Items",
    "portable": "Portable Apps",
    "drivers": "Drivers",
    "features": "Windows Features",
    "wsl": "WSL Distros",
    "services": "Services",
    "scheduled_tasks": "Scheduled Tasks",
    "provisioned": "Provisioned Packages",
    "winget": "winget",
}
CANONICAL_SCAN_SOURCES = set(SCAN_SOURCES)
# Every step of a scan, with what runs after the sources.
SCAN_STEPS = {
    **SCAN_SOURCES,
    "last_used": "Last-used activity",
    "hashing": "Executable hashing",
    "sizes": "Directory size measurement",
}
_PC, _USER, _BOTH = "This PC", "This user", "This PC and this user"
SCAN_SCOPES = {
    "registry": _BOTH,
    "store": _USER,
    "program_files": _BOTH,
    "chocolatey": _PC,
    "scoop": _USER,
    "pip": "The first Python found",
    "startup": _BOTH,
    "portable": _BOTH,
    "drivers": _PC,
    "features": _PC,
    "wsl": _USER,
    "services": _PC,
    "scheduled_tasks": _PC,
    "provisioned": _PC,
    "winget": _BOTH,
    "last_used": _BOTH,
    "hashing": _BOTH,
    "sizes": _BOTH,
}
READ_FULLY = "Read without problems"
TASK_STATES = ("Unknown", "Disabled", "Queued", "Ready", "Running")
# What Windows only answers for an administrator.
ADMIN_ONLY_SOURCES = {"provisioned"}

SCAN_SOURCE_ALIASES = {
    "all": CANONICAL_SCAN_SOURCES,
    "desktop": {"registry", "program_files"},
    "registry": {"registry"},
    "store": {"store"},
    "uwp": {"store"},
    "appx": {"store"},
    "program_files": {"program_files"},
    "program-files": {"program_files"},
    "programfiles": {"program_files"},
    "unregistered": {"program_files"},
    "chocolatey": {"chocolatey"},
    "choco": {"chocolatey"},
    "scoop": {"scoop"},
    "pip": {"pip"},
    "python": {"pip"},
    "winget": {"winget"},
    "startup": {"startup"},
    "portable": {"portable"},
    "drivers": {"drivers"},
    "features": {"features"},
    "wsl": {"wsl"},
    "services": {"services"},
    "service": {"services"},
    "scheduled_tasks": {"scheduled_tasks"},
    "scheduled-tasks": {"scheduled_tasks"},
    "scheduledtasks": {"scheduled_tasks"},
    "tasks": {"scheduled_tasks"},
    "provisioned": {"provisioned"},
    "provisioned_packages": {"provisioned"},
    "appxprovisioned": {"provisioned"},
    # debloat-focused bundle mirroring SoftwareScannerGUI's default surface
    "debloat": {"store", "provisioned", "services", "scheduled_tasks", "startup"},
}

# Type filter option -> the type its rows carry.
APP_TYPES = {
    "Desktop": "Desktop",
    "Store": "Store App",
    "Unregistered": "Desktop (Unregistered)",
    "Chocolatey": "Chocolatey",
    "Scoop": "Scoop",
    "Python (pip)": "Python Package",
    "Startup": "Startup",
    "Portable": "Portable",
    "Driver": "Driver",
    "Windows Feature": "Windows Feature",
    "WSL Distro": "WSL Distro",
    "Service": "Service",
    "Scheduled Task": "Scheduled Task",
    "Provisioned Package": "Provisioned Package",
    "Winget": "Winget",
}
TYPE_FILTERS = ["All Types", *APP_TYPES]

# Programs that often slow down signing in (folded in from SoftwareScannerGUI).
# Matched as substrings against the normalized startup entry name/command, so a
# match is a guess from the name and says nothing about this PC.
OFTEN_HEAVY_AT_STARTUP = {
    "teams", "onedrive", "dropbox", "googledrive", "backupandsync", "steam",
    "epicgames", "epicgameslauncher", "discord", "slack", "spotify", "skype",
    "zoom", "adobe", "acrobat", "creativecloud", "ccxprocess", "nvidia",
    "igfxtray", "realtek", "razer", "logitech", "logi", "corsair", "icue",
    "asus", "armourycrate", "java", "javaupdate", "quicktime", "itunes",
    "utorrent", "qbittorrent", "epicwebhelper", "wondershare", "ccleaner",
    "malwarebytes", "mcafee", "norton", "avast", "avg",
}

# What each scan source writes in its rows' Source column.
ROW_SOURCES = {
    "registry": {source_name for _hive, _path, source_name in REGISTRY_PATHS},
    "store": {"Microsoft Store"},
    "program_files": {"Program Files Scan"},
    "chocolatey": {"Chocolatey"},
    "scoop": {"Scoop"},
    "pip": {"Python (pip)"},
    "startup": {
        "HKLM Run", "HKLM RunOnce", "HKLM32 Run", "HKLM32 RunOnce", "HKCU Run", "HKCU RunOnce", "Startup Folder",
    },
    "portable": {"Portable"},
    "drivers": {"Driver"},
    "features": {"Windows Feature"},
    "wsl": {"WSL"},
    "services": {"Service"},
    "scheduled_tasks": {"Scheduled Task"},
    "provisioned": {"Provisioned Package"},
    "winget": {"winget"},
}
# Source filter option -> the Source values it shows.
SOURCE_FILTERS = {
    "All Sources": None,
    **{name: ROW_SOURCES[source] for source, name in SCAN_SOURCES.items()},
    "Package Managers": ROW_SOURCES["chocolatey"] | ROW_SOURCES["scoop"],
}

UPGRADE_FILTERS = [
    "Any Upgrade State",
    "Updates Available",
    "Pinned",
    "Missing Install Path",
    "Winget Matched",
    "No Winget Match",
]


def parse_include_sources(raw_sources: str) -> set:
    """Parse comma-separated CLI source filters into canonical scanner sources."""
    if not raw_sources:
        return set(CANONICAL_SCAN_SOURCES)

    selected = set()
    for raw_part in raw_sources.split(","):
        source = raw_part.strip().lower()
        if not source:
            continue
        if source not in SCAN_SOURCE_ALIASES:
            allowed = ", ".join(sorted(SCAN_SOURCE_ALIASES))
            raise ValueError(f"Unknown source '{source}'. Use one of: {allowed}")
        selected.update(SCAN_SOURCE_ALIASES[source])

    return selected or set(CANONICAL_SCAN_SOURCES)


# Starts a script that prints the list after it as JSON, or "[]" for an empty one.
# Without Stop, a command that fails inside the list ends in "[]" and exit code 0 too.
LIST_OR_FAIL = "$ErrorActionPreference = 'Stop'; ConvertTo-Json -Depth 2 -InputObject "

# DISM's command only answers an administrator, but has a second chance when WMI is broken.
FEATURES_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
try {
    $features = @(Get-CimInstance Win32_OptionalFeature -Filter 'InstallState = 1' |
        Select-Object @{ n = 'FeatureName'; e = { $_.Name } }, Caption, @{ n = 'Method'; e = { 'Win32_OptionalFeature' } })
} catch {
    $features = @(Get-WindowsOptionalFeature -Online | Where-Object { $_.State -eq 'Enabled' } |
        Select-Object FeatureName, @{ n = 'Method'; e = { 'Get-WindowsOptionalFeature' } })
}
ConvertTo-Json -InputObject $features -Depth 2
'''

# Windows' own package API says what a package is called on screen, which
# Get-AppxPackage doesn't. Each value is read by itself, because Windows can
# fail to answer for one damaged package and that would end the whole list.
STORE_SCRIPT = r'''
function Read([scriptblock]$Value) { try { [string](& $Value) } catch { '' } }
try {
    $manager = [Windows.Management.Deployment.PackageManager, Windows.Management.Deployment, ContentType = WindowsRuntime]::new()
    $packages = @(foreach ($p in $manager.FindPackagesForUser('')) {
        $shown = -not ($p.IsFramework -or $p.IsResourcePackage)
        [pscustomobject]@{
            Name = $p.Id.Name
            PackageFullName = $p.Id.FullName
            PackageFamilyName = $p.Id.FamilyName
            Version = $p.Id.FullName.Split('_')[1]
            Architecture = Read { $p.Id.Architecture }
            Publisher = $p.Id.Publisher
            IsFramework = $p.IsFramework
            IsResourcePackage = $p.IsResourcePackage
            SignatureKind = Read { $p.SignatureKind }
            DisplayName = Read { if ($shown) { $p.DisplayName } }
            PublisherDisplayName = Read { if ($shown) { $p.PublisherDisplayName } }
            InstallLocation = Read { if ($shown) { $p.InstalledLocation.Path } }
        }
    })
    if (-not $packages) { throw 'no packages' }
} catch {
    $packages = @(Get-AppxPackage -ErrorAction Stop | Select-Object Name, PackageFullName, PackageFamilyName, Version, Publisher,
        IsFramework, IsResourcePackage, InstallLocation,
        @{ n = 'Architecture'; e = { [string]$_.Architecture } }, @{ n = 'SignatureKind'; e = { [string]$_.SignatureKind } })
}
ConvertTo-Json -InputObject $packages -Depth 2
'''

STORE_ARCHITECTURES = {"x86": "x86", "x64": "x64", "arm": "Arm", "arm64": "Arm64", "neutral": "neutral"}

# A PC maker's drivers and services come with its hardware, not as extras.
BLOATWARE_TYPES = {"Desktop", "Store App", "Provisioned Package"}
OEM_BLOATWARE_PUBLISHERS = {
    "cyberlink",
    "corel corporation",
    "corel",
    "wildtangent",
    "playtime",
    "playtime games",
    "mcafee",
    "mcafee, inc.",
    "norton",
    "norton lifelock",
    "nortonlifelock inc.",
    "symantec",
    "symantec corporation",
    "avast software",
    "avg technologies",
    "trend micro",
    "eset",
    "webroot",
    "panda security",
    "bitdefender",
    "f-secure",
    "kaspersky",
    "dell inc.",
    "dell",
    "dell technologies",
    "hp inc.",
    "hp",
    "hewlett-packard",
    "lenovo",
    "asus",
    "acer",
    "acer incorporated",
    "samsung electronics",
    "toshiba",
    "tobii",
    "tobii technology",
    "tobii ab",
    "dolby laboratories",
    "dolby",
    "waves audio",
    "realtek",
    "realtek semiconductor",
    "fitbit",
    "fitbit, inc.",
    "booking.com",
    "spotify ab",
    "amazon.com services llc",
    "king",
    "king.com",
    "bubble witch",
    "candy crush",
    "disney",
    "microsoft advertising",
    "dropbox, inc.",
    "linkedin",
    "skype",
}

OEM_BLOATWARE_NAME_PATTERNS = [
    "trial",
    "trialware",
    "mcafee",
    "norton",
    "wildtangent",
    "candy crush",
    "bubble witch",
    "hidden city",
    "march of empires",
    "disney magic",
    "farmville",
    "cooking fever",
    "phototastic",
    "xbox game bar",
]
