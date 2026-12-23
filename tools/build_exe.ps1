#!/usr/bin/env pwsh
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot
. (Join-Path $PSScriptRoot "build_environment.ps1")

$pythonPath = New-BuildEnvironment -Path (Join-Path $repoRoot "work\build-venv")

if (Test-Path -LiteralPath "dist") {
    Remove-Item -LiteralPath "dist" -Recurse -Force
}
if (Test-Path -LiteralPath "build") {
    Remove-Item -LiteralPath "build" -Recurse -Force
}

Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @(
    "-m", "PyInstaller",
    "--noconfirm",
    "--clean",
    "--onefile",
    "--windowed",
    "--name", "AppList",
    "--runtime-hook", "tools/runtime_hook_mp.py",
    "--collect-data", "customtkinter",
    "AppList.py"
)

$exePath = Join-Path $repoRoot "dist\AppList.exe"
if (-not (Test-Path -LiteralPath $exePath)) {
    throw "Build finished without dist\AppList.exe"
}

# PyInstaller reports success for an exe that can't start, so start it.
Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @("tools/smoke_test_exe.py", $exePath)

$signatureStatus = "unsigned"
Write-Host "Built executable is unsigned."

$sha256 = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLower()
$pyVersion = Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @("-c", "import platform; print(platform.python_version())")
$pyiVersion = Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @("-c", "import PyInstaller; print(PyInstaller.__version__)")
$appVersion = Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @("-c", "from applist import APP_VERSION; print(APP_VERSION)")
$depFreeze = Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @("-m", "pip", "freeze", "--disable-pip-version-check")

# Set-Content writes a byte order mark in Windows PowerShell, which breaks
# `sha256sum --check` and strict JSON readers.
$utf8 = New-Object System.Text.UTF8Encoding $false

$manifestPath = Join-Path $repoRoot "dist\release-manifest.json"
$manifest = [ordered]@{
    artifact     = "AppList.exe"
    version      = "$appVersion"
    sha256       = $sha256
    signature    = $signatureStatus
    python       = "$pyVersion"
    pyinstaller  = "$pyiVersion"
    built        = (Get-Date -Format "o")
    dependencies = @($depFreeze | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
}
[System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 3) + "`n", $utf8)
Write-Host "Release manifest: $manifestPath"

$checksumPath = Join-Path $repoRoot "dist\AppList.exe.sha256"
[System.IO.File]::WriteAllText($checksumPath, "$sha256  AppList.exe`n", $utf8)
Write-Host "Checksum: $checksumPath"

Write-Host "Built $exePath"
