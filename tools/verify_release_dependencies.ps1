#!/usr/bin/env pwsh
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot
. (Join-Path $PSScriptRoot "build_environment.ps1")

$pythonPath = New-BuildEnvironment -Path (Join-Path $repoRoot "work\release-dependency-venv")

Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @("-m", "pip_audit", "--requirement", "requirements.txt")
Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @("-m", "pip_audit", "--requirement", "requirements-build.txt", "--require-hashes")
Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @("-m", "unittest", "discover", "-s", "tests")
Invoke-CheckedNative -FilePath $pythonPath -ArgumentList @("-c", "import customtkinter as ctk; from applist import APP_VERSION; import applist.ui; print(f'AppList v{APP_VERSION} verified with customtkinter {ctk.__version__}')")

Write-Host "Release dependency verification passed."
