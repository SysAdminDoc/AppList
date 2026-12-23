# Shared by build_exe.ps1 and verify_release_dependencies.ps1.

# Release builds always use this Python. Picking whatever `py` finds once
# produced an exe that couldn't start, because a newer Python had arrived.
$BuildPythonVersion = "3.13"

. (Join-Path $PSScriptRoot "invoke_checked_native.ps1")

function New-BuildEnvironment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $found = $false
    if (Get-Command py.exe -ErrorAction SilentlyContinue) {
        # Windows PowerShell turns redirected native errors into exceptions under Stop.
        $ErrorActionPreference = "Continue"
        & py.exe "-$BuildPythonVersion" -c "pass" 2>&1 | Out-Null
        $found = $LASTEXITCODE -eq 0
        $ErrorActionPreference = "Stop"
    }
    if (-not $found) {
        throw "Python $BuildPythonVersion isn't installed, and release builds need that version. Install it with: winget install --id Python.Python.$BuildPythonVersion --exact"
    }

    if (Test-Path -LiteralPath $Path) {
        Remove-Item -LiteralPath $Path -Recurse -Force
    }
    Invoke-CheckedNative -FilePath "py.exe" -ArgumentList @("-$BuildPythonVersion", "-m", "venv", $Path) | Out-Host

    $python = Join-Path $Path "Scripts\python.exe"
    $install = @("-m", "pip", "install", "--disable-pip-version-check", "--requirement")
    Invoke-CheckedNative -FilePath $python -ArgumentList ($install + "requirements.txt") | Out-Host
    Invoke-CheckedNative -FilePath $python -ArgumentList ($install + @("requirements-build.txt", "--require-hashes")) | Out-Host
    return $python
}
