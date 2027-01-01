#Requires -Version 5.1
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Beyhan Oğur
<#
.SYNOPSIS
    Install rwaf on Windows (x64) from GitHub releases.

.DESCRIPTION
    Downloads the Windows release zip, installs rwaf.exe and config.example.json
    under InstallDir, keeps config/state under DataDir, restricts DataDir ACLs,
    creates a run-rwaf.cmd launcher, and registers a boot Scheduled Task "rwaf"
    (unless -NoTask is given).

.EXAMPLE
    .\install.ps1
    .\install.ps1 -Version v0.1.0
    .\install.ps1 -NoTask -InstallDir C:\Tools\rwaf -DataDir C:\rwaf-data
#>
param(
    [string]$Version = "latest",
    [string]$InstallDir = "$env:ProgramFiles\rwaf",
    [string]$DataDir = "$env:ProgramData\rwaf",
    [switch]$NoTask,
    [switch]$Update,
    [switch]$Help
)

$ErrorActionPreference = "Stop"

if ($Help) {
    Write-Host @"
Install or update rwaf on Windows (x86_64).

Options:
  -Version <tag|latest>   Release version to install/update to (default: latest)
  -InstallDir <dir>       Binary/docs directory (default: %ProgramFiles%\rwaf)
  -DataDir <dir>          Config/state directory (default: %ProgramData%\rwaf)
  -Update                 Update an existing installation, keeping config/state
  -NoTask                 Do not register/start a Scheduled Task
  -Help                   Show this help
"@
    exit 0
}

$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
if ($arch -ne [System.Runtime.InteropServices.Architecture]::X64) {
    throw "Only x86_64 Windows builds are currently published (detected: $arch)."
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $NoTask) {
    throw "Run PowerShell as Administrator (or use -NoTask with custom -InstallDir/-DataDir)."
}

if ($Version -ne "latest" -and -not $Version.StartsWith("v")) {
    $Version = "v$Version"
}

$asset = "rwaf-x86_64-pc-windows-msvc.zip"
if ($Version -eq "latest") {
    $url = "https://github.com/beyhano/rwaf/releases/latest/download/$asset"
} else {
    $url = "https://github.com/beyhano/rwaf/releases/download/$Version/$asset"
}

$configPath = Join-Path $DataDir "config.json"
if ($Update -and -not (Test-Path $configPath)) {
    throw "No existing config at $configPath; run install without -Update first."
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("rwaf-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

try {
    Write-Host "[install] downloading $url"
    Invoke-WebRequest -Uri $url -OutFile (Join-Path $tmp $asset) -UseBasicParsing

    Write-Host "[install] extracting..."
    Expand-Archive -Path (Join-Path $tmp $asset) -DestinationPath $tmp -Force

    $exe = Join-Path $tmp "rwaf.exe"
    $example = Join-Path $tmp "config.example.json"
    if (-not (Test-Path $exe)) { throw "rwaf.exe missing from archive" }
    if (-not (Test-Path $example)) { throw "config.example.json missing from archive" }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

    $destExe = Join-Path $InstallDir "rwaf.exe"
    if ($Update) {
        $existingTask = Get-ScheduledTask -TaskName "rwaf" -ErrorAction SilentlyContinue
        if ($existingTask) {
            Stop-ScheduledTask -TaskName "rwaf" -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 500
        }
        $copied = $false
        for ($i = 0; $i -lt 20; $i++) {
            try {
                Copy-Item $exe $destExe -Force -ErrorAction Stop
                $copied = $true
                break
            } catch {
                Start-Sleep -Milliseconds 250
            }
        }
        if (-not $copied) { throw "Could not replace $destExe (is another rwaf.exe still running?)" }
        Copy-Item $example (Join-Path $InstallDir "config.example.json") -Force
        Write-Host "[install] binary updated: $destExe (release: $Version)"
    } else {
        Copy-Item $exe $destExe -Force
        Copy-Item $example (Join-Path $InstallDir "config.example.json") -Force
        Write-Host "[install] binary installed: $destExe (release: $Version)"
    }

    foreach ($name in @("README.md", "CHANGELOG.md", "AGENTS.md", "LICENSE", "NOTICE", "install.ps1")) {
        $src = Join-Path $tmp $name
        if (Test-Path $src) {
            Copy-Item $src (Join-Path $InstallDir $name) -Force
        }
    }

    $configPath = Join-Path $DataDir "config.json"
    if (-not (Test-Path $configPath)) {
        $cfg = Get-Content $example -Raw | ConvertFrom-Json
        $cfg.storage.path = Join-Path $DataDir "state.json"
        $json = $cfg | ConvertTo-Json -Depth 10
        [System.IO.File]::WriteAllText($configPath, $json, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "[install] created config: $configPath (edit acme.email/listeners as needed)"
    } else {
        Write-Host "[install] keeping existing config: $configPath"
    }

    if ($isAdmin) {
        & icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "failed to restrict ACL on $DataDir" }
        Write-Host "[install] restricted $DataDir ACL to SYSTEM and Administrators"
    } else {
        Write-Warning "Not elevated: DataDir ACL was not restricted; protect secrets manually."
    }

    $exePath = Join-Path $InstallDir "rwaf.exe"
    $cmdPath = Join-Path $DataDir "run-rwaf.cmd"
    $cmdContent = @"
@echo off
cd /d "%~dp0"
set "RWAF_CONFIG=%~dp0config.json"
"$exePath" %*
"@
    [System.IO.File]::WriteAllText($cmdPath, $cmdContent, [System.Text.Encoding]::ASCII)
    Write-Host "[install] launcher: $cmdPath"

    if ($NoTask) {
        Write-Host "[install] skipping Scheduled Task (-NoTask). Run: $cmdPath"
    } else {
        $action = New-ScheduledTaskAction -Execute $cmdPath -WorkingDirectory $DataDir
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $taskSettings = New-ScheduledTaskSettingsSet `
            -ExecutionTimeLimit ([TimeSpan]::Zero) `
            -RestartCount 999 `
            -RestartInterval (New-TimeSpan -Minutes 1) `
            -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries `
            -StartWhenAvailable
        Register-ScheduledTask -TaskName "rwaf" -Action $action -Trigger $trigger -Principal $principal -Settings $taskSettings -Force | Out-Null
        Start-ScheduledTask -TaskName "rwaf"
        Write-Host "[install] Scheduled Task 'rwaf' registered and started (runs at boot as SYSTEM)"
    }

    Write-Host "[install] admin UI: http://127.0.0.1:9090 (first visit: create admin account)"
    Write-Host "[install] config: $configPath | state: $(Join-Path $DataDir 'state.json')"
    Write-Host "[install] task control: Get-ScheduledTask -TaskName rwaf | Start-/Stop-ScheduledTask -TaskName rwaf"
    Write-Host "[install] firewall (elevated): New-NetFirewallRule -DisplayName 'rwaf HTTP/HTTPS' -Direction Inbound -Protocol TCP -LocalPort 80,443 -Action Allow"
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
