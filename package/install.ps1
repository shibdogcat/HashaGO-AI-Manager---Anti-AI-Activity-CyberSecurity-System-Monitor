#Requires -Version 5.1
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "HashaGO-AI Manager"),
    [switch]$NoLaunch
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  HashaGO-AI Manager v3.1.1 - Installation / Uppgradering" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Stop running instances cleanly (including legacy standalone hashagosysmon)
$legacySysmon = Get-Process -Name "hashagosysmon" -ErrorAction SilentlyContinue
if ($legacySysmon) {
    Write-Host "[1/5] Avslutar äldre fristående hashagosysmon (nu inbyggd i v3.1.1)..." -ForegroundColor Yellow
    $legacySysmon | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
}
$legacyLnk = Join-Path ([Environment]::GetFolderPath("Startup")) "hashagosysmon.lnk"
if (Test-Path $legacyLnk) {
    Remove-Item -Path $legacyLnk -Force -ErrorAction SilentlyContinue
    Write-Host "  (Tog bort gammal Autostart-genväg: hashagosysmon.lnk)" -ForegroundColor Gray
}
$running = Get-Process -Name "hashago-ai-manager" -ErrorAction SilentlyContinue
if ($running) {
    Write-Host "[1/5] Avslutar pågående HashaGO-AI Manager..." -ForegroundColor Yellow
    foreach ($p in $running) {
        try { $p.CloseMainWindow() | Out-Null } catch {}
    }
    Start-Sleep -Milliseconds 700
    Get-Process -Name "hashago-ai-manager" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 800
}

# 2. Ensure target directory & preserve user config/rules/logs/pins/quarantine
Write-Host "[2/5] Förbereder installationsmapp: $InstallDir" -ForegroundColor Gray
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "logs") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "quarantine") -Force | Out-Null

# 3. Copy v3.1.1 application files (with safe rename fallback if an elevated older exe holds a file lock)
Write-Host "[3/5] Kopierar HashaGO-AI Manager v3.1.1-filer..." -ForegroundColor Gray
# Spara den gamla programfilens hash för uppgraderingsmarkören
$oldExeSha = ""
$prevExe = Join-Path $InstallDir "hashago-ai-manager.exe"
if (Test-Path $prevExe) {
    try { $oldExeSha = (Get-FileHash -Path $prevExe -Algorithm SHA256).Hash.ToLowerInvariant() } catch { $oldExeSha = "" }
}
$filesToCopy = @(
    "hashago-ai-manager.exe",
    "hashago-ai-manager.ico",
    "hashago-ai-manager-logo.jpg",
    "CHANGELOG.md",
    "LASAMIG.txt",
    "uninstall.ps1"
)
foreach ($f in $filesToCopy) {
    $src = Join-Path $ScriptDir $f
    $dst = Join-Path $InstallDir $f
    if (Test-Path $src) {
        try {
            Copy-Item -Path $src -Destination $dst -Force -ErrorAction Stop
        } catch {
            if (Test-Path $dst) {
                $bak = $dst + ".old-" + (Get-Date -Format "yyyyMMdd-HHmmss")
                Rename-Item -Path $dst -NewName (Split-Path -Leaf $bak) -Force
                Copy-Item -Path $src -Destination $dst -Force
                Write-Host "  (Tidigare låst fil flyttades åt sidan till $(Split-Path -Leaf $bak))" -ForegroundColor Yellow
            } else {
                throw
            }
        }
    }
}

# Update app.sha256 baseline for SelfIntegrityChecker
$exePath = Join-Path $InstallDir "hashago-ai-manager.exe"
if (Test-Path $exePath) {
    $sha = (Get-FileHash -Path $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -Path (Join-Path $InstallDir "app.sha256") -Value "$sha  hashago-ai-manager.exe" -Encoding UTF8
}

# 4. Create / update Desktop and Start Menu shortcuts with crisp Shiba icon
Write-Host "[4/5] Uppdaterar genvägar på Skrivbordet och i Start-menyn..." -ForegroundColor Gray
$icoPath = Join-Path $InstallDir "hashago-ai-manager.ico"
$wsh = New-Object -ComObject WScript.Shell

$shortcutPaths = @(
    (Join-Path ([Environment]::GetFolderPath("Desktop")) "HashaGO-AI Manager.lnk"),
    (Join-Path ([Environment]::GetFolderPath("Programs")) "HashaGO-AI Manager.lnk"),
    (Join-Path ([Environment]::GetFolderPath("Startup")) "HashaGO-AI Manager.lnk")
)
foreach ($lnk in $shortcutPaths) {
    $sc = $wsh.CreateShortcut($lnk)
    $sc.TargetPath = $exePath
    $sc.WorkingDirectory = $InstallDir
    $sc.Description = "HashaGO-AI Manager v3.1.1 - Anti-Skadlig-AI-Skydd"
    if (Test-Path $icoPath) { $sc.IconLocation = "$icoPath,0" }
    $sc.Save()
}

# Uppgraderingsmarkör så att filintegriteten kan godta just den här uppgraderingen
$siemDir = Join-Path $InstallDir "siem"
if ($oldExeSha -and $sha -and ($oldExeSha -ne $sha) -and (Test-Path $siemDir)) {
    try {
        $written = @{}
        $writtenFiles = @($filesToCopy | ForEach-Object { Join-Path $InstallDir $_ }) + @((Join-Path $InstallDir "app.sha256")) + $shortcutPaths
        foreach ($wf in $writtenFiles) {
            if (Test-Path $wf) { $written[[IO.Path]::GetFullPath($wf)] = (Get-FileHash -Path $wf -Algorithm SHA256).Hash.ToLowerInvariant() }
        }
        $marker = [ordered]@{
            Version      = "3.1.1"
            CreatedUtc   = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", [Globalization.CultureInfo]::InvariantCulture)
            OldExeSha256 = $oldExeSha
            NewExeSha256 = $sha
            Files        = $written
        }
        [IO.File]::WriteAllText((Join-Path $siemDir "upgrade-marker.json"), ($marker | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
    } catch {
        Write-Host "  (Kunde inte skriva uppgraderingsmarkören: $($_.Exception.Message))" -ForegroundColor Yellow
    }
}

# 5. Launch v3.1.1
if (-not $NoLaunch) {
    Write-Host "[5/5] Startar HashaGO-AI Manager v3.1.1..." -ForegroundColor Green
    Start-Process -FilePath $exePath -WorkingDirectory $InstallDir
} else {
    Write-Host "[5/5] Installation klar (autostart avstängd med -NoLaunch)." -ForegroundColor Green
}
Write-Host "Klart! HashaGO-AI Manager v3.1.1 är installerat i: $InstallDir" -ForegroundColor Green
