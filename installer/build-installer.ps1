# Compiles the Windows installer with Inno Setup.
#   .\build.ps1 -RunTests
#   .\installer\build-installer.ps1
param(
    [string]$SourceDir,
    [string]$OutDir
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $SourceDir) { $SourceDir = Join-Path $root 'release\package' }
if (-not $OutDir) { $OutDir = Join-Path $root 'release' }
$SourceDir = (Resolve-Path $SourceDir).Path
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

$m = Select-String -Path (Join-Path $root 'src\AssemblyInfo.cs') -Pattern 'AssemblyVersion\("(\d+\.\d+\.\d+)'
if (-not $m) { throw 'AssemblyVersion missing' }
$version = $m.Matches[0].Groups[1].Value

$pf86 = ${env:ProgramFiles(x86)}
$candidates = @(
    (Join-Path $pf86 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 7\ISCC.exe'),
    (Join-Path $pf86 'Inno Setup 7\ISCC.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 7\ISCC.exe')
)
$iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { $c = Get-Command ISCC.exe -ErrorAction SilentlyContinue; if ($c) { $iscc = $c.Source } }
if (-not $iscc) { throw 'Inno Setup (ISCC.exe) not found. Install it with: choco install innosetup -y' }

& $iscc /Qp "/DAppVersion=$version" "/DSourceDir=$SourceDir" "/DOutDir=$OutDir" (Join-Path $PSScriptRoot 'hashago.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }
Write-Host "Built $(Join-Path $OutDir 'HashaGO-AI-Manager-Setup.exe')"
