# Publishes the installer and checksums for a release. Used by .github/workflows/release.yml.
param([Parameter(Mandatory)][string]$Tag)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Invoke-Gh { & gh @args; if ($LASTEXITCODE -ne 0) { throw "gh $($args -join ' ') failed" } }
function Sha($f) { (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() }

$m = Select-String -Path 'src\AssemblyInfo.cs' -Pattern 'AssemblyVersion\("(\d+\.\d+\.\d+)'
$version = $m.Matches[0].Groups[1].Value
if ($Tag -ne "v$version") { throw "Tag $Tag does not match the app version $version" }

$zipName = "HashaGO-AI-Manager-v$version.zip"
$setupName = 'HashaGO-AI-Manager-Setup.exe'
$work = Join-Path $root 'release\publish'
New-Item -ItemType Directory -Path $work -Force | Out-Null

$ErrorActionPreference = 'Continue'
$json = & gh release view $Tag --json assets 2>$null
$exists = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = 'Stop'
$assets = @()
if ($exists) { $assets = @(($json | ConvertFrom-Json).assets | ForEach-Object { $_.name }) }

$source = Join-Path $root 'release\package'
$upload = @()
if ($assets -contains $zipName) {
    # The release already ships a zip. Package that same verified payload so that the
    # published hash of hashago-ai-manager.exe stays valid for both download options.
    & git diff --quiet $Tag HEAD -- src package LICENSE build.ps1
    if ($LASTEXITCODE -ne 0) { throw "The app source changed since $Tag. Tag a new version instead." }
    Invoke-Gh release download $Tag --pattern $zipName --dir $work
    $zip = Join-Path $work $zipName
    $source = Join-Path $work 'payload'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $source)
    foreach ($line in Get-Content (Join-Path $source 'CHECKSUMS.sha256')) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            if ((Sha (Join-Path $source $Matches[2])) -ne $Matches[1].ToLowerInvariant()) { throw "Checksum mismatch in $zipName : $($Matches[2])" }
        }
    }
    Write-Host "Packaging the verified payload from $zipName"
} else {
    $zip = Join-Path $root "release\$zipName"
    $upload += $zip
}

& (Join-Path $PSScriptRoot 'build-installer.ps1') -SourceDir $source -OutDir $work
$setup = Join-Path $work $setupName
& (Join-Path $PSScriptRoot 'test-installer.ps1') -Setup $setup

$lines = @("$(Sha $setup)  $setupName", "$(Sha $zip)  $zipName") + @(Get-Content (Join-Path $source 'CHECKSUMS.sha256') | Where-Object { $_ })
$sums = Join-Path $work 'CHECKSUMS.sha256'
[IO.File]::WriteAllText($sums, (($lines -join [char]10) + [char]10), (New-Object Text.UTF8Encoding($false)))
$lines | ForEach-Object { Write-Host $_ }

if (-not $exists) {
    $notes = "Developer preview of HashaGO AI-Manager $Tag. Download $setupName for the installer, or $zipName for the zip. The files are unsigned; verify them against CHECKSUMS.sha256."
    Invoke-Gh release create $Tag --verify-tag --title "HashaGO AI-Manager $Tag - developer preview" --notes $notes
}
$upload += $setup, $sums
Invoke-Gh release upload $Tag @upload --clobber
