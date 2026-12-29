#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
  HashaGO-AI Manager v3.1.1 - Härdad drift
  Kopierar programmet till %ProgramFiles%\HashaGO-AI Manager, låser behörigheterna
  och schemalägger upphöjd start enbart därifrån. Skriptet kan köras flera gånger.
  Behörigheter anges med välkända SID:er och fungerar oavsett språk i Windows:
    S-1-5-32-544 = Administratörer, S-1-5-18 = SYSTEM, S-1-5-32-545 = Användare
#>
param(
    [Alias('InstallDir')]
    [string]$SourceDir = '',
    [string]$ExpectedSha256 = '',
    [switch]$RemoveHardening
)
$ErrorActionPreference = 'Stop'
$taskName = 'HashaGO-NetShield-Watchdog'
$exeName = 'hashago-ai-manager.exe'
$sidAdmins = 'S-1-5-32-544'
$sidSystem = 'S-1-5-18'
$sidUsers = 'S-1-5-32-545'
$icacls = Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe'
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
if (-not $programFiles) { throw 'Hittar inte programmappen (%ProgramFiles%).' }
$targetDir = Join-Path $programFiles 'HashaGO-AI Manager'
$targetExe = Join-Path $targetDir $exeName
$userDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'HashaGO-AI Manager'
$startupLnk = Join-Path ([Environment]::GetFolderPath('Startup')) 'HashaGO-AI Manager.lnk'

function Invoke-Icacls {
    $ErrorActionPreference = 'Continue'
    $out = & $icacls @args 2>&1
    if ($LASTEXITCODE -ne 0 -or $null -eq $LASTEXITCODE) { throw ('Kunde inte ändra behörigheter: ' + ($out -join ' ')) }
}

function Test-IsLink([string]$Path) {
    return [bool]((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
}

function Set-Shortcut([string]$Lnk, [string]$Dir) {
    $wsh = New-Object -ComObject WScript.Shell
    $sc = $wsh.CreateShortcut($Lnk)
    $sc.TargetPath = Join-Path $Dir $exeName
    $sc.WorkingDirectory = $Dir
    $ico = Join-Path $Dir 'hashago-ai-manager.ico'
    if (Test-Path -LiteralPath $ico) { $sc.IconLocation = $ico + ',0' }
    $sc.Save()
}

$links = @(
    (Join-Path ([Environment]::GetFolderPath('Desktop')) 'HashaGO-AI Manager.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'HashaGO-AI Manager.lnk')
)

if ($RemoveHardening) {
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        Write-Host 'Den schemalagda upphöjda starten är borttagen.' -ForegroundColor Yellow
    } else {
        Write-Host 'Ingen schemalagd start fanns att ta bort.' -ForegroundColor Gray
    }
    if (Test-Path -LiteralPath (Join-Path $userDir $exeName)) {
        foreach ($l in $links) { if (Test-Path -LiteralPath $l) { Set-Shortcut $l $userDir } }
        if (-not (Test-Path -LiteralPath $startupLnk)) { Set-Shortcut $startupLnk $userDir }
        Write-Host ('Genvägarna pekar åter på ' + $userDir)
    }
    Write-Host ('Filer och loggar i ' + $targetDir + ' finns kvar och kan raderas manuellt.')
    exit 0
}

# Välj källa: angiven mapp, skriptets mapp eller den vanliga installationen.
if (-not $SourceDir) {
    if ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot $exeName))) { $SourceDir = $PSScriptRoot }
    else { $SourceDir = $userDir }
}
$SourceDir = [IO.Path]::GetFullPath($SourceDir).TrimEnd('\')
$sourceExe = Join-Path $SourceDir $exeName
if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf)) { throw ('Hittar inte programfilen: ' + $sourceExe) }
if (Test-IsLink $SourceDir) { throw ('Källmappen får inte vara en länk: ' + $SourceDir) }
$sameDir = $SourceDir -ieq $targetDir.TrimEnd('\')

function Set-LockedAcl {
    Invoke-Icacls $targetDir /setowner '*S-1-5-32-544' /T /C /L
    Invoke-Icacls $targetDir /inheritance:r /grant:r ('*S-1-5-32-544:(OI)(CI)F') ('*S-1-5-18:(OI)(CI)F') ('*S-1-5-32-545:(OI)(CI)RX')
    # Ta bort eventuella andra behörigheter på mappen.
    $acl = Get-Acl -LiteralPath $targetDir
    foreach ($rule in $acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])) {
        if (@($sidAdmins, $sidSystem, $sidUsers) -notcontains $rule.IdentityReference.Value) {
            Invoke-Icacls $targetDir /remove ('*' + $rule.IdentityReference.Value)
        }
    }
    if (Get-ChildItem -LiteralPath $targetDir -Force) { Invoke-Icacls (Join-Path $targetDir '*') /reset /T /C /L }
}

function Assert-Protected([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (@($sidAdmins, $sidSystem) -notcontains $owner) { throw ('Osäker ägare för ' + $Path) }
    $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if (@($sidAdmins, $sidSystem) -contains $rule.IdentityReference.Value) { continue }
        if (([int]$rule.FileSystemRights -band $writeMask) -ne 0) { throw ('Mappen är skrivbar för andra än administratörer: ' + $Path) }
    }
}

Write-Host ('[1/4] Förbereder skyddad mapp: ' + $targetDir) -ForegroundColor Cyan
if (Test-Path -LiteralPath $targetDir) {
    if (Test-IsLink $targetDir) { throw ('Målmappen får inte vara en länk: ' + $targetDir) }
    foreach ($item in Get-ChildItem -LiteralPath $targetDir -Recurse -Force) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw ('Otillåten länk i målmappen: ' + $item.FullName) }
    }
} else {
    New-Item -ItemType Directory -Path $targetDir | Out-Null
}
Set-LockedAcl
Assert-Protected $targetDir

# Stoppa körande instanser så att filerna kan ersättas.
Get-Process -Name 'hashago-ai-manager' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800

function Copy-Safe([string]$From, [string]$To) {
    if (Test-IsLink $From) { throw ('Länkar tillåts inte, avbryter: ' + $From) }
    Copy-Item -LiteralPath $From -Destination $To -Force
}

Write-Host '[2/4] Kopierar programfiler...' -ForegroundColor Cyan
if (-not $sameDir) {
    $staging = $targetExe + '.ny'
    Copy-Safe $sourceExe $staging
    if ($ExpectedSha256 -and ((Get-FileHash -LiteralPath $staging -Algorithm SHA256).Hash -ine $ExpectedSha256.Trim())) {
        Remove-Item -LiteralPath $staging -Force
        throw 'Programfilens SHA-256 stämmer inte med -ExpectedSha256. Avbryter.'
    }
    Move-Item -LiteralPath $staging -Destination $targetExe -Force
    foreach ($f in @('hashago-ai-manager.ico', 'hashago-ai-manager-logo.jpg', 'CHANGELOG.md', 'LASAMIG.txt')) {
        $src = Join-Path $SourceDir $f
        if (Test-Path -LiteralPath $src -PathType Leaf) { Copy-Safe $src (Join-Path $targetDir $f) }
    }
    # Befintliga inställningar i den skyddade mappen skrivs aldrig över vid omkörning.
    $dataDir = $SourceDir
    if (-not (Test-Path -LiteralPath (Join-Path $dataDir 'overrides.json')) -and (Test-Path -LiteralPath $userDir)) { $dataDir = $userDir }
    foreach ($f in @('overrides.json', 'settings.v2.json', 'settings.toml', 'signatures.toml', 'policy.sha256', 'mcp-pins.json', 'baseline-v2.json')) {
        $src = Join-Path $dataDir $f
        $dst = Join-Path $targetDir $f
        if ((Test-Path -LiteralPath $src -PathType Leaf) -and -not (Test-Path -LiteralPath $dst)) { Copy-Safe $src $dst }
    }
    foreach ($sub in @('logs', 'quarantine')) {
        $src = Join-Path $dataDir $sub
        $dst = Join-Path $targetDir $sub
        if ((Test-Path -LiteralPath $src -PathType Container) -and -not (Test-IsLink $src) -and -not (Test-Path -LiteralPath $dst)) {
            New-Item -ItemType Directory -Path $dst | Out-Null
            foreach ($file in Get-ChildItem -LiteralPath $src -File -Force) { Copy-Safe $file.FullName (Join-Path $dst $file.Name) }
            $manifest = Join-Path $dst 'manifest.json'
            if ($sub -eq 'quarantine' -and (Test-Path -LiteralPath $manifest)) {
                $txt = [IO.File]::ReadAllText($manifest)
                $txt = $txt.Replace($src.Replace('\', '\\'), $dst.Replace('\', '\\'))
                [IO.File]::WriteAllText($manifest, $txt, (New-Object Text.UTF8Encoding($false)))
            }
        }
    }
} elseif ($ExpectedSha256 -and ((Get-FileHash -LiteralPath $targetExe -Algorithm SHA256).Hash -ine $ExpectedSha256.Trim())) {
    throw 'Programfilens SHA-256 stämmer inte med -ExpectedSha256. Avbryter.'
}
# Utan overrides.json i programmappen skulle inställningar läsas från användarens skrivbara mapp.
$ov = Join-Path $targetDir 'overrides.json'
if (-not (Test-Path -LiteralPath $ov)) { [IO.File]::WriteAllText($ov, '{' + [char]34 + 'items' + [char]34 + ':{}}', (New-Object Text.UTF8Encoding($false))) }
foreach ($sub in @('logs', 'quarantine')) { New-Item -ItemType Directory -Force -Path (Join-Path $targetDir $sub) | Out-Null }
$sha = (Get-FileHash -LiteralPath $targetExe -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath (Join-Path $targetDir 'app.sha256') -Value ($sha + '  ' + $exeName) -Encoding UTF8

Write-Host '[3/4] Kontrollerar behörigheter...' -ForegroundColor Cyan
Set-LockedAcl
Assert-Protected $targetDir
Assert-Protected $targetExe

Write-Host '[4/4] Schemalägger upphöjd start vid inloggning...' -ForegroundColor Cyan
if (-not ([IO.Path]::GetFullPath($targetExe)).StartsWith($programFiles.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Upphöjd start får bara schemaläggas från den skyddade programmappen.'
}
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $targetExe -WorkingDirectory $targetDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $me
$principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

# Den vanliga autostarten skulle annars hinna före den skyddade instansen.
if (Test-Path -LiteralPath $startupLnk) { Remove-Item -LiteralPath $startupLnk -Force }
foreach ($l in $links) { if (Test-Path -LiteralPath $l) { Set-Shortcut $l $targetDir } }

Write-Host ('Klart. Härdad drift är aktiverad från ' + $targetDir) -ForegroundColor Green
Write-Host ('SHA-256: ' + $sha)
Write-Host 'Starta programmet nu med: Start-ScheduledTask -TaskName HashaGO-NetShield-Watchdog'
