#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
  HashaGO AI-Manager v3.2.0 - Hardened deployment
  Copies the program to %ProgramFiles%\HashaGO-AI Manager, locks down permissions
  and schedules elevated startup from there only. The script can be run repeatedly.
  Permissions use well-known SIDs and work regardless of the Windows language:
    S-1-5-32-544 = admin group, S-1-5-18 = SYSTEM, S-1-5-32-545 = standard user group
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
if (-not $programFiles) { throw 'Cannot find the program folder (%ProgramFiles%).' }
$targetDir = Join-Path $programFiles 'HashaGO-AI Manager'
$targetExe = Join-Path $targetDir $exeName
$userDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'HashaGO-AI Manager'
$startupLnk = Join-Path ([Environment]::GetFolderPath('Startup')) 'HashaGO-AI Manager.lnk'

function Invoke-Icacls {
    $ErrorActionPreference = 'Continue'
    $out = & $icacls @args 2>&1
    if ($LASTEXITCODE -ne 0 -or $null -eq $LASTEXITCODE) { throw ('Could not change permissions: ' + ($out -join ' ')) }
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
        Write-Host 'The scheduled elevated startup has been removed.' -ForegroundColor Yellow
    } else {
        Write-Host 'No scheduled startup was found to remove.' -ForegroundColor Gray
    }
    if (Test-Path -LiteralPath (Join-Path $userDir $exeName)) {
        foreach ($l in $links) { if (Test-Path -LiteralPath $l) { Set-Shortcut $l $userDir } }
        if (-not (Test-Path -LiteralPath $startupLnk)) { Set-Shortcut $startupLnk $userDir }
        Write-Host ('The shortcuts point to this folder again: ' + $userDir)
    }
    Write-Host ('Files and logs in ' + $targetDir + ' remain and can be deleted manually.')
    exit 0
}

# Choose the source: the given folder, the script folder or the regular installation.
if (-not $SourceDir) {
    if ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot $exeName))) { $SourceDir = $PSScriptRoot }
    else { $SourceDir = $userDir }
}
$SourceDir = [IO.Path]::GetFullPath($SourceDir).TrimEnd('\')
$sourceExe = Join-Path $SourceDir $exeName
if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf)) { throw ('Cannot find the program file: ' + $sourceExe) }
if (Test-IsLink $SourceDir) { throw ('The source folder must not be a link: ' + $SourceDir) }
$sameDir = $SourceDir -ieq $targetDir.TrimEnd('\')

function Set-LockedAcl {
    Invoke-Icacls $targetDir /setowner '*S-1-5-32-544' /T /C /L
    Invoke-Icacls $targetDir /inheritance:r /grant:r ('*S-1-5-32-544:(OI)(CI)F') ('*S-1-5-18:(OI)(CI)F') ('*S-1-5-32-545:(OI)(CI)RX')
    # Remove any other permissions on the folder.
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
    if (@($sidAdmins, $sidSystem) -notcontains $owner) { throw ('Unsafe owner for ' + $Path) }
    $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if (@($sidAdmins, $sidSystem) -contains $rule.IdentityReference.Value) { continue }
        if (([int]$rule.FileSystemRights -band $writeMask) -ne 0) { throw ('The folder is writable by non-admin accounts: ' + $Path) }
    }
}

Write-Host ('[1/4] Preparing protected folder: ' + $targetDir) -ForegroundColor Cyan
if (Test-Path -LiteralPath $targetDir) {
    if (Test-IsLink $targetDir) { throw ('The target folder must not be a link: ' + $targetDir) }
    foreach ($item in Get-ChildItem -LiteralPath $targetDir -Recurse -Force) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw ('Disallowed link in the target folder: ' + $item.FullName) }
    }
} else {
    New-Item -ItemType Directory -Path $targetDir | Out-Null
}
Set-LockedAcl
Assert-Protected $targetDir

# Stop running instances so the files can be replaced.
Get-Process -Name 'hashago-ai-manager' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800

function Copy-Safe([string]$From, [string]$To) {
    if (Test-IsLink $From) { throw ('Links are not allowed, aborting: ' + $From) }
    Copy-Item -LiteralPath $From -Destination $To -Force
}

Write-Host '[2/4] Copying program files...' -ForegroundColor Cyan
if (-not $sameDir) {
    $staging = $targetExe + '.ny'
    Copy-Safe $sourceExe $staging
    if ($ExpectedSha256 -and ((Get-FileHash -LiteralPath $staging -Algorithm SHA256).Hash -ine $ExpectedSha256.Trim())) {
        Remove-Item -LiteralPath $staging -Force
        throw 'The program file SHA-256 does not match -ExpectedSha256. Aborting.'
    }
    Move-Item -LiteralPath $staging -Destination $targetExe -Force
    foreach ($f in @('hashago-ai-manager.ico', 'hashago-ai-manager-logo.jpg', 'CHANGELOG.md', 'README.txt', 'LASAMIG.txt')) {
        $src = Join-Path $SourceDir $f
        if (Test-Path -LiteralPath $src -PathType Leaf) { Copy-Safe $src (Join-Path $targetDir $f) }
    }
    # Existing settings in the protected folder are never overwritten on rerun.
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
    throw 'The program file SHA-256 does not match -ExpectedSha256. Aborting.'
}
# Without overrides.json in the program folder, settings would be read from the user-writable folder.
$ov = Join-Path $targetDir 'overrides.json'
if (-not (Test-Path -LiteralPath $ov)) { [IO.File]::WriteAllText($ov, '{' + [char]34 + 'items' + [char]34 + ':{}}', (New-Object Text.UTF8Encoding($false))) }
foreach ($sub in @('logs', 'quarantine')) { New-Item -ItemType Directory -Force -Path (Join-Path $targetDir $sub) | Out-Null }
$sha = (Get-FileHash -LiteralPath $targetExe -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath (Join-Path $targetDir 'app.sha256') -Value ($sha + '  ' + $exeName) -Encoding UTF8

Write-Host '[3/4] Checking permissions...' -ForegroundColor Cyan
Set-LockedAcl
Assert-Protected $targetDir
Assert-Protected $targetExe

Write-Host '[4/4] Scheduling elevated startup at logon...' -ForegroundColor Cyan
if (-not ([IO.Path]::GetFullPath($targetExe)).StartsWith($programFiles.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Elevated startup may only be scheduled from the protected program folder.'
}
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $targetExe -WorkingDirectory $targetDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $me
$principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

# Otherwise the regular autostart would launch before the protected instance.
if (Test-Path -LiteralPath $startupLnk) { Remove-Item -LiteralPath $startupLnk -Force }
foreach ($l in $links) { if (Test-Path -LiteralPath $l) { Set-Shortcut $l $targetDir } }

Write-Host ('Done. Hardened deployment is enabled from ' + $targetDir) -ForegroundColor Green
Write-Host ('SHA-256: ' + $sha)
Write-Host 'Start the program now with: Start-ScheduledTask -TaskName HashaGO-NetShield-Watchdog'
