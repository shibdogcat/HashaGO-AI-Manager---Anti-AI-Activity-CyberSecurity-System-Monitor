# Smoke test for the installer. Meant for a clean CI runner only: it installs and uninstalls the app.
param([Parameter(Mandatory)][string]$Setup)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This test is only meant for GitHub Actions runners.' }
$Setup = (Resolve-Path $Setup).Path
$dir = Join-Path $env:LOCALAPPDATA 'HashaGO-AI Manager'
if (Test-Path $dir) { throw "$dir already exists; refusing to run." }
$exe = Join-Path $dir 'hashago-ai-manager.exe'
$lnk = 'HashaGO-AI Manager.lnk'
$start = Join-Path ([Environment]::GetFolderPath('Programs')) $lnk
$desk = Join-Path ([Environment]::GetFolderPath('Desktop')) $lnk
$auto = Join-Path ([Environment]::GetFolderPath('Startup')) $lnk
$quiet = '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART'

function Assert($ok, $what) { if (-not $ok) { throw "FAILED: $what" }; Write-Host "ok: $what" }
function Run($file, $extra) {
    $a = @($quiet) + @($extra | Where-Object { $_ })
    $p = Start-Process -FilePath $file -ArgumentList $a -Wait -PassThru
    Assert ($p.ExitCode -eq 0) "$(Split-Path -Leaf $file) exit code $($p.ExitCode)"
}
function Sha($f) { (Get-FileHash $f -Algorithm SHA256).Hash.ToLowerInvariant() }
function Entry { Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue | Get-ItemProperty | Where-Object { $_.DisplayName -eq 'HashaGO AI-Manager' } }

Run $Setup
Assert (Test-Path $exe) 'exe installed'
$sha = Sha $exe
Assert ((Get-Content (Join-Path $dir 'app.sha256') -Raw).Trim().StartsWith($sha)) 'app.sha256 written'
Assert ((Test-Path $start) -and (Test-Path $auto) -and -not (Test-Path $desk)) 'default shortcuts'
Assert ([bool](Entry)) 'uninstall entry registered'

# Simulate an upgrade from an older build with user data.
Set-Content (Join-Path $dir 'overrides.json') '{"test":true}'
New-Item -ItemType Directory (Join-Path $dir 'siem') -Force | Out-Null
Set-Content (Join-Path $dir 'siem\keep.txt') 'keep'
Add-Content $exe 'old'
$old = Sha $exe
Run $Setup
Assert ((Sha $exe) -eq $sha) 'exe replaced on upgrade'
Assert ((Get-Content (Join-Path $dir 'overrides.json')) -eq '{"test":true}') 'user data kept on upgrade'
$marker = Get-Content (Join-Path $dir 'siem\upgrade-marker.json') -Raw | ConvertFrom-Json
Assert ($marker.OldExeSha256 -eq $old -and $marker.NewExeSha256 -eq $sha) 'upgrade marker hashes'
Assert ($marker.Files.$auto -eq (Sha $auto)) 'upgrade marker lists the startup shortcut'
$created = [DateTime]::Parse($marker.CreatedUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
Assert ([Math]::Abs(([DateTime]::UtcNow - $created).TotalMinutes) -lt 5) 'upgrade marker time'

Run $Setup '/MERGETASKS="desktopicon,!startup"'
Assert ((Test-Path $desk) -and -not (Test-Path $auto)) 'task choices applied'
Run $Setup
Assert ((Test-Path $desk) -and -not (Test-Path $auto)) "existing choices kept on reinstall (desktop=$(Test-Path $desk) startup=$(Test-Path $auto))"

$unins = Get-ChildItem (Join-Path $dir 'uninstaller') -Filter 'unins*.exe' | Select-Object -First 1
Run $unins.FullName
Start-Sleep 2
Assert (-not (Test-Path $exe) -and -not (Test-Path $start) -and -not (Test-Path $desk)) 'program and shortcuts removed'
Assert (-not (Entry)) 'uninstall entry removed'
Assert ((Test-Path (Join-Path $dir 'overrides.json')) -and (Test-Path (Join-Path $dir 'siem\keep.txt'))) 'user data kept on uninstall'
Remove-Item $dir -Recurse -Force
