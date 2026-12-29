# Bygger HashaGO-AI Manager med csc.exe som foljer med .NET Framework 4.x.
# Builds HashaGO-AI Manager using the csc.exe shipped with .NET Framework 4.x.
#   .\build.ps1              kompilera och paketera / compile and package
#   .\build.ps1 -RunTests    kor aven sjalvtesterna / also run the self-tests
param(
    [switch]$RunTests,
    [int]$TestTimeoutSeconds = 300
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "Hittar inte / cannot find: $csc (64-bit Windows with .NET Framework 4.x required)" }

$m = Select-String -Path (Join-Path $root 'src\AssemblyInfo.cs') -Pattern 'AssemblyVersion\("(\d+\.\d+\.\d+)'
if (-not $m) { throw 'AssemblyVersion saknas / missing' }
$version = $m.Matches[0].Groups[1].Value

$releaseDir = Join-Path $root 'release'
$pkgDir = Join-Path $releaseDir 'package'
if (Test-Path $releaseDir) { Remove-Item $releaseDir -Recurse -Force }
New-Item -ItemType Directory -Path $pkgDir -Force | Out-Null
Copy-Item -Path (Join-Path $root 'package\*') -Destination $pkgDir -Recurse
Copy-Item -Path (Join-Path $root 'LICENSE') -Destination (Join-Path $pkgDir 'LICENSE.txt')

$outExe = Join-Path $pkgDir 'hashago-ai-manager.exe'
$ico = Join-Path $pkgDir 'hashago-ai-manager.ico'
$csFiles = @(Get-ChildItem -Path (Join-Path $root 'src') -Filter '*.cs' | Sort-Object Name | ForEach-Object { $_.FullName })
Write-Host "Kompilerar / compiling $($csFiles.Count) C# files (v$version)..."
$cscArgs = @(
  '/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/debug-', '/utf8output', '/codepage:65001',
  ('/out:' + $outExe), ('/win32icon:' + $ico), ('/resource:' + (Join-Path $root 'src\hasha.png') + ',hasha.png'),
  '/r:System.dll', '/r:System.Core.dll', '/r:System.Drawing.dll', '/r:System.Windows.Forms.dll',
  '/r:System.Management.dll', '/r:System.Web.Extensions.dll', '/r:System.Xml.dll',
  '/r:System.IO.Compression.dll', '/r:System.IO.Compression.FileSystem.dll'
) + $csFiles
& $csc @cscArgs
if ($LASTEXITCODE -ne 0) { Write-Host "csc exit: $LASTEXITCODE"; exit $LASTEXITCODE }

if ($RunTests) {
    $o = Join-Path $releaseDir 'selftest.out.txt'
    $e = Join-Path $releaseDir 'selftest.err.txt'
    $p = Start-Process -FilePath $outExe -ArgumentList '--self-test' -NoNewWindow -PassThru -RedirectStandardOutput $o -RedirectStandardError $e
    $null = $p.Handle
    if (-not $p.WaitForExit($TestTimeoutSeconds * 1000)) {
        Stop-Process -Id $p.Id -Force
        Write-Host 'Sjalvtesterna tog for lang tid / self-test timeout'
        exit 124
    }
    $p.WaitForExit()
    $lines = @(Get-Content $o -Encoding UTF8)
    $lines | ForEach-Object { Write-Host $_ }
    $err = Get-Content $e -Encoding UTF8
    if ($err) { $err | ForEach-Object { Write-Host $_ } }
    if ($p.ExitCode -ne 0) { Write-Host "self-test exit: $($p.ExitCode)"; exit $p.ExitCode }
    if (-not ($lines -match '=== RESULT: \d+ passed, 0 failed ===')) { Write-Host 'Resultatrad saknas / no result line'; exit 1 }
}

$enc = New-Object Text.UTF8Encoding($false)
$sums = Get-ChildItem -Path $pkgDir -File | Sort-Object Name | ForEach-Object { (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + $_.Name }
[IO.File]::WriteAllLines((Join-Path $pkgDir 'CHECKSUMS.sha256'), [string[]]$sums, $enc)

$zipName = "HashaGO-AI-Manager-v$version.zip"
$zip = Join-Path $releaseDir $zipName
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($pkgDir, $zip)
$zipHash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$exeHash = (Get-FileHash $outExe -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllLines("$zip.sha256", [string[]]@("$zipHash  $zipName"), $enc)
Write-Host "SHA-256 $zipName : $zipHash"
Write-Host "SHA-256 hashago-ai-manager.exe : $exeHash"
exit 0
