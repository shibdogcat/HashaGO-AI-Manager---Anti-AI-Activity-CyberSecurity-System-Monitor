# HashaGO AI-Manager - PowerShell installer (advanced option)
# Downloads the latest release zip, verifies its SHA-256 against CHECKSUMS.sha256,
# extracts it to a temporary folder and runs the bundled install script.
# Usage: irm https://raw.githubusercontent.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/main/install.ps1 | iex

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $repo = 'shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor'
    $api = "https://api.github.com/repos/$repo/releases"
    $headers = @{ 'User-Agent' = 'HashaGO-Installer'; 'Accept' = 'application/vnd.github+json' }

    if ($env:OS -ne 'Windows_NT') { throw 'HashaGO AI-Manager currently runs on Windows 10/11 only.' }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    Write-Host 'Looking up the latest HashaGO release...' -ForegroundColor Cyan
    try {
        $release = Invoke-RestMethod -Uri "$api/latest" -Headers $headers -UseBasicParsing
    } catch {
        $all = Invoke-RestMethod -Uri $api -Headers $headers -UseBasicParsing
        $release = @($all | Where-Object { -not $_.draft }) | Select-Object -First 1
    }
    if (-not $release) { throw 'No release found.' }

    $zipAsset = @($release.assets | Where-Object { $_.name -match '^HashaGO-AI-Manager-v[\w.\-]+\.zip$' }) | Select-Object -First 1
    $sumAsset = @($release.assets | Where-Object { $_.name -eq 'CHECKSUMS.sha256' }) | Select-Object -First 1
    if (-not $zipAsset -or -not $sumAsset) { throw "Release $($release.tag_name) has no zip or no CHECKSUMS.sha256." }
    foreach ($a in $zipAsset, $sumAsset) {
        if (-not $a.browser_download_url.StartsWith("https://github.com/$repo/releases/download/", [StringComparison]::OrdinalIgnoreCase)) {
            throw "Unexpected download URL for $($a.name)."
        }
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('hashago-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $zip = Join-Path $tmp $zipAsset.name
        $sumFile = Join-Path $tmp 'CHECKSUMS.sha256'
        Write-Host "Downloading $($zipAsset.name)..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri $sumAsset.browser_download_url -OutFile $sumFile -UseBasicParsing
        Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $zip -UseBasicParsing

        $sums = @{}
        foreach ($line in Get-Content -LiteralPath $sumFile) {
            if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') { $sums[$Matches[2]] = $Matches[1].ToLowerInvariant() }
        }
        $expected = $sums[$zipAsset.name]
        if (-not $expected) { throw "CHECKSUMS.sha256 has no entry for $($zipAsset.name). Nothing was installed." }
        $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "SHA-256 mismatch for $($zipAsset.name) (expected $expected, got $actual). Nothing was installed." }
        Write-Host "SHA-256 verified: $actual" -ForegroundColor Green

        $out = Join-Path $tmp 'pkg'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $out)

        $installer = @((Join-Path $out 'package\install.ps1'), (Join-Path $out 'install.ps1')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (-not $installer) { throw 'install.ps1 was not found in the zip.' }
        if ($sums['install.ps1'] -and ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sums['install.ps1'])) {
            throw 'SHA-256 mismatch for install.ps1. Nothing was installed.'
        }

        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        & $ps -NoProfile -ExecutionPolicy Bypass -File $installer
        if ($LASTEXITCODE -ne 0) { throw "The installer exited with code $LASTEXITCODE." }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
