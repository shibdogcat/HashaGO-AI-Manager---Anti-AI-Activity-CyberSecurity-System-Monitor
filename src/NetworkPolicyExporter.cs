using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace HashaGoAiManager
{
    public class NetworkSuiteExportResult
    {
        public string OutputFolder { get; set; }
        public List<string> GeneratedFiles { get; set; }
        public string ChecksumsPath { get; set; }
        public int DomainCount { get; set; }

        public NetworkSuiteExportResult()
        {
            GeneratedFiles = new List<string>();
        }
    }

    public class AirGapSignatureDoc
    {
        public string schema { get; set; }
        public string app_version { get; set; }
        public string rules_version { get; set; }
        public string created_utc { get; set; }
        public string key_fingerprint { get; set; }
        public string manifest_sha256 { get; set; }
        public string signature_hmac_sha256 { get; set; }
    }

    public class AirGapVerifyResult
    {
        public bool Valid { get; set; }
        public string RulesVersion { get; set; }
        public int DomainCount { get; set; }
        public string Summary { get; set; }
        public List<string> Errors { get; set; }

        public AirGapVerifyResult()
        {
            Errors = new List<string>();
        }
    }

    public static class NetworkPolicyExporter
    {
        private static readonly string[] PublicDohDomains = new string[]
        {
            "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
            "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io", "doh.cleanbrowsing.org",
            "dns.adguard-dns.com", "doh.mullvad.net"
        };

        private static readonly string[] TunnelDomains = new string[]
        {
            "ngrok.io", "ngrok-free.app", "trycloudflare.com", "argotunnel.com",
            "serveo.net", "localhost.run", "tailscale.com", "controlplane.tailscale.com",
            "torproject.org"
        };

        public static NetworkSuiteExportResult ExportNetworkSuite(SignatureDb sigs, string targetFolder, AuditLog audit)
        {
            if (string.IsNullOrWhiteSpace(targetFolder))
            {
                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                targetFolder = Path.Combine(desktop, "HashaGO-NetShield-v3.0_" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            }
            Directory.CreateDirectory(targetFolder);

            var domains = sigs.CloudAiBlockHosts
                .Where(d => !string.IsNullOrWhiteSpace(d))
                .Select(d => d.Trim().ToLowerInvariant())
                .Distinct()
                .OrderBy(d => d)
                .ToList();

            var allBlockedDomains = domains
                .Concat(PublicDohDomains)
                .Concat(TunnelDomains)
                .Distinct()
                .OrderBy(d => d)
                .ToList();

            var aiPorts = sigs.AiPorts.OrderBy(p => p).ToList();
            var dohIps = sigs.PublicDohResolverIps.Distinct().OrderBy(ip => ip).ToList();

            string header = "# Genererad av " + AppMeta.Name + " v" + AppMeta.Version + " (NetShield)\n" +
                            "# Regeldatabas: " + AppMeta.RulesVersion + " · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm") + "\n" +
                            "# 0% telemetri · Skyddar hela nätverket (PC, Mac, Linux, mobil, IoT)\n";

            var res = new NetworkSuiteExportResult
            {
                OutputFolder = targetFolder,
                DomainCount = domains.Count
            };

            // 1. OPNsense & pfSense Aliases XML
            var sbXml = new StringBuilder();
            sbXml.AppendLine("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
            sbXml.AppendLine("<!-- HashaGO-AI Manager v" + AppMeta.Version + " NetShield - OPNsense / pfSense Firewall Aliases -->");
            sbXml.AppendLine("<aliases>");
            sbXml.AppendLine("  <alias>");
            sbXml.AppendLine("    <name>HashaGO_AI_Cloud_Domains</name>");
            sbXml.AppendLine("    <type>host</type>");
            sbXml.AppendLine("    <descr>Blockerade AI-molntjänster (HashaGO NetShield)</descr>");
            sbXml.AppendLine("    <address>" + string.Join(" ", domains.ToArray()) + "</address>");
            sbXml.AppendLine("  </alias>");
            sbXml.AppendLine("  <alias>");
            sbXml.AppendLine("    <name>HashaGO_AI_Shadow_Ports</name>");
            sbXml.AppendLine("    <type>port</type>");
            sbXml.AppendLine("    <descr>Lokala/LAN AI-serverportar samt DoT (853)</descr>");
            sbXml.AppendLine("    <address>" + string.Join(" ", aiPorts.Select(p => p.ToString()).Concat(new[] { "853" }).ToArray()) + "</address>");
            sbXml.AppendLine("  </alias>");
            sbXml.AppendLine("  <alias>");
            sbXml.AppendLine("    <name>HashaGO_Public_DoH_Resolvers</name>");
            sbXml.AppendLine("    <type>host</type>");
            sbXml.AppendLine("    <descr>Publika DoH/DoT-servrar som kringgår lokal DNS-filtrering</descr>");
            sbXml.AppendLine("    <address>" + string.Join(" ", dohIps.ToArray()) + "</address>");
            sbXml.AppendLine("  </alias>");
            sbXml.AppendLine("  <alias>");
            sbXml.AppendLine("    <name>HashaGO_Tunnel_Bypass_Domains</name>");
            sbXml.AppendLine("    <type>host</type>");
            sbXml.AppendLine("    <descr>Tunneltjänster (ngrok, cloudflared, Tailscale, Tor)</descr>");
            sbXml.AppendLine("    <address>" + string.Join(" ", TunnelDomains) + "</address>");
            sbXml.AppendLine("  </alias>");
            sbXml.AppendLine("</aliases>");
            WriteOut(targetFolder, "opnsense-pfsense-ai-aliases.xml", sbXml.ToString(), res);

            // 2. Unbound DNS blocklist (OPNsense / pfSense)
            var sbUnbound = new StringBuilder(header).AppendLine();
            sbUnbound.AppendLine("server:");
            foreach (var d in allBlockedDomains)
                sbUnbound.AppendLine("    local-zone: \"" + d + ".\" always_nxdomain");
            WriteOut(targetFolder, "unbound-ai-block.conf", sbUnbound.ToString(), res);

            // 3. AdGuard Home rules
            var sbAdGuard = new StringBuilder(header.Replace("#", "!")).AppendLine();
            foreach (var d in allBlockedDomains)
                sbAdGuard.AppendLine("||" + d + "^");
            WriteOut(targetFolder, "adguard-home-rules.txt", sbAdGuard.ToString(), res);

            // 4. Pi-hole Gravity & Regex
            var sbPiGravity = new StringBuilder(header).AppendLine();
            foreach (var d in allBlockedDomains)
                sbPiGravity.AppendLine("0.0.0.0 " + d);
            WriteOut(targetFolder, "pihole-gravity-ai-blocklist.txt", sbPiGravity.ToString(), res);

            var sbPiRegex = new StringBuilder(header).AppendLine();
            sbPiRegex.AppendLine(@"(^|\.)openai\.com$");
            sbPiRegex.AppendLine(@"(^|\.)anthropic\.com$");
            sbPiRegex.AppendLine(@"(^|\.)chatgpt\.com$");
            sbPiRegex.AppendLine(@"(^|\.)claude\.ai$");
            sbPiRegex.AppendLine(@"(^|\.)copilot\.microsoft\.com$");
            sbPiRegex.AppendLine(@"(^|\.)generativelanguage\.googleapis\.com$");
            sbPiRegex.AppendLine(@"(^|\.)deepseek\.com$");
            sbPiRegex.AppendLine(@"(^|\.)perplexity\.ai$");
            sbPiRegex.AppendLine(@"(^|\.)ngrok(-free)?\.(io|app)$");
            sbPiRegex.AppendLine(@"(^|\.)trycloudflare\.com$");
            WriteOut(targetFolder, "pihole-regex-ai-block.txt", sbPiRegex.ToString(), res);

            // 5. Windows Server DNS / Active Directory GPO / WDAC PowerShell
            var sbGpo = new StringBuilder();
            sbGpo.AppendLine("#Requires -RunAsAdministrator");
            sbGpo.AppendLine("<#");
            sbGpo.AppendLine("  HashaGO-AI Manager v" + AppMeta.Version + " NetShield - Windows Server DNS RPZ & AD GPO Deployment");
            sbGpo.AppendLine("  Skapar DNS-blockzoner, domänövergripande brandväggsregler för AI-portar/DoT/DoH,");
            sbGpo.AppendLine("  samt startmall för WDAC (Windows Defender Application Control) i Audit-läge.");
            sbGpo.AppendLine("#>");
            sbGpo.AppendLine("param([switch]$ApplyDns, [switch]$ApplyFirewall, [switch]$ExportWdacTemplate)");
            sbGpo.AppendLine("$ErrorActionPreference = 'Continue'");
            sbGpo.AppendLine("$aiDomains = @(" + string.Join(", ", domains.Select(d => "'" + d + "'").ToArray()) + ")");
            sbGpo.AppendLine("$dohIps = @(" + string.Join(", ", dohIps.Select(ip => "'" + ip + "'").ToArray()) + ")");
            sbGpo.AppendLine("$aiPorts = '" + string.Join(",", aiPorts.Select(p => p.ToString()).ToArray()) + "'");
            sbGpo.AppendLine();
            sbGpo.AppendLine("if ($ApplyDns) {");
            sbGpo.AppendLine("  Write-Host '[HashaGO NetShield] Skapar DNS-sinkhole-policy på Windows Server DNS...' -ForegroundColor Cyan");
            sbGpo.AppendLine("  foreach ($dom in $aiDomains) {");
            sbGpo.AppendLine("    try { Add-DnsServerQueryResolutionPolicy -Name ('HashaGO_Block_' + ($dom -replace '[^a-zA-Z0-9]','_')) -Action IGNORE -Fqdn ('EQ,*.' + $dom + ',' + $dom) -ErrorAction SilentlyContinue } catch {}");
            sbGpo.AppendLine("  }");
            sbGpo.AppendLine("}");
            sbGpo.AppendLine();
            sbGpo.AppendLine("if ($ApplyFirewall) {");
            sbGpo.AppendLine("  Write-Host '[HashaGO NetShield] Applicerar brandväggsregler för AI-portar, DoT (853) och publika DoH-servrar...' -ForegroundColor Cyan");
            sbGpo.AppendLine("  New-NetFirewallRule -DisplayName 'HashaGO-NetShield-Block-AI-Ports' -Direction Outbound -Action Block -Protocol TCP -RemotePort ($aiPorts -split ',') -Profile Any -ErrorAction SilentlyContinue | Out-Null");
            sbGpo.AppendLine("  New-NetFirewallRule -DisplayName 'HashaGO-NetShield-Block-DoT-853' -Direction Outbound -Action Block -Protocol TCP -RemotePort 853 -Profile Any -ErrorAction SilentlyContinue | Out-Null");
            sbGpo.AppendLine("  New-NetFirewallRule -DisplayName 'HashaGO-NetShield-Block-Public-DoH' -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -RemoteAddress $dohIps -Profile Any -ErrorAction SilentlyContinue | Out-Null");
            sbGpo.AppendLine("  New-NetFirewallRule -DisplayName 'HashaGO-NetShield-Block-QUIC-443' -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -RemoteAddress $dohIps -Profile Any -ErrorAction SilentlyContinue | Out-Null");
            sbGpo.AppendLine("}");
            sbGpo.AppendLine();
            sbGpo.AppendLine("if ($ExportWdacTemplate) {");
            sbGpo.AppendLine("  $wdacPath = Join-Path $PSScriptRoot 'HashaGO-WDAC-Audit-Starter.xml'");
            sbGpo.AppendLine("  New-CIPolicy -Level Publisher -FilePath $wdacPath -UserPEs -Fallback Hash -ErrorAction SilentlyContinue");
            sbGpo.AppendLine("  Write-Host ('WDAC Audit-mall skapad (om ConfigCI finns): ' + $wdacPath) -ForegroundColor Green");
            sbGpo.AppendLine("}");
            WriteOut(targetFolder, "deploy-windows-server-dns-gpo.ps1", sbGpo.ToString(), res);

            // 6. Skript för härdad drift
            WriteOut(targetFolder, "install-hardened-service.ps1", BuildHardenedServiceScript(), res);

            // 7. README
            var sbReadme = new StringBuilder();
            sbReadme.AppendLine("HashaGO-AI Manager v" + AppMeta.Version + " (NetShield) — Komplett Nätverksskyddspaket");
            sbReadme.AppendLine("=========================================================================");
            sbReadme.AppendLine("Detta paket skyddar HELA nätverket (Windows, Mac, Linux, mobiler, surfplattor och IoT):");
            sbReadme.AppendLine("1. OPNsense / pfSense: Importera opnsense-pfsense-ai-aliases.xml + unbound-ai-block.conf");
            sbReadme.AppendLine("2. AdGuard Home:       Lägg till adguard-home-rules.txt under Filter -> Anpassade regler");
            sbReadme.AppendLine("3. Pi-hole:            Lägg till pihole-gravity-ai-blocklist.txt & pihole-regex-ai-block.txt");
            sbReadme.AppendLine("4. Windows Server/AD:  Kör deploy-windows-server-dns-gpo.ps1 -ApplyDns -ApplyFirewall");
            sbReadme.AppendLine("5. Härdad drift:       Kör install-hardened-service.ps1 som administratör (kopierar till %ProgramFiles% och schemalägger upphöjd start därifrån)");
            WriteOut(targetFolder, "README-NETSHIELD-SV.txt", sbReadme.ToString(), res);

            // SHA-256 checksums
            res.ChecksumsPath = WriteChecksumsFile(targetFolder, res.GeneratedFiles);

            if (audit != null)
                audit.Append("netshield", "EXPORT_NETWORK_SUITE", targetFolder,
                    "Exporterade " + res.GeneratedFiles.Count + " nätverkspolicyfiler (" + domains.Count + " AI-domäner).");

            return res;
        }

        /// <summary>Härdningsskript: SID-baserade behörigheter och upphöjd start endast från %ProgramFiles%.</summary>
        public static string BuildHardenedServiceScript()
        {
            return @"#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
  HashaGO-AI Manager v" + AppMeta.Version + @" - Härdad drift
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
";
        }

        public static string ExportSignedOfflineBundle(SignatureDb sigs, string targetFolder, string signingSecret, AuditLog audit)
        {
            if (!ClusterCrypto.IsAcceptableSecret(signingSecret))
                throw new InvalidOperationException("Signeringsnyckel krävs för Air-Gap-paket.");

            if (string.IsNullOrWhiteSpace(targetFolder))
            {
                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                targetFolder = Path.Combine(desktop, "HashaGO-AirGap-Bundle_" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            }
            Directory.CreateDirectory(targetFolder);

            var domains = sigs.CloudAiBlockHosts.Distinct().OrderBy(d => d).ToList();
            var ports = sigs.AiPorts.OrderBy(p => p).ToList();
            var dohIps = sigs.PublicDohResolverIps.Distinct().OrderBy(ip => ip).ToList();

            var payload = new Dictionary<string, object>
            {
                { "schema", "hashago-airgap-v3" },
                { "app_version", AppMeta.Version },
                { "rules_version", AppMeta.RulesVersion },
                { "exported_utc", DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") },
                { "domains", domains },
                { "ai_ports", ports },
                { "doh_ips", dohIps }
            };

            var json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
            string rulesPath = Path.Combine(targetFolder, "rules-bundle.json");
            File.WriteAllText(rulesPath, json.Serialize(payload), new UTF8Encoding(false));

            string rulesHash = Sha256File(rulesPath);
            string manifestContent = rulesHash + "  rules-bundle.json\n";
            string manifestPath = Path.Combine(targetFolder, "manifest.sha256");
            File.WriteAllText(manifestPath, manifestContent, new UTF8Encoding(false));

            string manifestHash = Sha256Text(manifestContent);
            string keyFp = Sha256Text("keyfp:" + signingSecret).Substring(0, 16);
            string sigPayload = AppMeta.Version + "|" + AppMeta.RulesVersion + "|" + manifestHash;
            string hmacSig = ComputeHmacSha256(signingSecret, sigPayload);

            var sigDoc = new AirGapSignatureDoc
            {
                schema = "hashago-airgap-sig-v1",
                app_version = AppMeta.Version,
                rules_version = AppMeta.RulesVersion,
                created_utc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                key_fingerprint = keyFp,
                manifest_sha256 = manifestHash,
                signature_hmac_sha256 = hmacSig
            };
            File.WriteAllText(Path.Combine(targetFolder, "bundle.sig.json"), json.Serialize(sigDoc), new UTF8Encoding(false));

            if (audit != null)
                audit.Append("netshield", "AIRGAP_EXPORT", targetFolder,
                    "Signerat Air-Gap-paket skapat (Regler " + AppMeta.RulesVersion + ", " + domains.Count + " domäner, nyckel=" + keyFp + ").");

            return targetFolder;
        }

        public static AirGapVerifyResult VerifySignedOfflineBundle(string bundleFolder, string signingSecret)
        {
            var res = new AirGapVerifyResult { Valid = false };
            try
            {
                if (!ClusterCrypto.IsAcceptableSecret(signingSecret))
                {
                    res.Errors.Add("Signeringsnyckel saknas eller är för svag.");
                    res.Summary = "Kan inte verifiera: giltig signeringsnyckel saknas.";
                    return res;
                }
                string rulesPath = Path.Combine(bundleFolder, "rules-bundle.json");
                string manifestPath = Path.Combine(bundleFolder, "manifest.sha256");
                string sigPath = Path.Combine(bundleFolder, "bundle.sig.json");

                if (!File.Exists(rulesPath) || !File.Exists(manifestPath) || !File.Exists(sigPath))
                {
                    res.Errors.Add("Saknar en eller flera paketfiler (rules-bundle.json, manifest.sha256, bundle.sig.json).");
                    res.Summary = "Ogiltigt Air-Gap-paket: filer saknas.";
                    return res;
                }

                var json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
                var sigDoc = json.Deserialize<AirGapSignatureDoc>(File.ReadAllText(sigPath, Encoding.UTF8));
                string manifestContent = File.ReadAllText(manifestPath, Encoding.UTF8);
                string actualManifestHash = Sha256Text(manifestContent);

                if (!ClusterCrypto.ConstantTimeEquals(actualManifestHash, sigDoc.manifest_sha256 ?? ""))
                    res.Errors.Add("Manifest-hash matchar inte (manifest.sha256 manipulerad).");

                string expectedSig = ComputeHmacSha256(signingSecret ?? "", (sigDoc.app_version ?? "") + "|" + (sigDoc.rules_version ?? "") + "|" + actualManifestHash);
                if (!ClusterCrypto.ConstantTimeEquals(expectedSig, sigDoc.signature_hmac_sha256 ?? ""))
                    res.Errors.Add("Kryptografisk HMAC-SHA256-signatur ogiltig (fel nyckel eller manipulerat paket).");

                string actualRulesHash = Sha256File(rulesPath);
                if (!manifestContent.StartsWith(actualRulesHash + "  rules-bundle.json", StringComparison.OrdinalIgnoreCase))
                    res.Errors.Add("SHA-256 för rules-bundle.json matchar inte manifestet (filen har ändrats).");

                var rulesObj = json.Deserialize<Dictionary<string, object>>(File.ReadAllText(rulesPath, Encoding.UTF8));
                if (rulesObj != null)
                {
                    if (rulesObj.ContainsKey("rules_version") && rulesObj["rules_version"] != null)
                        res.RulesVersion = rulesObj["rules_version"].ToString();
                    var doms = rulesObj.ContainsKey("domains") ? rulesObj["domains"] as System.Collections.ArrayList : null;
                    if (doms != null) res.DomainCount = doms.Count;
                }

                res.Valid = res.Errors.Count == 0;
                res.Summary = res.Valid
                    ? ("VERIFIERAT Air-Gap-paket · Regler " + res.RulesVersion + " · " + res.DomainCount + " AI-domäner · Signatur OK")
                    : ("OGILTIGT Air-Gap-paket: " + string.Join("; ", res.Errors.ToArray()));
            }
            catch (Exception ex)
            {
                res.Errors.Add(ex.Message);
                res.Summary = "Verifieringsfel: " + ex.Message;
            }
            return res;
        }

        private static void WriteOut(string dir, string name, string content, NetworkSuiteExportResult res)
        {
            string p = Path.Combine(dir, name);
            // BOM krävs för att Windows PowerShell 5.1 ska läsa å, ä och ö rätt.
            File.WriteAllText(p, content, new UTF8Encoding(name.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase)));
            res.GeneratedFiles.Add(name);
        }

        private static string WriteChecksumsFile(string dir, List<string> files)
        {
            var sb = new StringBuilder();
            foreach (var f in files.OrderBy(x => x))
            {
                string full = Path.Combine(dir, f);
                if (File.Exists(full))
                    sb.AppendLine(Sha256File(full) + "  " + f);
            }
            string p = Path.Combine(dir, "CHECKSUMS.sha256");
            File.WriteAllText(p, sb.ToString(), new UTF8Encoding(false));
            return p;
        }

        public static string Sha256File(string path)
        {
            using (var sha = SHA256.Create())
            using (var fs = File.OpenRead(path))
            {
                byte[] hash = sha.ComputeHash(fs);
                var sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        public static string Sha256Text(string text)
        {
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(text ?? ""));
                var sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        private static string ComputeHmacSha256(string secret, string payload)
        {
            using (var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret ?? "")))
            {
                byte[] hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(payload ?? ""));
                var sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }
    }
}
