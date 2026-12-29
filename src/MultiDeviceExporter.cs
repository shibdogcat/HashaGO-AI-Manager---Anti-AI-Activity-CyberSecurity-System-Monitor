using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace HashaGoAiManager
{
    public class MultiDeviceExportResult
    {
        public string OutputFolder;
        public List<string> GeneratedFiles = new List<string>();
        public string ChecksumsPath;
        public int DomainCount;
    }

    public class MultiDeviceExporter
    {
        public static MultiDeviceExportResult ExportAll(SignatureDb sigs, string targetFolder, AuditLog audit)
        {
            if (string.IsNullOrWhiteSpace(targetFolder))
            {
                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                targetFolder = Path.Combine(desktop, "HashaGO-AI-MultiDevice-Export_" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            }
            Directory.CreateDirectory(targetFolder);

            var domains = sigs.CloudAiBlockHosts
                .Where(d => !string.IsNullOrWhiteSpace(d))
                .Select(d => d.Trim().ToLowerInvariant())
                .Distinct()
                .OrderBy(d => d)
                .ToList();

            var ports = sigs.AiPorts.OrderBy(p => p).ToList();
            var dohIps = sigs.PublicDohResolverIps.Distinct().ToList();
            string header = "# Genererad av " + AppMeta.Name + " v" + AppMeta.Version +
                            " (Regeldatabas " + AppMeta.RulesVersion + ") " + DateTime.Now.ToString("yyyy-MM-dd HH:mm") + "\n" +
                            "# 0% telemetri · 100% lokal export · " + domains.Count + " AI-domäner\n";

            var res = new MultiDeviceExportResult
            {
                OutputFolder = targetFolder,
                DomainCount = domains.Count
            };

            // 1. hosts-ai-blocklist.txt
            var sbHosts = new StringBuilder(header).AppendLine();
            foreach (var d in domains)
            {
                sbHosts.AppendLine("0.0.0.0 " + d);
                sbHosts.AppendLine(":: " + d);
            }
            WriteExportFile(targetFolder, "hosts-ai-blocklist.txt", sbHosts.ToString(), res);

            // 2. adguard-home-rules.txt
            var sbAdguard = new StringBuilder(header.Replace("#", "!")).AppendLine();
            foreach (var d in domains) sbAdguard.AppendLine("||" + d + "^");
            WriteExportFile(targetFolder, "adguard-home-rules.txt", sbAdguard.ToString(), res);

            // 3. pihole-domains.txt
            var sbPihole = new StringBuilder(header).AppendLine();
            foreach (var d in domains) sbPihole.AppendLine(d);
            WriteExportFile(targetFolder, "pihole-domains.txt", sbPihole.ToString(), res);

            // 4. dnsmasq-ai-block.conf
            var sbDnsmasq = new StringBuilder(header).AppendLine();
            foreach (var d in domains)
            {
                sbDnsmasq.AppendLine("address=/" + d + "/0.0.0.0");
                sbDnsmasq.AppendLine("address=/" + d + "/::");
            }
            WriteExportFile(targetFolder, "dnsmasq-ai-block.conf", sbDnsmasq.ToString(), res);

            // 5. unbound-ai-block.conf
            var sbUnbound = new StringBuilder(header).AppendLine("server:");
            foreach (var d in domains)
                sbUnbound.AppendLine("    local-zone: \"" + d + ".\" always_nxdomain");
            WriteExportFile(targetFolder, "unbound-ai-block.conf", sbUnbound.ToString(), res);

            // 6. rpz-ai-block.zone
            var sbRpz = new StringBuilder();
            sbRpz.AppendLine("; " + AppMeta.Name + " v" + AppMeta.Version + " RPZ AI-blocklist");
            sbRpz.AppendLine("$TTL 60");
            sbRpz.AppendLine("@ IN SOA localhost. root.localhost. " + DateTime.UtcNow.ToString("yyyyMMddHH") + " 3600 600 86400 60");
            sbRpz.AppendLine("@ IN NS localhost.");
            foreach (var d in domains)
            {
                sbRpz.AppendLine(d + " CNAME .");
                sbRpz.AppendLine("*." + d + " CNAME .");
            }
            WriteExportFile(targetFolder, "rpz-ai-block.zone", sbRpz.ToString(), res);

            // 7. technitium-blocklist.txt
            var sbTech = new StringBuilder(header).AppendLine();
            foreach (var d in domains) sbTech.AppendLine(d);
            WriteExportFile(targetFolder, "technitium-blocklist.txt", sbTech.ToString(), res);

            // 8. linux-nftables-ai-block.sh
            string portSet = string.Join(", ", ports);
            string dohSet = string.Join(", ", dohIps);
            string linuxSh =
                "#!/usr/bin/env bash\n" +
                "# " + AppMeta.Name + " v" + AppMeta.Version + " — Linux nftables Anti-AI Lockdown\n" +
                "# Kör: sudo bash linux-nftables-ai-block.sh         (aktivera)\n" +
                "#      sudo bash linux-nftables-ai-block.sh --undo  (återställ)\n" +
                "set -euo pipefail\n" +
                "if [[ \"${1:-}\" == \"--undo\" ]]; then\n" +
                "  nft delete table inet hashago_ai_lockdown 2>/dev/null || true\n" +
                "  echo 'HashaGO AI-låsning borttagen från nftables.'\n" +
                "  exit 0\n" +
                "fi\n" +
                "nft delete table inet hashago_ai_lockdown 2>/dev/null || true\n" +
                "nft add table inet hashago_ai_lockdown\n" +
                "nft add chain inet hashago_ai_lockdown output '{ type filter hook output priority 0; policy accept; }'\n" +
                "nft add chain inet hashago_ai_lockdown input  '{ type filter hook input priority 0; policy accept; }'\n" +
                "nft add rule inet hashago_ai_lockdown output tcp dport { " + portSet + " } drop\n" +
                "nft add rule inet hashago_ai_lockdown input  tcp dport { " + portSet + " } drop\n" +
                "# Blockera DNS-over-TLS (port 853)\n" +
                "nft add rule inet hashago_ai_lockdown output tcp dport 853 drop\n" +
                "nft add rule inet hashago_ai_lockdown output udp dport 853 drop\n" +
                "# Valfritt: avkommentera nedan för att även blockera publika DoH-resolvers\n" +
                "# nft add rule inet hashago_ai_lockdown output ip daddr { " + dohSet + " } tcp dport 443 drop\n" +
                "# nft add rule inet hashago_ai_lockdown output ip daddr { " + dohSet + " } udp dport 443 drop\n" +
                "echo 'HashaGO AI-låsning aktiverad i nftables.'\n";
            WriteExportFile(targetFolder, "linux-nftables-ai-block.sh", linuxSh, res);

            // 9. windows-firewall-ai-lockdown.ps1 (with -Undo switch!)
            string portCsv = string.Join(",", ports);
            string winPs1 =
                "#Requires -RunAsAdministrator\n" +
                "param([switch]$Undo, [switch]$BlockDoh)\n" +
                "$prefix = 'HashaGO-AI-Lockdown-Export-'\n" +
                "if ($Undo) {\n" +
                "    Get-NetFirewallRule -DisplayName \"$prefix*\" -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n" +
                "    Write-Host 'HashaGO AI-brandväggsregler borttagna.' -ForegroundColor Green\n" +
                "    exit 0\n" +
                "}\n" +
                "Get-NetFirewallRule -DisplayName \"$prefix*\" -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n" +
                "New-NetFirewallRule -DisplayName \"${prefix}Ports-Out\" -Direction Outbound -Action Block -Protocol TCP -RemotePort @(" + portCsv + ") | Out-Null\n" +
                "New-NetFirewallRule -DisplayName \"${prefix}Ports-In\"  -Direction Inbound  -Action Block -Protocol TCP -LocalPort  @(" + portCsv + ") | Out-Null\n" +
                "New-NetFirewallRule -DisplayName \"${prefix}DoT-853-TCP\" -Direction Outbound -Action Block -Protocol TCP -RemotePort 853 | Out-Null\n" +
                "New-NetFirewallRule -DisplayName \"${prefix}DoT-853-UDP\" -Direction Outbound -Action Block -Protocol UDP -RemotePort 853 | Out-Null\n" +
                "if ($BlockDoh) {\n" +
                "    New-NetFirewallRule -DisplayName \"${prefix}DoH-TCP\" -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -RemoteAddress @('" + string.Join("','", dohIps) + "') | Out-Null\n" +
                "    New-NetFirewallRule -DisplayName \"${prefix}DoH-UDP\" -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -RemoteAddress @('" + string.Join("','", dohIps) + "') | Out-Null\n" +
                "}\n" +
                "Write-Host 'HashaGO AI-låsning aktiverad i Windows-brandväggen. Kör med -Undo för att återställa.' -ForegroundColor Cyan\n";
            WriteExportFile(targetFolder, "windows-firewall-ai-lockdown.ps1", winPs1, res);

            // 10. GUIDE-ANDRA-ENHETER.txt
            string guide =
@"HASHAGO-AI MANAGER v" + AppMeta.Version + @" — GUIDE FÖR ANDRA ENHETER
======================================================================
Alla filer i denna mapp är 100% lokala, öppna standardformat utan moln-
beroende. Kontrollera alltid filintegriteten mot CHECKSUMS.sha256.

1. ANDROID (MOBIL / SURFPLATTA) — UTAN ROOT
   Alternativ A — RethinkDNS (rekommenderas, öppen källkod, Apache-2.0):
     1. Installera RethinkDNS från F-Droid eller Google Play.
     2. Öppna RethinkDNS -> DNS -> På-enheten-blocklistor / Anpassade regler.
     3. Importera 'hosts-ai-blocklist.txt' eller lägg till domänerna från
        'pihole-domains.txt' som blockerade domäner.
     4. Aktivera lokal brandvägg (VPN-läge utan extern server) och blockera
        enskilda AI-appar per app vid behov.

   Alternativ B — NetGuard (öppen källkod, lokal brandvägg):
     1. Installera NetGuard (GitHub/F-Droid-versionen stöder hosts-import).
     2. Inställningar -> Avancerade alternativ -> Importera hosts-fil ->
        välj 'hosts-ai-blocklist.txt'.
     3. Aktivera 'Filtrera trafik' och 'Blockera domännamn'.

2. HEMMA- ELLER MYNDIGHETSROUTER / LOKAL DNS-SERVER
   • AdGuard Home: Filter -> DNS-blocklistor -> Lägg till 'adguard-home-rules.txt'.
   • Pi-hole:      Adlists / Domains -> importera 'pihole-domains.txt' (Exact Deny).
   • OpenWrt / dnsmasq: Kopiera 'dnsmasq-ai-block.conf' till /etc/dnsmasq.d/
                        och starta om dnsmasq.
   • OPNsense / pfSense (Unbound): Inkludera 'unbound-ai-block.conf' i
                        Unbound custom options / /var/unbound/conf.d/.
   • Technitium DNS:    Blocklists -> importera 'technitium-blocklist.txt'.
   • BIND9 / DNS RPZ:   Ladda 'rpz-ai-block.zone' som Response Policy Zone.
   TIPS: Blockera även utgående port 853 (DoT) i routern så enheter inte kan
         kringgå din lokala DNS!

3. LINUX-DATORER & SERVRAR
   • Kör:  sudo bash linux-nftables-ai-block.sh
   • Åter: sudo bash linux-nftables-ai-block.sh --undo
   • Lägg även till 'hosts-ai-blocklist.txt' i /etc/hosts vid behov.

4. ANDRA WINDOWS-DATORER
   • Kör PowerShell som Administratör:
       .\windows-firewall-ai-lockdown.ps1            (standard + DoT 853)
       .\windows-firewall-ai-lockdown.ps1 -BlockDoh  (inkl. publika DoH-IP)
       .\windows-firewall-ai-lockdown.ps1 -Undo      (återställ allt)
";
            WriteExportFile(targetFolder, "GUIDE-ANDRA-ENHETER.txt", guide, res);

            // 11. CHECKSUMS.sha256
            var sbSha = new StringBuilder();
            foreach (var f in res.GeneratedFiles)
            {
                string full = Path.Combine(targetFolder, f);
                sbSha.AppendLine(ComputeSha256(full) + "  " + f);
            }
            string checksumsPath = Path.Combine(targetFolder, "CHECKSUMS.sha256");
            File.WriteAllText(checksumsPath, sbSha.ToString(), new UTF8Encoding(false));
            res.ChecksumsPath = checksumsPath;

            if (audit != null)
                audit.Append("export", "EXPORT_MULTI_DEVICE", targetFolder,
                    "Exporterade " + res.GeneratedFiles.Count + " filer + CHECKSUMS.sha256 (" + domains.Count + " AI-domäner) för Android/Router/Linux/Windows.");

            return res;
        }

        private static void WriteExportFile(string folder, string fileName, string content, MultiDeviceExportResult res)
        {
            File.WriteAllText(Path.Combine(folder, fileName), content, new UTF8Encoding(false));
            res.GeneratedFiles.Add(fileName);
        }

        public static string ComputeSha256(string filePath)
        {
            using (var sha = SHA256.Create())
            using (var fs = File.OpenRead(filePath))
            {
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
            }
        }
    }
}
