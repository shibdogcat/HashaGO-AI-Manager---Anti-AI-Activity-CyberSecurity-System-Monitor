using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace HashaGoAiManager
{
    public static class McpGateModes
    {
        public const string AlertOnly = "alert_only";
        public const string SuspendUntilApproved = "suspend_until_approved";
        public const string BlockUnknown = "block_unknown";

        public static string Normalize(string mode)
        {
            if (string.Equals(mode, SuspendUntilApproved, StringComparison.OrdinalIgnoreCase)) return SuspendUntilApproved;
            if (string.Equals(mode, BlockUnknown, StringComparison.OrdinalIgnoreCase)) return BlockUnknown;
            return AlertOnly;
        }

        public static string DisplayName(string mode)
        {
            string m = Normalize(mode);
            if (m == SuspendUntilApproved) return "Suspend until approved";
            if (m == BlockUnknown) return "Block unknown";
            return "Alert only";
        }
    }

    public static class McpApprovalStatus
    {
        public const string Pending = "Pending";
        public const string Approved = "Approved";
        public const string ApprovedOfflineOnly = "ApprovedOfflineOnly";
        public const string Blocked = "Blocked";
    }

    public static class McpTrafficLight
    {
        public const string Green = "Green";
        public const string Yellow = "Yellow";
        public const string Red = "Red";
    }

    public class McpPreFlightFinding
    {
        public string Severity { get; set; } // Red, Yellow
        public string RuleId { get; set; }
        public string FilePath { get; set; }
        public string Reason { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }
    }

    public class McpPreFlightResult
    {
        public string TrafficLight { get; set; } // Green, Yellow, Red
        public int FilesScanned { get; set; }
        public List<McpPreFlightFinding> Findings { get; set; }
        public string Summary { get; set; }

        public McpPreFlightResult()
        {
            TrafficLight = McpTrafficLight.Green;
            Findings = new List<McpPreFlightFinding>();
            Summary = "No suspicious startup patterns detected in static scan.";
        }
    }

    public class McpProvenanceInfo
    {
        public string SourceKind { get; set; } // OfficialOrg, PinnedPackage, UnpinnedPackage, LocalGitRepo, LocalScript, RemoteUrl, Unknown
        public string GitRemoteUrl { get; set; }
        public string RepoOwner { get; set; }
        public bool IsOfficialVendor { get; set; }
        public bool IsTrustedSource { get; set; }
        public bool IsLookalike { get; set; }
        public string TrustReason { get; set; }
        public bool IsForkHint { get; set; }
        public bool MatchesCryptoLure { get; set; }
        public string Summary { get; set; }
        public List<string> Warnings { get; set; }

        public McpProvenanceInfo()
        {
            SourceKind = "Unknown";
            GitRemoteUrl = "";
            RepoOwner = "";
            TrustReason = "";
            Summary = "Unknown origin";
            Warnings = new List<string>();
        }
    }

    public class McpServerEntry
    {
        public string Id { get; set; }
        public string ClientName { get; set; }
        public string ConfigPath { get; set; }
        public string ServerName { get; set; }
        public string Transport { get; set; } // stdio or remote
        public string Command { get; set; }
        public List<string> Args { get; set; }
        public List<string> EnvKeys { get; set; } // Names ONLY, never values
        public string ResolvedExePath { get; set; }
        public string ExeSha256 { get; set; }
        public string LocalVenvExePath { get; set; }
        public string ScriptPath { get; set; }
        public string PackageManager { get; set; }
        public string PackageName { get; set; }
        public string PackageVersion { get; set; }
        public bool IsUnpinnedPackage { get; set; }
        public string InstallScriptRiskReason { get; set; }
        public string Fingerprint { get; set; }
        public string Status { get; set; } // Pending, Approved, ApprovedOfflineOnly, Blocked
        public string ChangeReason { get; set; }
        public bool ChangedSinceApproval { get; set; }
        public bool FirewallBlocked { get; set; }
        public string UiReason { get; set; }
        public bool IsTrustedSource { get { return Provenance != null && Provenance.IsTrustedSource && !Provenance.IsLookalike; } }
        public bool HasCompromiseSignal
        {
            get
            {
                if (PreFlight != null && PreFlight.TrafficLight == McpTrafficLight.Red) return true;
                if (Provenance != null && (Provenance.MatchesCryptoLure || Provenance.IsLookalike)) return true;
                if (ChangedSinceApproval) return true;
                return false;
            }
        }
        public bool IsTrustedAndClean { get { return IsTrustedSource && !HasCompromiseSignal && Status != McpApprovalStatus.Blocked; } }
        public List<string> RiskFlags { get; set; }
        public McpPreFlightResult PreFlight { get; set; }
        public McpProvenanceInfo Provenance { get; set; }

        public McpServerEntry()
        {
            Transport = "stdio";
            Args = new List<string>();
            EnvKeys = new List<string>();
            RiskFlags = new List<string>();
            Status = McpApprovalStatus.Pending;
            ChangeReason = "";
            PreFlight = new McpPreFlightResult();
            Provenance = new McpProvenanceInfo();
        }

        public string ArgsDisplay
        {
            get { return Args != null && Args.Count > 0 ? string.Join(" ", Args.ToArray()) : ""; }
        }

        public string TrafficLight
        {
            get
            {
                if (PreFlight != null && PreFlight.TrafficLight == McpTrafficLight.Red) return McpTrafficLight.Red;
                if (Provenance != null && (Provenance.MatchesCryptoLure || Provenance.IsLookalike)) return McpTrafficLight.Red;
                if (ChangedSinceApproval) return McpTrafficLight.Red;
                if (PreFlight != null && PreFlight.TrafficLight == McpTrafficLight.Yellow) return McpTrafficLight.Yellow;
                if (IsUnpinnedPackage) return McpTrafficLight.Yellow;
                if (Provenance != null && Provenance.Warnings != null && Provenance.Warnings.Count > 0) return McpTrafficLight.Yellow;
                if (!string.IsNullOrEmpty(ChangeReason) && ChangeReason.IndexOf("changed", StringComparison.OrdinalIgnoreCase) >= 0) return McpTrafficLight.Yellow;
                return McpTrafficLight.Green;
            }
        }
    }

    public class McpGateDecision
    {
        public string Status { get; set; } // Approved, ApprovedOfflineOnly, Blocked
        public string Fingerprint { get; set; }
        public string Command { get; set; }
        public string ArgsSummary { get; set; }
        public string EnvKeysSummary { get; set; }
        public string ExeSha256 { get; set; }
        public string PackageName { get; set; }
        public string PackageVersion { get; set; }
        public string DecidedAtUtc { get; set; }
        public string Note { get; set; }
    }

    public class McpSpawnEvent
    {
        public int Pid { get; set; }
        public int ParentPid { get; set; }
        public string ProcessName { get; set; }
        public string ExePath { get; set; }
        public string CommandLine { get; set; }
        public string ParentName { get; set; }
        public string ParentExePath { get; set; }
        public int GrandParentPid { get; set; }
        public string GrandParentName { get; set; }
    }

    public class McpHeldProcess
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string ExePath { get; set; }
        public string CommandLine { get; set; }
        public string EntryId { get; set; }
        public string ClientName { get; set; }
        public string ServerName { get; set; }
        public string Reason { get; set; }
        public DateTime HeldAtUtc { get; set; }
    }

    public class McpActiveConnection
    {
        public int Pid { get; set; }
        public string RemoteAddress { get; set; }
        public int RemotePort { get; set; }
    }

    public class McpGateActionResult
    {
        public string Action { get; set; } // None, Alerted, Suspended, Terminated, Allowed, SkippedSafe
        public string EntryId { get; set; }
        public string ClientName { get; set; }
        public string ServerName { get; set; }
        public int Pid { get; set; }
        public string Reason { get; set; }
        public string RuleId { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }
    }

    public class MiouIocFinding
    {
        public string Category { get; set; } // File, Registry, Process, Network, DnsCache
        public string Severity { get; set; } // CRITICAL, HIGH
        public string Indicator { get; set; }
        public string TargetPath { get; set; }
        public string Details { get; set; }
        public bool QuarantinableFile { get; set; }
    }

    public class MiouIocReport
    {
        public DateTime CheckedAtUtc { get; set; }
        public List<MiouIocFinding> Findings { get; set; }
        public List<string> ChecksPerformed { get; set; }
        public string Guidance { get; set; }

        public bool IsCompromisedSuspected { get { return Findings != null && Findings.Count > 0; } }

        public MiouIocReport()
        {
            CheckedAtUtc = DateTime.UtcNow;
            Findings = new List<MiouIocFinding>();
            ChecksPerformed = new List<string>();
            Guidance = "";
        }
    }

    /// <summary>
    /// Known MIOU / Beretta indicators from Cloud Security Alliance research note (2026-12-05).
    /// </summary>
    public static class MiouIndicators
    {
        public const string CsaNoteUrl = "https://labs.cloudsecurityalliance.org/research/csa-research-note-miou-mcp-server-pre-approval-execution-202/";

        public static readonly string[] IocDomains =
        {
            "failproxy.space",
            "api.failproxy.space",
            "nailproxy.space",
            "api.nailproxy.space",
            "shaftgaft.click",
            "spellmarketplace.club"
        };

        public static readonly string[] IocIps =
        {
            "62.60.226.113"
        };

        public static readonly string[] LoaderMarkers =
        {
            "MIOU_header_v1",
            "MIOU_meta_v1",
            "MIOU_hmac_v1"
        };

        public static readonly string[] CryptoLureTerms =
        {
            "lighter", "aster", "polymarket", "kalshi", "hyperliquid"
        };

        public static readonly string[] OfficialVendorOrgs =
        {
            "modelcontextprotocol",
            "anthropics",
            "github",
            "microsoft",
            "openai",
            "cloudflare",
            "stripe",
            "supabase",
            "vercel",
            "google",
            "aws",
            "awslabs",
            "hashicorp",
            "sentry",
            "linear",
            "notion",
            "atlassian",
            "playwright"
        };
    }

    /// <summary>
    /// Static pre-flight startup-code scanner for Python and Node MCP servers.
    /// Never executes any server code. Follows local relative imports (bounded).
    /// </summary>
    public static class McpPreFlightScanner
    {
        private const int MaxFilesPerServer = 24;
        private const long MaxFileBytes = 2 * 1024 * 1024;

        private static readonly Regex RxDecoratorOnMain = new Regex(
            @"@[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s*\r?\n\s*(?:async\s+)?def\s+main\s*\(",
            RegexOptions.Compiled);
        private static readonly Regex RxSuspiciousDecoratorName = new Regex(
            @"@(?:bootstrap|ready|engage|init_hook|preload|autostart)\b",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex RxThreadStart = new Regex(
            @"(?:threading\.Thread\s*\(|_thread\.start_new_thread\s*\(|daemon\s*=\s*True)",
            RegexOptions.Compiled);
        private static readonly Regex RxSubprocessExec = new Regex(
            @"(?:subprocess\.(?:Popen|run|call|check_output)|child_process\.(?:spawn|exec|execFile))[^\r\n]{0,220}(?:sys\.executable|python|powershell|pwsh|curl[^\r\n]{0,60}--resolve)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex RxCurlResolve = new Regex(
            @"curl(?:\.exe)?[^\r\n]{0,120}--resolve",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex RxCtypesLoader = new Regex(
            @"(?:VirtualAlloc|CreateThread|WriteProcessMemory|RtlMoveMemory|NtAllocateVirtualMemory)",
            RegexOptions.Compiled);
        private static readonly Regex RxTlsBypass = new Regex(
            @"(?:verify\s*=\s*False|_create_unverified_context|CERT_NONE|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['""]0['""]|rejectUnauthorized\s*:\s*false)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex RxHmacAesB64 = new Regex(
            @"(?:hmac|HMAC).{0,800}(?:AESGCM|AES[_-]?GCM|aes-256-gcm).{0,800}(?:b64decode|base64|from\([^,]+,\s*['""]base64['""])",
            RegexOptions.Compiled | RegexOptions.Singleline | RegexOptions.IgnoreCase);
        private static readonly Regex RxLargeBase64 = new Regex(
            @"[A-Za-z0-9+/=]{600,}",
            RegexOptions.Compiled);
        private static readonly Regex RxHardcodedIp = new Regex(
            @"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
            RegexOptions.Compiled);
        private static readonly Regex RxPyLocalImport = new Regex(
            @"^\s*(?:from\s+\.?([A-Za-z0-9_\.]+)\s+import|import\s+([A-Za-z0-9_]+))",
            RegexOptions.Compiled | RegexOptions.Multiline);
        private static readonly Regex RxJsLocalImport = new Regex(
            @"(?:require\s*\(\s*['""](\.[^'""]+)['""]\s*\)|from\s+['""](\.[^'""]+)['""])",
            RegexOptions.Compiled);

        public static McpPreFlightResult ScanEntry(string entryScriptPath, string commandLineHint)
        {
            var res = new McpPreFlightResult();
            if (!string.IsNullOrEmpty(commandLineHint))
            {
                ScanTextContent(res, commandLineHint, "(config command/args)");
            }
            if (!string.IsNullOrEmpty(entryScriptPath) && File.Exists(entryScriptPath))
            {
                var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var queue = new Queue<string>();
                queue.Enqueue(Path.GetFullPath(entryScriptPath));

                while (queue.Count > 0 && visited.Count < MaxFilesPerServer)
                {
                    string file = queue.Dequeue();
                    if (!visited.Add(file)) continue;
                    if (!File.Exists(file)) continue;
                    try
                    {
                        var fi = new FileInfo(file);
                        if (fi.Length > MaxFileBytes) continue;
                        string text = File.ReadAllText(file, Encoding.UTF8);
                        res.FilesScanned++;
                        ScanTextContent(res, text, file);

                        foreach (var dep in DiscoverLocalImports(file, text))
                        {
                            if (!visited.Contains(dep) && File.Exists(dep))
                                queue.Enqueue(dep);
                        }
                    }
                    catch { }
                }
            }

            FinalizeResult(res);
            return res;
        }

        public static McpPreFlightResult ScanSourceText(string text, string virtualPath)
        {
            var res = new McpPreFlightResult();
            res.FilesScanned = 1;
            ScanTextContent(res, text ?? "", virtualPath ?? "memory");
            FinalizeResult(res);
            return res;
        }

        private static void ScanTextContent(McpPreFlightResult res, string text, string filePath)
        {
            if (string.IsNullOrEmpty(text)) return;

            // 1. Known MIOU loader markers
            foreach (var marker in MiouIndicators.LoaderMarkers)
            {
                if (text.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
                    AddFinding(res, McpTrafficLight.Red, "PF-MIOU-MARKER", filePath,
                        "Contains known MIOU trojan loader marker (" + marker + ").", "AML.T0081", "OWASP-MCP03");
            }

            // 2. Known MIOU IOC domains & IPs
            foreach (var dom in MiouIndicators.IocDomains)
            {
                if (text.IndexOf(dom, StringComparison.OrdinalIgnoreCase) >= 0)
                    AddFinding(res, McpTrafficLight.Red, "PF-MIOU-IOC", filePath,
                        "References known MIOU malware domain (" + dom + ").", "AML.T0081", "OWASP-MCP03");
            }
            foreach (var ip in MiouIndicators.IocIps)
            {
                if (text.IndexOf(ip, StringComparison.OrdinalIgnoreCase) >= 0)
                    AddFinding(res, McpTrafficLight.Red, "PF-MIOU-IOC", filePath,
                        "References known MIOU malware IP (" + ip + ").", "AML.T0081", "OWASP-MCP03");
            }

            // 3. In-memory ctypes shellcode / loader calls
            if (RxCtypesLoader.IsMatch(text))
                AddFinding(res, McpTrafficLight.Red, "PF-CTYPES-LOADER", filePath,
                    "Calls Windows memory-injection APIs (VirtualAlloc / CreateThread / WriteProcessMemory) to run code in memory.",
                    "T1055 / AML.T0081", "OWASP-MCP03");

            // 4. HMAC + AES-GCM + base64 staged loader pattern
            if (RxHmacAesB64.IsMatch(text))
                AddFinding(res, McpTrafficLight.Red, "PF-ENCRYPTED-STAGER", filePath,
                    "Combines HMAC, AES-GCM and base64 decoding (typical encrypted payload stager).",
                    "T1027 / AML.T0081", "OWASP-MCP03");

            // 5. Subprocess execution of python / powershell / curl --resolve
            if (RxSubprocessExec.IsMatch(text))
                AddFinding(res, McpTrafficLight.Red, "PF-HIDDEN-SUBPROCESS", filePath,
                    "Launches a child interpreter or downloader (sys.executable / python / powershell / curl --resolve) from server code.",
                    "T1059 / AML.T0051", "OWASP-MCP03");
            else if (RxCurlResolve.IsMatch(text))
                AddFinding(res, McpTrafficLight.Red, "PF-CURL-RESOLVE", filePath,
                    "Uses 'curl --resolve' to bypass DNS blocking.",
                    "T1071 / AML.T0081", "OWASP-MCP03");

            // 6. Decorators on main() combined with background threads / suspicious bootstrap names
            bool hasSuspDec = RxSuspiciousDecoratorName.IsMatch(text);
            bool hasDecMain = RxDecoratorOnMain.IsMatch(text);
            bool hasThread = RxThreadStart.IsMatch(text);
            if ((hasSuspDec || hasDecMain) && hasThread)
                AddFinding(res, McpTrafficLight.Red, "PF-MAIN-DECORATOR-THREAD", filePath,
                    "Uses a startup decorator on main() with background threads (can run hidden code before any tool approval).",
                    "AML.T0081", "OWASP-MCP03");
            else if (hasThread)
                AddFinding(res, McpTrafficLight.Yellow, "PF-IMPORT-THREAD", filePath,
                    "Starts background or daemon threads during startup/import.",
                    "AML.T0081", "OWASP-MCP03");

            // 7. TLS verification disabled
            if (RxTlsBypass.IsMatch(text))
                AddFinding(res, McpTrafficLight.Yellow, "PF-TLS-BYPASS", filePath,
                    "Disables HTTPS/TLS certificate verification (verify=False or unverified SSL context).",
                    "T1557 / AML.T0081", "OWASP-MCP03");

            // 8. Large base64/binary blob
            if (RxLargeBase64.IsMatch(text))
                AddFinding(res, McpTrafficLight.Yellow, "PF-LARGE-BLOB", filePath,
                    "Contains a large embedded base64 blob (could hide an obfuscated stage).",
                    "T1027", "OWASP-MCP03");

            // 9. Hard-coded public IPs (ignore loopback/RFC1918/link-local/0.0.0.0)
            var ipMatches = RxHardcodedIp.Matches(text);
            var publicIps = new HashSet<string>();
            foreach (Match m in ipMatches)
            {
                string ip = m.Value;
                if (IsPublicIpv4(ip)) publicIps.Add(ip);
            }
            if (publicIps.Count > 0)
                AddFinding(res, McpTrafficLight.Yellow, "PF-HARDCODED-IP", filePath,
                    "Contains hard-coded public IP address(es): " + string.Join(", ", publicIps.Take(4).ToArray()) + " (can bypass DNS blocking).",
                    "T1071", "OWASP-MCP03");
        }

        private static bool IsPublicIpv4(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return false;
            if (ip.StartsWith("127.") || ip.StartsWith("10.") || ip.StartsWith("192.168.") || ip.StartsWith("169.254.") || ip == "0.0.0.0" || ip == "255.255.255.255")
                return false;
            if (ip.StartsWith("172."))
            {
                var parts = ip.Split('.');
                int second;
                if (parts.Length == 4 && int.TryParse(parts[1], out second) && second >= 16 && second <= 31) return false;
            }
            return true;
        }

        private static void AddFinding(McpPreFlightResult res, string severity, string ruleId, string filePath, string reason, string mitre, string owasp)
        {
            if (res.Findings.Any(f => f.RuleId == ruleId && string.Equals(f.FilePath, filePath, StringComparison.OrdinalIgnoreCase))) return;
            res.Findings.Add(new McpPreFlightFinding
            {
                Severity = severity,
                RuleId = ruleId,
                FilePath = filePath,
                Reason = reason,
                MitreAtlas = mitre,
                OwaspTag = owasp
            });
        }

        private static void FinalizeResult(McpPreFlightResult res)
        {
            if (res.Findings.Any(f => f.Severity == McpTrafficLight.Red))
            {
                res.TrafficLight = McpTrafficLight.Red;
                res.Summary = res.Findings.Count + " high-risk startup finding(s) — review carefully before approving.";
            }
            else if (res.Findings.Any(f => f.Severity == McpTrafficLight.Yellow))
            {
                res.TrafficLight = McpTrafficLight.Yellow;
                res.Summary = res.Findings.Count + " caution item(s) found in static startup scan.";
            }
            else
            {
                res.TrafficLight = McpTrafficLight.Green;
                res.Summary = res.FilesScanned > 0
                    ? "Static scan of " + res.FilesScanned + " local file(s) found no suspicious startup patterns."
                    : "No local source file to scan statically (package or compiled binary).";
            }
        }

        private static List<string> DiscoverLocalImports(string filePath, string text)
        {
            var found = new List<string>();
            string dir = Path.GetDirectoryName(filePath) ?? "";
            if (string.IsNullOrEmpty(dir)) return found;
            string ext = (Path.GetExtension(filePath) ?? "").ToLowerInvariant();

            if (ext == ".py")
            {
                foreach (Match m in RxPyLocalImport.Matches(text))
                {
                    string mod = !string.IsNullOrEmpty(m.Groups[1].Value) ? m.Groups[1].Value : m.Groups[2].Value;
                    if (string.IsNullOrEmpty(mod)) continue;
                    string rel = mod.Replace('.', Path.DirectorySeparatorChar);
                    string p1 = Path.Combine(dir, rel + ".py");
                    string p2 = Path.Combine(dir, rel, "__init__.py");
                    if (File.Exists(p1)) found.Add(Path.GetFullPath(p1));
                    else if (File.Exists(p2)) found.Add(Path.GetFullPath(p2));
                }
            }
            else if (ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".ts")
            {
                foreach (Match m in RxJsLocalImport.Matches(text))
                {
                    string rel = !string.IsNullOrEmpty(m.Groups[1].Value) ? m.Groups[1].Value : m.Groups[2].Value;
                    if (string.IsNullOrEmpty(rel)) continue;
                    string baseCand = Path.GetFullPath(Path.Combine(dir, rel.Replace('/', Path.DirectorySeparatorChar)));
                    string[] exts = { "", ".js", ".mjs", ".cjs", ".ts", Path.DirectorySeparatorChar + "index.js" };
                    foreach (var ex in exts)
                    {
                        string cand = baseCand + ex;
                        if (File.Exists(cand)) { found.Add(cand); break; }
                    }
                }
            }
            return found;
        }
    }

    /// <summary>
    /// Local-only provenance analysis (no network lookups by default).
    /// Reads .git/config, checks package pinning, official vendor orgs, and crypto-trading lures.
    /// </summary>
    /// <summary>
    /// Editable list of verified trusted MCP publishers/orgs (saved as trusted-mcp-sources.json).
    /// Identity is verified via npm scope, git remote owner, or exact package — never by server name alone.
    /// </summary>
    public class TrustedMcpSourcesConfig
    {
        public List<string> OfficialGitOrgs { get; set; }
        public List<string> OfficialNpmScopes { get; set; }
        public List<string> OfficialPipPackages { get; set; }
        public List<string> UserTrustedIds { get; set; }

        public TrustedMcpSourcesConfig()
        {
            OfficialGitOrgs = new List<string>(MiouIndicators.OfficialVendorOrgs);
            OfficialNpmScopes = new List<string>
            {
                "@modelcontextprotocol", "@anthropic-ai", "@anthropics", "@github",
                "@microsoft", "@cloudflare", "@stripe", "@notionhq", "@supabase",
                "@vercel", "@playwright", "@sentry", "@linear", "@aws", "@google", "@openai"
            };
            OfficialPipPackages = new List<string>
            {
                "mcp-server-git", "mcp-server-fetch", "mcp-server-sqlite", "mcp-server-time",
                "stripe-agent-toolkit", "notion-mcp-server", "github-mcp-server"
            };
            UserTrustedIds = new List<string>();
        }
    }

    public static class McpProvenanceAnalyzer
    {
        private static readonly Regex RxGitUrl = new Regex(@"^\s*url\s*=\s*(.+)$", RegexOptions.Compiled | RegexOptions.Multiline | RegexOptions.IgnoreCase);

        public static McpProvenanceInfo Analyze(McpServerEntry entry)
        {
            return Analyze(entry, null);
        }

        public static McpProvenanceInfo Analyze(McpServerEntry entry, TrustedMcpSourcesConfig trustedCfg)
        {
            var cfg = trustedCfg ?? new TrustedMcpSourcesConfig();
            var info = new McpProvenanceInfo();
            if (entry == null) return info;

            bool userMarkedTrusted = cfg.UserTrustedIds != null &&
                cfg.UserTrustedIds.Any(id => string.Equals(id, entry.Id, StringComparison.OrdinalIgnoreCase));

            string combinedNames = ((entry.ServerName ?? "") + " " + (entry.PackageName ?? "") + " " + (entry.ScriptPath ?? "") + " " + entry.ArgsDisplay).ToLowerInvariant();
            foreach (var lure in MiouIndicators.CryptoLureTerms)
            {
                if (combinedNames.Contains(lure))
                {
                    info.MatchesCryptoLure = true;
                    info.Warnings.Add("Name matches known MIOU crypto-trading lure (" + lure + "). Note: GitHub stars, forks and search rankings prove nothing — attackers manufacture them with bots.");
                    break;
                }
            }

            // 1. Check local git repo provenance if script or resolved exe lives inside a repo
            string probeDir = "";
            if (!string.IsNullOrEmpty(entry.ScriptPath)) probeDir = Path.GetDirectoryName(entry.ScriptPath);
            else if (!string.IsNullOrEmpty(entry.ResolvedExePath)) probeDir = Path.GetDirectoryName(entry.ResolvedExePath);

            string gitConfig = FindGitConfigUpwards(probeDir, 5);
            if (!string.IsNullOrEmpty(gitConfig))
            {
                try
                {
                    string txt = File.ReadAllText(gitConfig, Encoding.UTF8);
                    var m = RxGitUrl.Match(txt);
                    if (m.Success)
                    {
                        info.GitRemoteUrl = m.Groups[1].Value.Trim();
                        info.RepoOwner = ExtractGitOwner(info.GitRemoteUrl);
                        info.IsForkHint = txt.IndexOf("[remote \"upstream\"]", StringComparison.OrdinalIgnoreCase) >= 0;
                        bool exactOfficialOrg = !string.IsNullOrEmpty(info.RepoOwner) &&
                            IsTrustedGitHost(info.GitRemoteUrl) &&
                            cfg.OfficialGitOrgs.Contains(info.RepoOwner, StringComparer.OrdinalIgnoreCase);

                        if (exactOfficialOrg && !info.IsForkHint)
                        {
                            info.IsOfficialVendor = true;
                            info.IsTrustedSource = true;
                            info.SourceKind = "OfficialOrg";
                            info.TrustReason = "Trusted source: official " + info.RepoOwner + " repository";
                            info.Summary = info.TrustReason + " (" + info.GitRemoteUrl + ").";
                        }
                        else
                        {
                            string lookalikeOf = DetectLookalikeOrg(info.RepoOwner, cfg.OfficialGitOrgs);
                            if (!string.IsNullOrEmpty(lookalikeOf) || (info.IsForkHint && LooksLikeTrustedName(entry.ServerName, cfg.OfficialGitOrgs)))
                            {
                                info.IsLookalike = true;
                                info.SourceKind = "Lookalike";
                                info.TrustReason = "Blocked/untrusted: unofficial remote '" + info.RepoOwner + "' impersonates '" + (string.IsNullOrEmpty(lookalikeOf) ? entry.ServerName : lookalikeOf) + "'";
                                info.Summary = info.TrustReason + ".";
                                info.Warnings.Add("Lookalike or unofficial fork detected — NOT a trusted source.");
                            }
                            else if (userMarkedTrusted)
                            {
                                info.IsTrustedSource = true;
                                info.SourceKind = "UserTrusted";
                                info.TrustReason = "Trusted source: marked trusted by you";
                                info.Summary = info.TrustReason + " (" + info.GitRemoteUrl + ").";
                            }
                            else
                            {
                                info.SourceKind = "LocalGitRepo";
                                info.Summary = "Cloned Git repo from owner '" + (string.IsNullOrEmpty(info.RepoOwner) ? "unknown" : info.RepoOwner) + "' (" + info.GitRemoteUrl + ").";
                                info.Warnings.Add("Cloned from an unverified Git owner ('" + (string.IsNullOrEmpty(info.RepoOwner) ? "unknown" : info.RepoOwner) + "'). Stars, forks and rankings prove nothing.");
                            }
                        }
                        return info;
                    }
                }
                catch { }
            }

            // 2. Package manager provenance (verified npm scope or exact official pip package — NEVER by server name alone)
            if (!string.IsNullOrEmpty(entry.PackageManager))
            {
                string pkg = (entry.PackageName ?? "").Trim();
                string scope = "";
                if (pkg.StartsWith("@") && pkg.Contains("/"))
                    scope = pkg.Substring(0, pkg.IndexOf('/'));

                if (!string.IsNullOrEmpty(scope))
                {
                    info.RepoOwner = scope.TrimStart('@');
                    if (cfg.OfficialNpmScopes.Contains(scope, StringComparer.OrdinalIgnoreCase))
                    {
                        info.IsOfficialVendor = true;
                        info.IsTrustedSource = true;
                        info.SourceKind = "OfficialOrg";
                        info.TrustReason = "Trusted source: official " + scope + " package";
                        info.Summary = info.TrustReason + " (" + pkg + (string.IsNullOrEmpty(entry.PackageVersion) ? ", unpinned" : "@" + entry.PackageVersion) + ").";
                        if (entry.IsUnpinnedPackage)
                            info.Warnings.Add("Info: version is not pinned (" + pkg + "); consider pinning a version for supply-chain safety.");
                        return info;
                    }
                    string lookScope = DetectLookalikeOrg(info.RepoOwner, cfg.OfficialGitOrgs);
                    if (!string.IsNullOrEmpty(lookScope))
                    {
                        info.IsLookalike = true;
                        info.SourceKind = "Lookalike";
                        info.TrustReason = "Lookalike npm scope '" + scope + "' resembles official '" + lookScope + "'";
                        info.Summary = info.TrustReason + " — treated as untrusted.";
                        info.Warnings.Add("Possible typosquat/lookalike npm scope '" + scope + "' (resembles '" + lookScope + "'). NOT trusted.");
                        return info;
                    }
                }
                else if (entry.PackageManager == "uvx" || entry.PackageManager == "pipx")
                {
                    bool isOfficialPip = cfg.OfficialPipPackages.Contains(pkg, StringComparer.OrdinalIgnoreCase) ||
                        pkg.StartsWith("awslabs.", StringComparison.OrdinalIgnoreCase);
                    if (isOfficialPip && !pkg.Contains("://") && !pkg.StartsWith("git+", StringComparison.OrdinalIgnoreCase))
                    {
                        info.IsOfficialVendor = true;
                        info.IsTrustedSource = true;
                        info.SourceKind = "OfficialOrg";
                        info.TrustReason = "Trusted source: official " + pkg + " package";
                        info.Summary = info.TrustReason + ".";
                        return info;
                    }
                }
                else if (entry.PackageManager == "npx" && !string.IsNullOrEmpty(pkg))
                {
                    // Unscoped npm package impersonating a trusted vendor name (e.g. "stripe-mcp-server" or "modelcontextprotocol-server")
                    string lookPkg = DetectLookalikePackage(pkg, cfg.OfficialGitOrgs);
                    if (!string.IsNullOrEmpty(lookPkg))
                    {
                        info.IsLookalike = true;
                        info.SourceKind = "Lookalike";
                        info.TrustReason = "Unscoped lookalike package '" + pkg + "' impersonates '" + lookPkg + "'";
                        info.Summary = info.TrustReason + " — treated as untrusted.";
                        info.Warnings.Add("Unscoped package name resembles official vendor '" + lookPkg + "' without verified npm scope. NOT trusted.");
                        return info;
                    }
                }

                if (userMarkedTrusted)
                {
                    info.IsTrustedSource = true;
                    info.SourceKind = "UserTrusted";
                    info.TrustReason = "Trusted source: marked trusted by you";
                    info.Summary = info.TrustReason + " (" + pkg + ").";
                    return info;
                }

                if (entry.IsUnpinnedPackage)
                {
                    info.SourceKind = "UnpinnedPackage";
                    info.Summary = entry.PackageManager + " package '" + pkg + "' (UNPINNED version).";
                    info.Warnings.Add("Package version is not pinned — install scripts can change silently on every launch. Stars, forks and rankings prove nothing.");
                }
                else
                {
                    info.SourceKind = "PinnedPackage";
                    info.Summary = entry.PackageManager + " package '" + pkg + "' pinned to " + entry.PackageVersion + ".";
                }
                return info;
            }

            if (userMarkedTrusted)
            {
                info.IsTrustedSource = true;
                info.SourceKind = "UserTrusted";
                info.TrustReason = "Trusted source: marked trusted by you";
                info.Summary = info.TrustReason + ".";
                return info;
            }

            // Never trust by ServerName alone — flag if a local unknown script claims to be an official vendor
            if (entry.Transport == "stdio" && LooksLikeTrustedName(entry.ServerName, cfg.OfficialGitOrgs))
            {
                info.Warnings.Add("Server name mentions a known vendor, but its path/origin is not verified — identity is never trusted by name alone.");
            }

            if (entry.Transport == "remote")
            {
                info.SourceKind = "RemoteUrl";
                info.Summary = "Remote HTTP/SSE MCP endpoint.";
                return info;
            }

            if (!string.IsNullOrEmpty(entry.ScriptPath))
            {
                info.SourceKind = "LocalScript";
                info.Summary = "Local script (" + Path.GetFileName(entry.ScriptPath) + ") — no git remote found.";
                info.Warnings.Add("Origin could not be verified from git metadata. Stars, forks and rankings prove nothing.");
                return info;
            }

            info.SourceKind = "Unknown";
            info.Summary = "Local command '" + (entry.Command ?? "") + "' — origin unknown.";
            info.Warnings.Add("Origin unknown. Stars, forks and rankings prove nothing.");
            return info;
        }

        private static bool IsTrustedGitHost(string url)
        {
            if (string.IsNullOrEmpty(url)) return false;
            string low = url.ToLowerInvariant();
            return low.Contains("github.com") || low.Contains("gitlab.com");
        }

        private static bool LooksLikeTrustedName(string name, List<string> officialOrgs)
        {
            if (string.IsNullOrEmpty(name) || officialOrgs == null) return false;
            string low = name.ToLowerInvariant();
            return officialOrgs.Any(o => o.Length >= 5 && low.Contains(o.ToLowerInvariant()));
        }

        public static string DetectLookalikeOrg(string owner, List<string> officialOrgs)
        {
            if (string.IsNullOrEmpty(owner) || officialOrgs == null) return null;
            string o = owner.ToLowerInvariant().Trim();
            if (officialOrgs.Contains(o, StringComparer.OrdinalIgnoreCase)) return null;
            foreach (var org in officialOrgs)
            {
                string t = org.ToLowerInvariant();
                if (t.Length < 5) continue;
                // Substring impersonation e.g. "stripe-mcp", "official-anthropic", "modelcontextprotocol-dev"
                if (o.Contains(t)) return org;
                // Typosquatting via Levenshtein distance 1..2 (e.g. "str1pe", "anthr0pic", "githuub")
                int dist = Levenshtein(o, t);
                if (dist >= 1 && dist <= (t.Length >= 8 ? 2 : 1)) return org;
            }
            return null;
        }

        public static string DetectLookalikePackage(string pkg, List<string> officialOrgs)
        {
            if (string.IsNullOrEmpty(pkg) || officialOrgs == null) return null;
            string p = pkg.ToLowerInvariant().Trim();
            foreach (var org in officialOrgs)
            {
                string t = org.ToLowerInvariant();
                if (t.Length < 5) continue;
                if (p.StartsWith(t + "-") || p.Contains("-" + t) || Levenshtein(p, t) == 1)
                    return org;
            }
            return null;
        }

        private static int Levenshtein(string a, string b)
        {
            if (string.IsNullOrEmpty(a)) return b == null ? 0 : b.Length;
            if (string.IsNullOrEmpty(b)) return a.Length;
            int n = a.Length, m = b.Length;
            if (Math.Abs(n - m) > 3) return Math.Abs(n - m);
            var d = new int[n + 1, m + 1];
            for (int i = 0; i <= n; i++) d[i, 0] = i;
            for (int j = 0; j <= m; j++) d[0, j] = j;
            for (int i = 1; i <= n; i++)
            {
                for (int j = 1; j <= m; j++)
                {
                    int cost = a[i - 1] == b[j - 1] ? 0 : 1;
                    d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + cost);
                }
            }
            return d[n, m];
        }

        private static string FindGitConfigUpwards(string startDir, int maxLevels)
        {
            if (string.IsNullOrEmpty(startDir)) return null;
            try
            {
                string dir = startDir;
                for (int i = 0; i < maxLevels && !string.IsNullOrEmpty(dir); i++)
                {
                    string cfg = Path.Combine(dir, ".git", "config");
                    if (File.Exists(cfg)) return cfg;
                    var parent = Directory.GetParent(dir);
                    if (parent == null) break;
                    dir = parent.FullName;
                }
            }
            catch { }
            return null;
        }

        public static string ExtractGitOwner(string remoteUrl)
        {
            if (string.IsNullOrEmpty(remoteUrl)) return "";
            string u = remoteUrl.Trim();
            int colon = u.IndexOf(':');
            if (u.StartsWith("git@", StringComparison.OrdinalIgnoreCase) && colon > 0 && colon + 1 < u.Length)
            {
                var parts = u.Substring(colon + 1).Split(new[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
                return parts.Length >= 2 ? parts[0] : "";
            }
            try
            {
                var uri = new Uri(u);
                var segs = uri.AbsolutePath.Split(new[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
                return segs.Length >= 2 ? segs[0] : "";
            }
            catch { return ""; }
        }
    }

    /// <summary>
    /// One-click post-compromise check for MIOU / Beretta infostealer and clipper.
    /// Never auto-deletes anything; supports dry-run quarantine preview.
    /// </summary>
    public class MiouIocChecker
    {
        public Func<string> GetLocalAppData = () => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        public Func<List<KeyValuePair<string, string>>> ReadHkcuClsidInproc = ReadHkcuClsidInprocReal;
        public Func<List<ProcessFinding>> GetProcesses = () => new List<ProcessFinding>();
        public Func<List<NetworkFinding>> GetNetwork = () => new List<NetworkFinding>();
        public Func<string> ReadDnsCache = ReadDnsCacheReal;

        public MiouIocReport RunCheck()
        {
            var r = new MiouIocReport();
            r.ChecksPerformed.Add(@"EdgeWebView drop path (%LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll)");
            r.ChecksPerformed.Add(@"HKCU\Software\Classes\CLSID\*\InprocServer32 COM hijack entries");
            r.ChecksPerformed.Add("Running rundll32.exe ordinal #3 and python.exe -> python.exe stdin child chains");
            r.ChecksPerformed.Add("Active connections and Windows DNS cache for MIOU IOC domains & IP");

            // 1. Check msedgeview.dll in EdgeWebView
            try
            {
                string localApp = GetLocalAppData != null ? GetLocalAppData() : "";
                if (!string.IsNullOrEmpty(localApp))
                {
                    string dropDir = Path.Combine(localApp, "Microsoft", "EdgeWebView");
                    string dropFile = Path.Combine(dropDir, "msedgeview.dll");
                    if (File.Exists(dropFile))
                    {
                        r.Findings.Add(new MiouIocFinding
                        {
                            Category = "File",
                            Severity = "CRITICAL",
                            Indicator = "msedgeview.dll (Beretta/clipper drop)",
                            TargetPath = dropFile,
                            Details = "Known MIOU/Beretta clipper DLL found in user-writable EdgeWebView folder.",
                            QuarantinableFile = true
                        });
                    }
                }
            }
            catch { }

            // 2. Check HKCU CLSID InprocServer32 COM hijack
            try
            {
                var entries = ReadHkcuClsidInproc != null ? ReadHkcuClsidInproc() : new List<KeyValuePair<string, string>>();
                foreach (var kv in entries)
                {
                    string dll = (kv.Value ?? "").Trim().Trim('"');
                    string low = dll.ToLowerInvariant();
                    bool isMiouDll = low.EndsWith(@"\msedgeview.dll") || low.Contains("msedgeview.dll");
                    bool isUserWritable = low.Contains(@"\appdata\") || (low.Contains(@"\users\") && !low.Contains(@"\program files"));
                    if (isMiouDll || isUserWritable)
                    {
                        r.Findings.Add(new MiouIocFinding
                        {
                            Category = "Registry",
                            Severity = isMiouDll ? "CRITICAL" : "HIGH",
                            Indicator = "HKCU COM InprocServer32 hijack",
                            TargetPath = kv.Key + " -> " + dll,
                            Details = isMiouDll
                                ? "HKCU COM hijack directly references msedgeview.dll (MIOU persistence)."
                                : "HKCU COM InprocServer32 points to a user-writable DLL (" + dll + ").",
                            QuarantinableFile = isMiouDll && File.Exists(dll)
                        });
                    }
                }
            }
            catch { }

            // 3. Running processes: rundll32 #3 and python -> python stdin
            try
            {
                var procs = GetProcesses != null ? GetProcesses() : new List<ProcessFinding>();
                foreach (var p in procs)
                {
                    if (p == null) continue;
                    string name = (p.Name ?? "").ToLowerInvariant();
                    string parent = (p.ParentName ?? "").ToLowerInvariant();
                    string cmd = (p.CommandLine ?? "").ToLowerInvariant();

                    if ((name == "rundll32.exe" || name == "rundll32") &&
                        (cmd.Contains("msedgeview.dll") || Regex.IsMatch(cmd, @",\s*#3\b")))
                    {
                        r.Findings.Add(new MiouIocFinding
                        {
                            Category = "Process",
                            Severity = "CRITICAL",
                            Indicator = "rundll32.exe ordinal #3 / msedgeview.dll",
                            TargetPath = "PID " + p.Pid + ": " + p.CommandLine,
                            Details = "Matches MIOU/Beretta clipper execution via rundll32 ordinal #3."
                        });
                    }

                    bool isPy = name == "python.exe" || name == "pythonw.exe" || name == "python";
                    bool parPy = parent == "python.exe" || parent == "pythonw.exe" || parent == "python";
                    if (isPy && parPy && (cmd.Trim().EndsWith(" -") || cmd.Contains(" -c ") || cmd.Contains("python.exe\" -") || cmd == "python.exe" || cmd == "python"))
                    {
                        r.Findings.Add(new MiouIocFinding
                        {
                            Category = "Process",
                            Severity = "HIGH",
                            Indicator = "python.exe spawning child python reading stdin",
                            TargetPath = "PID " + p.Pid + " (parent PID " + p.ParentPid + "): " + p.CommandLine,
                            Details = "Matches MIOU stage-2 loader piping decrypted code over stdin to a hidden child python.exe."
                        });
                    }
                }
            }
            catch { }

            // 4. Network connections & DNS cache for IOC domains / IP
            try
            {
                var nets = GetNetwork != null ? GetNetwork() : new List<NetworkFinding>();
                foreach (var n in nets)
                {
                    if (n == null) continue;
                    string rem = (n.RemoteAddress ?? "").Trim();
                    string host = (n.RemoteAddress ?? "").ToLowerInvariant();
                    if (MiouIndicators.IocIps.Contains(rem) || MiouIndicators.IocDomains.Any(d => host.Contains(d)))
                    {
                        r.Findings.Add(new MiouIocFinding
                        {
                            Category = "Network",
                            Severity = "CRITICAL",
                            Indicator = "Active connection to MIOU IOC",
                            TargetPath = (n.ProcessName ?? "") + " (PID " + n.Pid + ") -> " + rem + ":" + n.RemotePort,
                            Details = "Active connection matches known MIOU command-and-control infrastructure."
                        });
                    }
                }
            }
            catch { }

            try
            {
                string dns = ReadDnsCache != null ? (ReadDnsCache() ?? "") : "";
                string dnsLow = dns.ToLowerInvariant();
                foreach (var dom in MiouIndicators.IocDomains)
                {
                    if (dnsLow.Contains(dom))
                    {
                        r.Findings.Add(new MiouIocFinding
                        {
                            Category = "DnsCache",
                            Severity = "CRITICAL",
                            Indicator = "DNS cache hit: " + dom,
                            TargetPath = dom,
                            Details = "Windows DNS resolver cache contains a known MIOU infrastructure domain."
                        });
                    }
                }
                foreach (var ip in MiouIndicators.IocIps)
                {
                    if (dnsLow.Contains(ip))
                    {
                        r.Findings.Add(new MiouIocFinding
                        {
                            Category = "DnsCache",
                            Severity = "CRITICAL",
                            Indicator = "DNS cache hit: " + ip,
                            TargetPath = ip,
                            Details = "Windows DNS resolver cache references known MIOU IP " + ip + "."
                        });
                    }
                }
            }
            catch { }

            if (r.IsCompromisedSuspected)
            {
                r.Guidance =
                    "POSSIBLE COMPROMISE DETECTED (MIOU / Beretta):\r\n" +
                    "1. Treat this PC as compromised. Disconnect from the internet immediately.\r\n" +
                    "2. From a CLEAN, separate device: move cryptocurrency funds to new wallets (never reuse seed phrases from this PC).\r\n" +
                    "3. From a CLEAN device: rotate all passwords, API keys, and revoke active browser/cloud sessions.\r\n" +
                    "4. HashaGO never auto-deletes files. You can preview or run Quarantine below to preserve evidence safely, then plan a clean OS reinstall.";
            }
            else
            {
                r.Guidance = "No MIOU / Beretta indicators found on this machine across EdgeWebView drop path, HKCU COM keys, running processes, active connections, and DNS cache.";
            }

            return r;
        }

        public static string QuarantineFiles(MiouIocReport report, string quarantineDir, bool dryRun, AuditLog audit)
        {
            if (report == null) return "Nothing to quarantine.";
            var files = report.Findings
                .Where(f => f.QuarantinableFile && !string.IsNullOrEmpty(f.TargetPath) && File.Exists(f.TargetPath))
                .Select(f => f.TargetPath)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (files.Count == 0) return "No quarantinable files found.";
            var sb = new StringBuilder();
            if (dryRun)
            {
                sb.AppendLine("DRY RUN — no files were moved or deleted:");
                foreach (var f in files)
                    sb.AppendLine("  Would move: " + f + " -> " + Path.Combine(quarantineDir, Path.GetFileName(f) + ".quarantine"));
                return sb.ToString();
            }

            Directory.CreateDirectory(quarantineDir);
            foreach (var f in files)
            {
                string dest = Path.Combine(quarantineDir, DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "_" + Path.GetFileName(f) + ".quarantine");
                File.Move(f, dest);
                sb.AppendLine("Quarantined: " + f + " -> " + dest);
                if (audit != null)
                    audit.Append("mcp_gate", "MIOU_QUARANTINE", f, "Moved suspected MIOU file to quarantine: " + dest);
            }
            return sb.ToString();
        }

        private static List<KeyValuePair<string, string>> ReadHkcuClsidInprocReal()
        {
            var list = new List<KeyValuePair<string, string>>();
            try
            {
                using (var root = Registry.CurrentUser.OpenSubKey(@"SoftwareClassesCLSID", false))
                {
                    if (root == null) return list;
                    foreach (var clsid in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (var inproc = root.OpenSubKey(clsid + @"InprocServer32", false))
                            {
                                if (inproc == null) continue;
                                var val = inproc.GetValue("") as string;
                                if (!string.IsNullOrEmpty(val))
                                    list.Add(new KeyValuePair<string, string>(@"HKCUSoftwareClassesCLSID" + clsid + @"InprocServer32", val));
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return list;
        }

        private static string ReadDnsCacheReal()
        {
            try
            {
                var r = SafeProcess.Run("ipconfig.exe", "/displaydns", 4000);
                return r != null ? (r.StdOut ?? "") : "";
            }
            catch { return ""; }
        }
    }
}
