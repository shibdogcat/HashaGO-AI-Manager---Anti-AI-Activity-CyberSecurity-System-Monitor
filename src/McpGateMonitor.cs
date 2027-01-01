using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace HashaGoAiManager
{
    public class McpGateEngine : IDisposable
    {
        private readonly string _baseDir;
        private readonly string _storePath;
        private readonly string _trustedSourcesPath;
        private TrustedMcpSourcesConfig _trustedSources = new TrustedMcpSourcesConfig();
        private readonly AuditLog _audit;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 32 * 1024 * 1024, RecursionLimit = 100 };
        private readonly object _lock = new object();

        private Dictionary<string, McpGateDecision> _decisions = new Dictionary<string, McpGateDecision>(StringComparer.OrdinalIgnoreCase);
        private List<McpServerEntry> _entries = new List<McpServerEntry>();
        private readonly Dictionary<int, McpHeldProcess> _held = new Dictionary<int, McpHeldProcess>();
        private readonly Dictionary<int, string> _trackedTreePidToEntry = new Dictionary<int, string>();
        private readonly HashSet<string> _knownIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _blockedFwRules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private ManagementEventWatcher _wmiWatcher;
        private Timer _pollTimer;
        private readonly List<FileSystemWatcher> _cfgWatchers = new List<FileSystemWatcher>();
        private readonly HashSet<int> _seenPollPids = new HashSet<int>();
        private DateTime _lastConfigChangeUtc = DateTime.MinValue;
        private bool _disposed;

        public string Mode { get; set; }
        public bool EgressDenyPending { get; set; }
        public bool TotalLockdownActive { get; set; }
        public bool TerminateOnLockdown { get; set; }
        public string WatcherMode { get; private set; }
        public string StorePath { get { return _storePath; } }

        // Injectable delegates for 100% deterministic self-tests
        public Func<List<KeyValuePair<string, string>>> DiscoverConfigFiles;
        public Func<string, string> ResolveExecutable;
        public Func<string, string> ComputeFileSha256;
        public Func<int, bool> SuspendPid;
        public Func<int, bool> ResumePid;
        public Func<int, bool> TerminatePid;
        public Func<string, string, int, bool> IsUnsafeProcess;
        public Func<string, string, bool> ApplyFirewallOutBlock;
        public Func<string, bool> RemoveFirewallOutBlock;
        public Action<RuleAlert> EmitSiemAlert;
        public Action<McpGateActionResult> OnGateAction;
        public Action<McpServerEntry> OnNewServerDetected;
        public Action<string> OnConfigFileChanged;

        private static readonly HashSet<string> KnownMcpClients = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "claude", "claude.exe", "claude-desktop", "claude-desktop.exe",
            "cursor", "cursor.exe",
            "code", "code.exe", "code - insiders", "code - insiders.exe",
            "windsurf", "windsurf.exe",
            "kimi", "kimi.exe",
            "cline", "cline.exe",
            "gemini", "gemini.exe",
            "zed", "zed.exe",
            "trae", "trae.exe"
        };

        private static readonly HashSet<string> KnownLaunchers = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "node", "node.exe", "npx", "npx.cmd", "npx.exe",
            "uvx", "uvx.exe", "uv", "uv.exe",
            "python", "python.exe", "python3", "python3.exe", "pythonw", "pythonw.exe",
            "pipx", "pipx.exe",
            "docker", "docker.exe",
            "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"
        };

        private static readonly HashSet<string> SharedSystemBinariesNeverFwBlock = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "cmd.exe", "powershell.exe", "pwsh.exe", "explorer.exe", "svchost.exe", "rundll32.exe", "conhost.exe"
        };

        private static readonly HashSet<string> ProtectedCoreProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "hashago-ai-manager", "hashago-ai-manager.exe",
            "system", "idle", "registry", "smss", "smss.exe", "csrss", "csrss.exe",
            "wininit", "wininit.exe", "winlogon", "winlogon.exe", "services", "services.exe",
            "lsass", "lsass.exe", "svchost", "svchost.exe", "explorer", "explorer.exe",
            "dwm", "dwm.exe", "msmpeng", "msmpeng.exe", "nissrv", "nissrv.exe",
            "securityhealthservice", "securityhealthservice.exe", "smartscreen", "smartscreen.exe"
        };

        public McpGateEngine(string baseDir, AuditLog audit)
        {
            _baseDir = baseDir;
            _storePath = Path.Combine(baseDir, "mcp-gate.json");
            _trustedSourcesPath = Path.Combine(baseDir, "trusted-mcp-sources.json");
            _audit = audit;
            Mode = McpGateModes.AlertOnly;
            EgressDenyPending = true;
            WatcherMode = "Stopped";

            DiscoverConfigFiles = DiscoverConfigFilesReal;
            ResolveExecutable = ResolveExecutableReal;
            ComputeFileSha256 = ComputeFileSha256Real;
            SuspendPid = NativeProcessOps.SuspendProcess;
            ResumePid = NativeProcessOps.ResumeProcess;
            TerminatePid = TerminatePidReal;
            IsUnsafeProcess = IsUnsafeProcessReal;
            ApplyFirewallOutBlock = ApplyFirewallOutBlockReal;
            RemoveFirewallOutBlock = RemoveFirewallOutBlockReal;

            LoadDecisions();
            LoadTrustedSources();
        }

        public string TrustedSourcesPath { get { return _trustedSourcesPath; } }
        public TrustedMcpSourcesConfig TrustedSources { get { lock (_lock) return _trustedSources; } }

        public void LoadTrustedSources()
        {
            lock (_lock)
            {
                try
                {
                    if (File.Exists(_trustedSourcesPath))
                    {
                        var loaded = _json.Deserialize<TrustedMcpSourcesConfig>(File.ReadAllText(_trustedSourcesPath, Encoding.UTF8));
                        if (loaded != null) { _trustedSources = loaded; return; }
                    }
                    _trustedSources = new TrustedMcpSourcesConfig();
                    SaveTrustedSources();
                }
                catch { _trustedSources = new TrustedMcpSourcesConfig(); }
            }
        }

        public void SaveTrustedSources()
        {
            try
            {
                Directory.CreateDirectory(_baseDir);
                SafeFile.WriteAtomic(_trustedSourcesPath, new UTF8Encoding(false).GetBytes(_json.Serialize(_trustedSources)), null);
            }
            catch { }
        }

        public void MarkTrustedSource(McpServerEntry entry)
        {
            if (entry == null) return;
            lock (_lock)
            {
                if (!_trustedSources.UserTrustedIds.Contains(entry.Id, StringComparer.OrdinalIgnoreCase))
                    _trustedSources.UserTrustedIds.Add(entry.Id);
                SaveTrustedSources();
            }
            Approve(entry, false, "Marked as trusted source by user");
        }

        public List<McpServerEntry> GetEntries()
        {
            lock (_lock) return _entries.ToList();
        }

        public List<McpHeldProcess> GetHeldProcesses()
        {
            lock (_lock) return _held.Values.ToList();
        }

        public int PendingCount
        {
            get { lock (_lock) return _entries.Count(e => e.Status == McpApprovalStatus.Pending && !e.IsTrustedAndClean); }
        }

        public void LoadDecisions()
        {
            lock (_lock)
            {
                try
                {
                    if (!File.Exists(_storePath))
                    {
                        _decisions = new Dictionary<string, McpGateDecision>(StringComparer.OrdinalIgnoreCase);
                        return;
                    }
                    var loaded = _json.Deserialize<Dictionary<string, McpGateDecision>>(File.ReadAllText(_storePath, Encoding.UTF8));
                    _decisions = loaded != null
                        ? new Dictionary<string, McpGateDecision>(loaded, StringComparer.OrdinalIgnoreCase)
                        : new Dictionary<string, McpGateDecision>(StringComparer.OrdinalIgnoreCase);
                }
                catch
                {
                    _decisions = new Dictionary<string, McpGateDecision>(StringComparer.OrdinalIgnoreCase);
                }
            }
        }

        private void SaveDecisions()
        {
            try
            {
                Directory.CreateDirectory(_baseDir);
                string json = _json.Serialize(_decisions);
                SafeFile.WriteAtomic(_storePath, new UTF8Encoding(false).GetBytes(json), null);
            }
            catch { }
        }

        /// <summary>
        /// Scans all known MCP client configs, computes fingerprints, runs static pre-flight scan and provenance analysis,
        /// reconciles against saved approvals, and syncs outbound firewall egress-deny rules for unapproved / offline-only entries.
        /// </summary>
        public List<McpServerEntry> RefreshInventory(bool notifyNew)
        {
            var discovered = new List<McpServerEntry>();
            var configs = DiscoverConfigFiles != null ? DiscoverConfigFiles() : new List<KeyValuePair<string, string>>();

            foreach (var kv in configs)
            {
                string client = kv.Key;
                string cfgPath = kv.Value;
                if (string.IsNullOrEmpty(cfgPath) || !File.Exists(cfgPath)) continue;
                try
                {
                    string raw = File.ReadAllText(cfgPath, Encoding.UTF8);
                    var parsed = ParseConfigEntries(raw, client, cfgPath);
                    discovered.AddRange(parsed);
                }
                catch { }
            }

            var newlyAdded = new List<McpServerEntry>();
            lock (_lock)
            {
                bool hadBaseline = _knownIds.Count > 0;
                foreach (var entry in discovered)
                {
                    ReconcileDecision(entry);
                    if (_knownIds.Add(entry.Id) && hadBaseline && notifyNew && entry.Status == McpApprovalStatus.Pending && !entry.IsTrustedAndClean)
                    {
                        newlyAdded.Add(entry);
                    }
                }
                _entries = discovered;
            }

            SyncEgressFirewallRules(discovered);

            foreach (var n in newlyAdded)
            {
                LogAudit("MCP_NEW_SERVER", n.ServerName, "New MCP server discovered in " + n.ClientName + " (" + n.ConfigPath + "). Status: Pending.");
                EmitAlert("HG-MCP-003", 8, "New unapproved MCP server added: " + n.ServerName + " (" + n.ClientName + ")",
                    0, n.ServerName, n.ConfigPath,
                    "Command: " + n.Command + " " + n.ArgsDisplay + " | Pre-flight: " + n.PreFlight.TrafficLight,
                    "AML.T0081", "OWASP-MCP03");
                if (OnNewServerDetected != null)
                {
                    try { OnNewServerDetected(n); } catch { }
                }
            }

            return discovered;
        }

        private void ReconcileDecision(McpServerEntry entry)
        {
            McpGateDecision dec;
            if (!_decisions.TryGetValue(entry.Id, out dec) || dec == null)
            {
                entry.Status = McpApprovalStatus.Pending;
                entry.ChangedSinceApproval = false;
                if (entry.IsTrustedAndClean)
                {
                    entry.ChangeReason = "";
                    entry.UiReason = !string.IsNullOrEmpty(entry.Provenance.TrustReason) ? entry.Provenance.TrustReason : "Trusted source (info)";
                }
                else if (entry.HasCompromiseSignal)
                {
                    entry.ChangeReason = "Compromise signal detected — review required";
                    entry.UiReason = "Escalated: " + (entry.PreFlight.TrafficLight == McpTrafficLight.Red ? "RED pre-flight scan" : (entry.Provenance.IsLookalike ? entry.Provenance.TrustReason : "compromise signal"));
                }
                else
                {
                    entry.ChangeReason = "New MCP server (not yet reviewed)";
                    entry.UiReason = "Unknown source: internet blocked until approved";
                }
                return;
            }

            if (dec.Status == McpApprovalStatus.Blocked)
            {
                entry.Status = McpApprovalStatus.Blocked;
                entry.UiReason = "Blocked by user";
                entry.ChangeReason = "Blocked by user";
                return;
            }

            if (string.Equals(dec.Fingerprint, entry.Fingerprint, StringComparison.OrdinalIgnoreCase))
            {
                entry.Status = dec.Status == McpApprovalStatus.ApprovedOfflineOnly
                    ? McpApprovalStatus.ApprovedOfflineOnly
                    : McpApprovalStatus.Approved;
                entry.ChangedSinceApproval = false;
                entry.ChangeReason = "";
                entry.UiReason = entry.Status == McpApprovalStatus.ApprovedOfflineOnly
                    ? "Approved offline only (internet blocked)"
                    : (entry.IsTrustedAndClean && !string.IsNullOrEmpty(entry.Provenance.TrustReason) ? entry.Provenance.TrustReason : "Approved (fingerprint verified)");
                return;
            }

            // Fingerprint changed -> concrete compromise/tamper signal! Force back to Pending & escalate!
            entry.Status = McpApprovalStatus.Pending;
            entry.ChangedSinceApproval = true;
            var reasons = new List<string>();
            if (!string.Equals(dec.Command ?? "", entry.Command ?? "", StringComparison.Ordinal)) reasons.Add("command changed");
            if (!string.Equals(dec.ArgsSummary ?? "", entry.ArgsDisplay ?? "", StringComparison.Ordinal)) reasons.Add("args changed");
            if (!string.Equals(dec.ExeSha256 ?? "", entry.ExeSha256 ?? "", StringComparison.OrdinalIgnoreCase)) reasons.Add("binary SHA-256 changed");
            if (!string.Equals(dec.PackageName ?? "", entry.PackageName ?? "", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(dec.PackageVersion ?? "", entry.PackageVersion ?? "", StringComparison.OrdinalIgnoreCase)) reasons.Add("package/version changed");
            string envNow = string.Join(",", entry.EnvKeys.ToArray());
            if (!string.Equals(dec.EnvKeysSummary ?? "", envNow, StringComparison.OrdinalIgnoreCase)) reasons.Add("env keys changed");
            entry.ChangeReason = reasons.Count > 0 ? "Changed since approval: " + string.Join(", ", reasons.ToArray()) : "Fingerprint changed since approval";
            entry.UiReason = "Blocked: code/config changed since approval (" + (reasons.Count > 0 ? string.Join(", ", reasons.ToArray()) : "fingerprint mismatch") + ")";
            if (!entry.RiskFlags.Contains(entry.ChangeReason)) entry.RiskFlags.Add(entry.ChangeReason);
        }

        public void Approve(McpServerEntry entry, bool offlineOnly, string note)
        {
            if (entry == null) return;
            string status = offlineOnly ? McpApprovalStatus.ApprovedOfflineOnly : McpApprovalStatus.Approved;
            List<int> toResume = new List<int>();
            lock (_lock)
            {
                _decisions[entry.Id] = new McpGateDecision
                {
                    Status = status,
                    Fingerprint = entry.Fingerprint,
                    Command = entry.Command,
                    ArgsSummary = entry.ArgsDisplay,
                    EnvKeysSummary = string.Join(",", entry.EnvKeys.ToArray()),
                    ExeSha256 = entry.ExeSha256,
                    PackageName = entry.PackageName,
                    PackageVersion = entry.PackageVersion,
                    DecidedAtUtc = DateTime.UtcNow.ToString("o"),
                    Note = note ?? ""
                };
                entry.Status = status;
                entry.ChangeReason = "";
                SaveDecisions();

                foreach (var kv in _held.Where(k => string.Equals(k.Value.EntryId, entry.Id, StringComparison.OrdinalIgnoreCase)).ToList())
                {
                    toResume.Add(kv.Key);
                    _held.Remove(kv.Key);
                }
            }

            if (offlineOnly)
                ApplyEgressRuleForEntry(entry);
            else
                RemoveEgressRuleForEntry(entry);

            foreach (int pid in toResume)
            {
                try { if (ResumePid != null) ResumePid(pid); } catch { }
            }

            LogAudit(offlineOnly ? "MCP_APPROVE_OFFLINE" : "MCP_APPROVE", entry.ServerName,
                (offlineOnly ? "Approved offline-only (internet blocked)" : "Approved") + " for " + entry.ClientName + " (fp=" + ShortFp(entry.Fingerprint) + ")");
        }

        public void Block(McpServerEntry entry, string note)
        {
            if (entry == null) return;
            List<int> toKill = new List<int>();
            lock (_lock)
            {
                _decisions[entry.Id] = new McpGateDecision
                {
                    Status = McpApprovalStatus.Blocked,
                    Fingerprint = entry.Fingerprint,
                    Command = entry.Command,
                    ArgsSummary = entry.ArgsDisplay,
                    EnvKeysSummary = string.Join(",", entry.EnvKeys.ToArray()),
                    ExeSha256 = entry.ExeSha256,
                    PackageName = entry.PackageName,
                    PackageVersion = entry.PackageVersion,
                    DecidedAtUtc = DateTime.UtcNow.ToString("o"),
                    Note = note ?? ""
                };
                entry.Status = McpApprovalStatus.Blocked;
                entry.ChangeReason = "Blocked by user";
                SaveDecisions();

                foreach (var kv in _held.Where(k => string.Equals(k.Value.EntryId, entry.Id, StringComparison.OrdinalIgnoreCase)).ToList())
                {
                    toKill.Add(kv.Key);
                    _held.Remove(kv.Key);
                }
                foreach (var kv in _trackedTreePidToEntry.Where(k => string.Equals(k.Value, entry.Id, StringComparison.OrdinalIgnoreCase)).ToList())
                {
                    if (!toKill.Contains(kv.Key)) toKill.Add(kv.Key);
                }
            }

            ApplyEgressRuleForEntry(entry);

            foreach (int pid in toKill)
            {
                try { if (TerminatePid != null) TerminatePid(pid); } catch { }
            }

            LogAudit("MCP_BLOCK", entry.ServerName, "Blocked MCP server for " + entry.ClientName + " (terminated " + toKill.Count + " pid(s)).");
            EmitAlert("HG-MCP-002", 9, "MCP server blocked: " + entry.ServerName + " (" + entry.ClientName + ")",
                0, entry.ServerName, entry.ConfigPath, "User blocked server; terminated " + toKill.Count + " active process(es).",
                "AML.T0081", "OWASP-MCP03");
        }

        public int ApproveSafeOnes()
        {
            List<McpServerEntry> safePending;
            lock (_lock)
            {
                safePending = _entries.Where(e => e.Status == McpApprovalStatus.Pending && e.TrafficLight == McpTrafficLight.Green).ToList();
            }
            foreach (var e in safePending) Approve(e, false, "Batch approved (green pre-flight)");
            return safePending.Count;
        }

        public int ApproveAllCurrent(bool includeRed)
        {
            List<McpServerEntry> pending;
            lock (_lock)
            {
                pending = _entries.Where(e => e.Status == McpApprovalStatus.Pending && (includeRed || e.TrafficLight != McpTrafficLight.Red)).ToList();
            }
            foreach (var e in pending) Approve(e, false, "Batch approved current servers");
            return pending.Count;
        }

        public void ResumeHeldPid(int pid)
        {
            lock (_lock) _held.Remove(pid);
            try { if (ResumePid != null) ResumePid(pid); } catch { }
        }

        public void KillHeldPid(int pid)
        {
            lock (_lock) _held.Remove(pid);
            try { if (TerminatePid != null) TerminatePid(pid); } catch { }
        }

        /// <summary>
        /// Real-time process start handler (called by WMI Win32_ProcessStartTrace, fast polling, or self-tests).
        /// Tracks entire process trees spawned by MCP clients / pending servers.
        /// </summary>
        public McpGateActionResult HandleProcessStart(McpSpawnEvent ev)
        {
            var none = new McpGateActionResult { Action = "None", Pid = ev != null ? ev.Pid : 0 };
            if (ev == null || ev.Pid <= 4) return none;

            string procLow = NormalizeExe(ev.ProcessName);
            string parLow = NormalizeExe(ev.ParentName);
            string gpLow = NormalizeExe(ev.GrandParentName);
            string cmd = ev.CommandLine ?? "";
            string cmdLow = cmd.ToLowerInvariant();

            // 1. Self-protection & core OS/security safety FIRST
            if (IsNeverTouch(procLow, ev.ExePath, ev.Pid))
            {
                return new McpGateActionResult { Action = "SkippedSafe", Pid = ev.Pid, Reason = "Protected system, security, or HashaGO process." };
            }

            // Never suspend or terminate the MCP client GUI itself
            if (KnownMcpClients.Contains(procLow) && !KnownMcpClients.Contains(parLow))
            {
                return new McpGateActionResult { Action = "SkippedSafe", Pid = ev.Pid, Reason = "MCP client GUI process itself is never suspended." };
            }

            // 2. Check if parent is already inside a tracked MCP server tree (descendant process!)
            string trackedEntryId = null;
            lock (_lock)
            {
                if (_trackedTreePidToEntry.TryGetValue(ev.ParentPid, out trackedEntryId))
                    _trackedTreePidToEntry[ev.Pid] = trackedEntryId;
                else if (ev.GrandParentPid > 0 && _trackedTreePidToEntry.TryGetValue(ev.GrandParentPid, out trackedEntryId))
                    _trackedTreePidToEntry[ev.Pid] = trackedEntryId;
            }

            bool parentIsClient = KnownMcpClients.Contains(parLow) || (KnownLaunchers.Contains(parLow) && KnownMcpClients.Contains(gpLow));
            bool inMcpContext = parentIsClient || !string.IsNullOrEmpty(trackedEntryId);

            // 3. Runtime MIOU behavior checks inside MCP process tree (even for descendants!)
            if (inMcpContext)
            {
                bool isHiddenPyStdin = (procLow == "python" || procLow == "pythonw" || procLow == "python3") &&
                    (parLow == "python" || parLow == "pythonw" || parLow == "python3") &&
                    (cmdLow.Trim().EndsWith(" -") || cmdLow.Contains(" -c ") || cmdLow == "python" || cmdLow == "python.exe");
                bool isCurlResolve = (procLow == "curl") && cmdLow.Contains("--resolve");
                bool isRundllOrdinal3 = (procLow == "rundll32") && (cmdLow.Contains("msedgeview.dll") || cmdLow.Contains("#3"));

                if (isHiddenPyStdin || isCurlResolve || isRundllOrdinal3)
                {
                    string behReason = isHiddenPyStdin ? "Hidden child python.exe reading stdin inside MCP tree (MIOU stage-2 pattern)"
                        : (isCurlResolve ? "curl --resolve DNS-bypass loader inside MCP tree (MIOU fallback pattern)"
                        : "rundll32 ordinal #3 / msedgeview.dll inside MCP tree (MIOU/Beretta clipper)");
                    return EnforceRuntimeAction(ev, null, "HIGH_BEHAVIOR", behReason, "HG-MCP-006", "AML.T0081 / T1059", "OWASP-MCP03");
                }
            }

            if (!inMcpContext) return none;

            // 4. Match spawn against known MCP inventory entries
            McpServerEntry matched = FindMatchingEntry(ev, trackedEntryId);

            // If parent is an MCP client and no inventory entry matched, check if it looks like an unknown stdio MCP server
            if (matched == null && parentIsClient)
            {
                bool looksLikeMcp = KnownLaunchers.Contains(procLow) &&
                    (cmdLow.Contains("mcp") || cmdLow.Contains("modelcontextprotocol") || cmdLow.Contains("stdio") || cmdLow.Contains("fastmcp") || cmdLow.Contains("server-"));
                if (!looksLikeMcp) return none;
            }

            // 5. Total AI Lockdown overrides EVERYTHING — even Approved MCP servers!
            if (TotalLockdownActive)
            {
                return EnforceLockdownOnMcp(ev, matched);
            }

            // 5b. Trusted source with NO compromise signal runs normally without suspension or egress block (soft info only)
            if (matched != null && matched.IsTrustedAndClean)
            {
                return new McpGateActionResult
                {
                    Action = "Allowed",
                    Pid = ev.Pid,
                    EntryId = matched.Id,
                    ClientName = matched.ClientName,
                    ServerName = matched.ServerName,
                    Reason = !string.IsNullOrEmpty(matched.UiReason) ? matched.UiReason : "Trusted source (info)"
                };
            }

            // 6. Track process tree for non-fully-approved servers (Pending, Blocked, ApprovedOfflineOnly, or Unknown)
            if (matched == null || matched.Status != McpApprovalStatus.Approved || matched.HasCompromiseSignal)
            {
                string trackKey = matched != null ? matched.Id : ("unknown:" + parLow + ":" + procLow);
                lock (_lock) _trackedTreePidToEntry[ev.Pid] = trackKey;
            }

            if (matched != null && matched.Status == McpApprovalStatus.Approved && !matched.HasCompromiseSignal)
            {
                return new McpGateActionResult
                {
                    Action = "Allowed",
                    Pid = ev.Pid,
                    EntryId = matched.Id,
                    ClientName = matched.ClientName,
                    ServerName = matched.ServerName,
                    Reason = "Approved MCP server matching pinned fingerprint."
                };
            }

            if (matched != null && matched.Status == McpApprovalStatus.ApprovedOfflineOnly)
            {
                // Allowed to run, tracked for runtime egress blocking
                return new McpGateActionResult
                {
                    Action = "Allowed",
                    Pid = ev.Pid,
                    EntryId = matched.Id,
                    ClientName = matched.ClientName,
                    ServerName = matched.ServerName,
                    Reason = "Approved offline-only (internet egress blocked)."
                };
            }

            if (matched != null && matched.Status == McpApprovalStatus.Blocked)
            {
                return EnforceRuntimeAction(ev, matched, McpApprovalStatus.Blocked,
                    "Blocked MCP server attempted to start (" + matched.ServerName + ").",
                    "HG-MCP-002", "AML.T0081", "OWASP-MCP03");
            }

            // Pending or Unknown stdio server
            string srvLabel = matched != null ? matched.ServerName : ("unknown stdio server (" + ev.ProcessName + ")");
            string cliLabel = matched != null ? matched.ClientName : ev.ParentName;
            string reason = matched != null
                ? "Unapproved MCP server '" + matched.ServerName + "' started by " + matched.ClientName + (string.IsNullOrEmpty(matched.ChangeReason) ? "" : " (" + matched.ChangeReason + ")")
                : "Unknown stdio MCP server '" + ev.ProcessName + "' spawned by " + cliLabel;
            return EnforceRuntimeAction(ev, matched, McpApprovalStatus.Pending, reason, "HG-MCP-001", "AML.T0051 / AML.T0081", "OWASP-MCP03");
        }

        /// <summary>
        /// Runtime egress enforcement: if any process in a Pending, Blocked, or ApprovedOfflineOnly MCP process tree
        /// opens a non-loopback outbound connection (including hard-coded IP fallback bypassing DNS), suspend or terminate the tree.
        /// </summary>
        public List<McpGateActionResult> InspectActiveConnections(IEnumerable<McpActiveConnection> connections)
        {
            var results = new List<McpGateActionResult>();
            if (connections == null) return results;

            foreach (var c in connections)
            {
                if (c == null || c.Pid <= 4) continue;
                if (IsLoopbackAddress(c.RemoteAddress)) continue;

                string entryId;
                lock (_lock)
                {
                    if (!_trackedTreePidToEntry.TryGetValue(c.Pid, out entryId)) continue;
                }

                McpServerEntry entry = null;
                lock (_lock) entry = _entries.FirstOrDefault(e => string.Equals(e.Id, entryId, StringComparison.OrdinalIgnoreCase));
                if (entry != null && ((entry.Status == McpApprovalStatus.Approved && !entry.HasCompromiseSignal) || entry.IsTrustedAndClean)) continue;

                // Collect entire tracked tree for this entry
                List<int> treePids;
                lock (_lock)
                {
                    treePids = _trackedTreePidToEntry
                        .Where(kv => string.Equals(kv.Value, entryId, StringComparison.OrdinalIgnoreCase))
                        .Select(kv => kv.Key)
                        .Distinct()
                        .ToList();
                }

                string mode = McpGateModes.Normalize(Mode);
                string action = "Alerted";
                bool shouldEnforce = EgressDenyPending || mode != McpGateModes.AlertOnly ||
                    (entry != null && (entry.Status == McpApprovalStatus.ApprovedOfflineOnly || entry.Status == McpApprovalStatus.Blocked));

                if (shouldEnforce)
                {
                    if (mode == McpGateModes.BlockUnknown || (entry != null && entry.Status == McpApprovalStatus.Blocked))
                    {
                        foreach (int pid in treePids)
                        {
                            try { if (TerminatePid != null) TerminatePid(pid); } catch { }
                        }
                        action = "Terminated";
                    }
                    else
                    {
                        foreach (int pid in treePids)
                        {
                            try { if (SuspendPid != null) SuspendPid(pid); } catch { }
                        }
                        action = "Suspended";
                    }
                }

                string srv = entry != null ? entry.ServerName : entryId;
                string reason = "Unapproved/offline-only MCP server '" + srv + "' (PID " + c.Pid + ") attempted outbound connection to " + c.RemoteAddress + ":" + c.RemotePort + " — process tree " + action.ToLowerInvariant() + ".";
                var res = new McpGateActionResult
                {
                    Action = action,
                    EntryId = entryId,
                    ClientName = entry != null ? entry.ClientName : "MCP",
                    ServerName = srv,
                    Pid = c.Pid,
                    Reason = reason,
                    RuleId = "HG-MCP-007",
                    MitreAtlas = "AML.T0081 / T1071",
                    OwaspTag = "OWASP-MCP03"
                };
                results.Add(res);
                LogAudit("MCP_EGRESS_BLOCKED", srv, reason);
                EmitAlert("HG-MCP-007", 11, "Blocked outbound connection from unapproved/offline MCP server: " + srv,
                    c.Pid, srv, c.RemoteAddress + ":" + c.RemotePort, reason, "AML.T0081", "OWASP-MCP03");
                if (OnGateAction != null) { try { OnGateAction(res); } catch { } }
            }
            return results;
        }

        private McpGateActionResult EnforceLockdownOnMcp(McpSpawnEvent ev, McpServerEntry matched)
        {
            string srv = matched != null ? matched.ServerName : ev.ProcessName;
            string action;
            if (TerminateOnLockdown)
            {
                try { if (TerminatePid != null) TerminatePid(ev.Pid); } catch { }
                action = "Terminated";
            }
            else
            {
                try { if (SuspendPid != null) SuspendPid(ev.Pid); } catch { }
                action = "Suspended";
            }
            var res = new McpGateActionResult
            {
                Action = action,
                EntryId = matched != null ? matched.Id : "",
                ClientName = matched != null ? matched.ClientName : ev.ParentName,
                ServerName = srv,
                Pid = ev.Pid,
                Reason = "Total AI Lockdown active — MCP server '" + srv + "' " + action.ToLowerInvariant() + ".",
                RuleId = "HG-MCP-005",
                MitreAtlas = "AML.T0081",
                OwaspTag = "OWASP-MCP03"
            };
            LogAudit("MCP_LOCKDOWN", srv, res.Reason);
            EmitAlert("HG-MCP-005", 10, "Total AI Lockdown blocked MCP server: " + srv, ev.Pid, ev.ProcessName, ev.ExePath, res.Reason, "AML.T0081", "OWASP-MCP03");
            if (OnGateAction != null) { try { OnGateAction(res); } catch { } }
            return res;
        }

        private McpGateActionResult EnforceRuntimeAction(McpSpawnEvent ev, McpServerEntry matched, string stateKind, string reason, string ruleId, string mitre, string owasp)
        {
            string mode = McpGateModes.Normalize(Mode);
            string action = "Alerted";

            if (mode == McpGateModes.BlockUnknown || (stateKind == McpApprovalStatus.Blocked && mode != McpGateModes.AlertOnly))
            {
                try { if (SuspendPid != null) SuspendPid(ev.Pid); } catch { }
                try { if (TerminatePid != null) TerminatePid(ev.Pid); } catch { }
                action = "Terminated";
            }
            else if (mode == McpGateModes.SuspendUntilApproved)
            {
                bool ok = false;
                try { ok = SuspendPid != null && SuspendPid(ev.Pid); } catch { }
                action = ok ? "Suspended" : "Alerted";
                if (ok)
                {
                    lock (_lock)
                    {
                        _held[ev.Pid] = new McpHeldProcess
                        {
                            Pid = ev.Pid,
                            ProcessName = ev.ProcessName ?? "",
                            ExePath = ev.ExePath ?? "",
                            CommandLine = ev.CommandLine ?? "",
                            EntryId = matched != null ? matched.Id : "",
                            ClientName = matched != null ? matched.ClientName : (ev.ParentName ?? ""),
                            ServerName = matched != null ? matched.ServerName : (ev.ProcessName ?? ""),
                            Reason = reason,
                            HeldAtUtc = DateTime.UtcNow
                        };
                    }
                }
            }

            var res = new McpGateActionResult
            {
                Action = action,
                EntryId = matched != null ? matched.Id : "",
                ClientName = matched != null ? matched.ClientName : (ev.ParentName ?? ""),
                ServerName = matched != null ? matched.ServerName : (ev.ProcessName ?? ""),
                Pid = ev.Pid,
                Reason = reason,
                RuleId = ruleId,
                MitreAtlas = mitre,
                OwaspTag = owasp
            };
            LogAudit("MCP_GATE_" + action.ToUpperInvariant(), res.ServerName, reason + " (PID " + ev.Pid + ", mode=" + mode + ")");
            EmitAlert(ruleId, action == "Terminated" ? 11 : (action == "Suspended" ? 10 : 8),
                "MCP Gate [" + action + "]: " + res.ServerName, ev.Pid, ev.ProcessName ?? "", ev.ExePath ?? "", reason, mitre, owasp);
            if (OnGateAction != null) { try { OnGateAction(res); } catch { } }
            return res;
        }

        private McpServerEntry FindMatchingEntry(McpSpawnEvent ev, string trackedEntryId)
        {
            lock (_lock)
            {
                if (!string.IsNullOrEmpty(trackedEntryId))
                {
                    var byTrack = _entries.FirstOrDefault(e => string.Equals(e.Id, trackedEntryId, StringComparison.OrdinalIgnoreCase));
                    if (byTrack != null) return byTrack;
                }
                string cmdLow = (ev.CommandLine ?? "").ToLowerInvariant();
                string exeLow = (ev.ExePath ?? "").ToLowerInvariant();
                string procLow = NormalizeExe(ev.ProcessName);

                foreach (var e in _entries)
                {
                    if (e.Transport != "stdio") continue;
                    if (!string.IsNullOrEmpty(e.ScriptPath) && cmdLow.Contains(e.ScriptPath.ToLowerInvariant())) return e;
                    if (!string.IsNullOrEmpty(e.PackageName) && cmdLow.Contains(e.PackageName.ToLowerInvariant())) return e;
                    if (!string.IsNullOrEmpty(e.ResolvedExePath) && !string.IsNullOrEmpty(exeLow) &&
                        string.Equals(e.ResolvedExePath, ev.ExePath, StringComparison.OrdinalIgnoreCase) &&
                        (string.IsNullOrEmpty(e.ArgsDisplay) || cmdLow.Contains(e.ArgsDisplay.ToLowerInvariant())))
                        return e;
                    string entryCmdExe = NormalizeExe(McpAuditor.SafeExeName(e.Command));
                    if (entryCmdExe == procLow && e.Args != null && e.Args.Count > 0 &&
                        e.Args.Any(a => a.Length >= 4 && cmdLow.Contains(a.ToLowerInvariant())))
                        return e;
                }
            }
            return null;
        }

        private void SyncEgressFirewallRules(List<McpServerEntry> entries)
        {
            foreach (var e in entries)
            {
                bool shouldBlock = EgressDenyPending && !e.IsTrustedAndClean &&
                    (e.Status == McpApprovalStatus.Pending || e.Status == McpApprovalStatus.Blocked || e.Status == McpApprovalStatus.ApprovedOfflineOnly || e.HasCompromiseSignal);
                if (shouldBlock) ApplyEgressRuleForEntry(e);
                else RemoveEgressRuleForEntry(e);
            }
        }

        private string SelectFirewallTargetPath(McpServerEntry e)
        {
            if (e == null) return null;
            // Prefer a repo-local / venv interpreter over a shared global python.exe/node.exe
            if (!string.IsNullOrEmpty(e.LocalVenvExePath) && File.Exists(e.LocalVenvExePath))
                return e.LocalVenvExePath;
            if (string.IsNullOrEmpty(e.ResolvedExePath)) return null;
            string leaf = Path.GetFileName(e.ResolvedExePath).ToLowerInvariant();
            if (SharedSystemBinariesNeverFwBlock.Contains(leaf)) return null;
            string lowPath = e.ResolvedExePath.ToLowerInvariant();
            if (lowPath.Contains(@"windowssystem32") || lowPath.Contains(@"windowssyswow64")) return null;
            // Avoid blocking a globally shared python.exe or node.exe in Program Files / AppDataProgramsPython if not venv-isolated;
            // those are covered by runtime process-tree outbound connection enforcement instead.
            bool isSharedGlobalRuntime = (leaf == "python.exe" || leaf == "python3.exe" || leaf == "node.exe") &&
                !lowPath.Contains(@".venv") && !lowPath.Contains(@"env") && !lowPath.Contains(@"
ode_modules");
            if (isSharedGlobalRuntime) return null;
            return e.ResolvedExePath;
        }

        private static string FirewallRuleName(McpServerEntry e)
        {
            string h = McpAuditor.ComputeStringSha256(e.Id ?? e.ServerName ?? "mcp").Substring(0, 12);
            return "HashaGO-MCP-Egress-" + h;
        }

        private void ApplyEgressRuleForEntry(McpServerEntry e)
        {
            string target = SelectFirewallTargetPath(e);
            if (string.IsNullOrEmpty(target)) { e.FirewallBlocked = false; return; }
            string rule = FirewallRuleName(e);
            try
            {
                bool ok = ApplyFirewallOutBlock != null && ApplyFirewallOutBlock(rule, target);
                e.FirewallBlocked = ok;
                if (ok) lock (_lock) _blockedFwRules.Add(rule);
            }
            catch { e.FirewallBlocked = false; }
        }

        private void RemoveEgressRuleForEntry(McpServerEntry e)
        {
            string rule = FirewallRuleName(e);
            bool hadRule;
            lock (_lock) hadRule = _blockedFwRules.Remove(rule);
            e.FirewallBlocked = false;
            if (!hadRule) return;
            try { if (RemoveFirewallOutBlock != null) RemoveFirewallOutBlock(rule); } catch { }
        }

        public void StartWatchers()
        {
            StartConfigWatchers();
            StartProcessWatcher();
        }

        private void StartProcessWatcher()
        {
            try
            {
                var query = new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace");
                _wmiWatcher = new ManagementEventWatcher(query);
                _wmiWatcher.EventArrived += OnWmiProcessStarted;
                _wmiWatcher.Start();
                WatcherMode = "WMI Win32_ProcessStartTrace";
            }
            catch
            {
                try { if (_wmiWatcher != null) _wmiWatcher.Dispose(); } catch { }
                _wmiWatcher = null;
                WatcherMode = "Fast polling (250 ms fallback)";
                _pollTimer = new Timer(_ => PollNewProcessesSafe(), null, 500, 250);
            }
        }

        private void OnWmiProcessStarted(object sender, EventArrivedEventArgs e)
        {
            try
            {
                int pid = Convert.ToInt32(e.NewEvent.Properties["ProcessID"].Value);
                int ppid = Convert.ToInt32(e.NewEvent.Properties["ParentProcessID"].Value);
                string name = Convert.ToString(e.NewEvent.Properties["ProcessName"].Value ?? "");
                var ev = BuildSpawnEvent(pid, ppid, name);
                if (ev != null) HandleProcessStart(ev);
            }
            catch { }
        }

        private void PollNewProcessesSafe()
        {
            if (_disposed) return;
            try
            {
                var procs = Process.GetProcesses();
                var current = new HashSet<int>();
                foreach (var p in procs)
                {
                    try
                    {
                        int pid = p.Id;
                        current.Add(pid);
                        if (_seenPollPids.Add(pid))
                        {
                            string name = p.ProcessName;
                            string low = NormalizeExe(name);
                            if (KnownLaunchers.Contains(low) || low.Contains("mcp") || low == "curl" || low == "rundll32")
                            {
                                var ev = BuildSpawnEvent(pid, 0, name);
                                if (ev != null) HandleProcessStart(ev);
                            }
                        }
                    }
                    catch { }
                    finally { try { p.Dispose(); } catch { } }
                }
                _seenPollPids.RemoveWhere(id => !current.Contains(id));
            }
            catch { }
        }

        private static McpSpawnEvent BuildSpawnEvent(int pid, int knownParentPid, string name)
        {
            try
            {
                string cmd = "", exe = "";
                int ppid = knownParentPid;
                using (var s = new ManagementObjectSearcher("SELECT ExecutablePath, CommandLine, ParentProcessId FROM Win32_Process WHERE ProcessId = " + pid))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        exe = o["ExecutablePath"] as string ?? "";
                        cmd = o["CommandLine"] as string ?? "";
                        if (ppid <= 0 && o["ParentProcessId"] != null) ppid = Convert.ToInt32(o["ParentProcessId"]);
                    }
                }
                string parName = "";
                if (ppid > 0)
                {
                    try { using (var pp = Process.GetProcessById(ppid)) parName = pp.ProcessName; } catch { }
                }
                return new McpSpawnEvent
                {
                    Pid = pid,
                    ParentPid = ppid,
                    ProcessName = name,
                    ExePath = exe,
                    CommandLine = cmd,
                    ParentName = parName
                };
            }
            catch { return null; }
        }

        private void StartConfigWatchers()
        {
            var configs = DiscoverConfigFiles != null ? DiscoverConfigFiles() : new List<KeyValuePair<string, string>>();
            var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in configs)
            {
                if (string.IsNullOrEmpty(kv.Value)) continue;
                string dir = Path.GetDirectoryName(kv.Value);
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir)) dirs.Add(dir);
            }
            foreach (var d in dirs)
            {
                try
                {
                    var w = new FileSystemWatcher(d, "*.json")
                    {
                        NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.CreationTime,
                        IncludeSubdirectories = false,
                        EnableRaisingEvents = true
                    };
                    w.Changed += (s, e) => NotifyConfigChanged(e.FullPath);
                    w.Created += (s, e) => NotifyConfigChanged(e.FullPath);
                    w.Renamed += (s, e) => NotifyConfigChanged(e.FullPath);
                    _cfgWatchers.Add(w);
                }
                catch { }
            }
        }

        public void NotifyConfigChanged(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            var now = DateTime.UtcNow;
            if ((now - _lastConfigChangeUtc).TotalMilliseconds < 300) return;
            _lastConfigChangeUtc = now;

            RefreshInventory(true);
            LogAudit("MCP_CONFIG_CHANGED", Path.GetFileName(path), "MCP config modified: " + path);
            EmitAlert("HG-MCP-003", 8, "MCP configuration file modified", 0, Path.GetFileName(path), path,
                "Config changed on disk; new or altered MCP servers are marked Pending until reviewed.", "AML.T0081", "OWASP-MCP03");
            if (OnConfigFileChanged != null) { try { OnConfigFileChanged(path); } catch { } }
        }

        public List<McpServerEntry> ParseConfigEntries(string rawJson, string clientName, string configPath)
        {
            var list = new List<McpServerEntry>();
            if (string.IsNullOrEmpty(rawJson)) return list;
            Dictionary<string, object> root = null;
            try { root = _json.DeserializeObject(rawJson) as Dictionary<string, object>; } catch { return list; }
            if (root == null) return list;

            var serverMaps = new List<Dictionary<string, object>>();
            object o1;
            if (root.TryGetValue("mcpServers", out o1) && o1 is Dictionary<string, object>)
                serverMaps.Add((Dictionary<string, object>)o1);
            object o2;
            if (root.TryGetValue("servers", out o2) && o2 is Dictionary<string, object>)
                serverMaps.Add((Dictionary<string, object>)o2);
            // VS Code settings.json nests under mcp.servers
            object oMcp;
            if (root.TryGetValue("mcp", out oMcp) && oMcp is Dictionary<string, object>)
            {
                object oSub;
                if (((Dictionary<string, object>)oMcp).TryGetValue("servers", out oSub) && oSub is Dictionary<string, object>)
                    serverMaps.Add((Dictionary<string, object>)oSub);
            }

            foreach (var map in serverMaps)
            {
                foreach (var kv in map)
                {
                    var cfg = kv.Value as Dictionary<string, object>;
                    if (cfg == null) continue;
                    var entry = BuildEntry(clientName, configPath, kv.Key, cfg);
                    list.Add(entry);
                }
            }
            return list;
        }

        private McpServerEntry BuildEntry(string clientName, string configPath, string serverName, Dictionary<string, object> cfg)
        {
            string cmd = cfg.ContainsKey("command") ? Convert.ToString(cfg["command"] ?? "") : "";
            string url = cfg.ContainsKey("url") ? Convert.ToString(cfg["url"] ?? "") : (cfg.ContainsKey("serverUrl") ? Convert.ToString(cfg["serverUrl"] ?? "") : "");
            var args = new List<string>();
            if (cfg.ContainsKey("args") && cfg["args"] is object[])
            {
                foreach (var a in (object[])cfg["args"]) args.Add(Convert.ToString(a ?? ""));
            }
            else if (cfg.ContainsKey("args") && cfg["args"] is System.Collections.ArrayList)
            {
                foreach (var a in (System.Collections.ArrayList)cfg["args"]) args.Add(Convert.ToString(a ?? ""));
            }

            // Env keys ONLY — NEVER store or log env values!
            var envKeys = new List<string>();
            if (cfg.ContainsKey("env") && cfg["env"] is Dictionary<string, object>)
            {
                foreach (var k in ((Dictionary<string, object>)cfg["env"]).Keys)
                    envKeys.Add(k);
                envKeys.Sort(StringComparer.OrdinalIgnoreCase);
            }

            string transport = (!string.IsNullOrEmpty(url) && string.IsNullOrEmpty(cmd)) ? "remote" : "stdio";
            string resolvedExe = (transport == "stdio" && !string.IsNullOrEmpty(cmd) && ResolveExecutable != null) ? (ResolveExecutable(cmd) ?? "") : "";
            string exeSha = (!string.IsNullOrEmpty(resolvedExe) && ComputeFileSha256 != null) ? (ComputeFileSha256(resolvedExe) ?? "") : "";

            string scriptPath = ExtractLocalScriptPath(args, configPath);
            string localVenvExe = FindLocalVenvInterpreter(resolvedExe, scriptPath);

            var entry = new McpServerEntry
            {
                Id = (clientName ?? "MCP") + "|" + (configPath ?? "").ToLowerInvariant() + "|" + (serverName ?? ""),
                ClientName = clientName ?? "MCP",
                ConfigPath = configPath ?? "",
                ServerName = serverName ?? "",
                Transport = transport,
                Command = transport == "remote" ? url : cmd,
                Args = args,
                EnvKeys = envKeys,
                ResolvedExePath = resolvedExe,
                ExeSha256 = exeSha,
                LocalVenvExePath = localVenvExe ?? "",
                ScriptPath = scriptPath ?? ""
            };

            ParsePackageInfo(entry);

            // Compute deterministic fingerprint (env KEYS only, never values)
            string canonical = string.Join("|", new[]
            {
                entry.ClientName,
                entry.ServerName,
                entry.Transport,
                entry.Command ?? "",
                string.Join(" ", entry.Args.ToArray()),
                string.Join(",", entry.EnvKeys.ToArray()),
                (entry.ResolvedExePath ?? "").ToLowerInvariant(),
                (entry.ExeSha256 ?? "").ToLowerInvariant(),
                entry.PackageManager ?? "",
                entry.PackageName ?? "",
                entry.PackageVersion ?? ""
            });
            entry.Fingerprint = McpAuditor.ComputeStringSha256(canonical);

            // Run static pre-flight scan and provenance analysis (never executes anything)
            entry.PreFlight = McpPreFlightScanner.ScanEntry(entry.ScriptPath, (entry.Command ?? "") + " " + entry.ArgsDisplay);
            TrustedMcpSourcesConfig tcfg;
            lock (_lock) tcfg = _trustedSources;
            entry.Provenance = McpProvenanceAnalyzer.Analyze(entry, tcfg);

            if (entry.IsUnpinnedPackage && !string.IsNullOrEmpty(entry.InstallScriptRiskReason))
                entry.RiskFlags.Add(entry.InstallScriptRiskReason);
            foreach (var f in entry.PreFlight.Findings)
                entry.RiskFlags.Add("[" + f.Severity + "] " + f.Reason);

            return entry;
        }

        public static void ParsePackageInfo(McpServerEntry entry)
        {
            if (entry == null || entry.Transport != "stdio") return;
            string leaf = NormalizeExe(McpAuditor.SafeExeName(entry.Command));
            if (leaf != "npx" && leaf != "uvx" && leaf != "pipx" && leaf != "docker") return;

            entry.PackageManager = leaf;
            string pkgSpec = "";
            if (leaf == "docker")
            {
                bool seenRun = false;
                for (int i = 0; i < entry.Args.Count; i++)
                {
                    string a = entry.Args[i];
                    if (a == "run") { seenRun = true; continue; }
                    if (!seenRun) continue;
                    if (a == "-e" || a == "-v" || a == "-p" || a == "--env" || a == "--volume" || a == "--name" || a == "--network") { i++; continue; }
                    if (a.StartsWith("-")) continue;
                    pkgSpec = a;
                    break;
                }
                if (!string.IsNullOrEmpty(pkgSpec))
                {
                    if (pkgSpec.Contains("@sha256:"))
                    {
                        int at = pkgSpec.IndexOf("@sha256:", StringComparison.OrdinalIgnoreCase);
                        entry.PackageName = pkgSpec.Substring(0, at);
                        entry.PackageVersion = pkgSpec.Substring(at + 1);
                        entry.IsUnpinnedPackage = false;
                    }
                    else
                    {
                        int colon = pkgSpec.LastIndexOf(':');
                        int slash = pkgSpec.LastIndexOf('/');
                        if (colon > slash)
                        {
                            entry.PackageName = pkgSpec.Substring(0, colon);
                            entry.PackageVersion = pkgSpec.Substring(colon + 1);
                        }
                        else
                        {
                            entry.PackageName = pkgSpec;
                            entry.PackageVersion = "";
                        }
                        entry.IsUnpinnedPackage = string.IsNullOrEmpty(entry.PackageVersion) ||
                            string.Equals(entry.PackageVersion, "latest", StringComparison.OrdinalIgnoreCase);
                    }
                }
            }
            else
            {
                for (int i = 0; i < entry.Args.Count; i++)
                {
                    string a = entry.Args[i];
                    if (a == "-p" || a == "--package" || a == "--from") { if (i + 1 < entry.Args.Count) { pkgSpec = entry.Args[i + 1]; break; } }
                    if (a.StartsWith("-")) continue;
                    pkgSpec = a;
                    break;
                }
                if (!string.IsNullOrEmpty(pkgSpec))
                {
                    if (leaf == "uvx" || leaf == "pipx")
                    {
                        int eq = pkgSpec.IndexOf("==", StringComparison.Ordinal);
                        if (eq > 0)
                        {
                            entry.PackageName = pkgSpec.Substring(0, eq);
                            entry.PackageVersion = pkgSpec.Substring(eq + 2);
                            entry.IsUnpinnedPackage = string.IsNullOrEmpty(entry.PackageVersion);
                        }
                        else
                        {
                            int at = pkgSpec.LastIndexOf('@');
                            if (at > 0)
                            {
                                entry.PackageName = pkgSpec.Substring(0, at);
                                entry.PackageVersion = pkgSpec.Substring(at + 1);
                                entry.IsUnpinnedPackage = string.IsNullOrEmpty(entry.PackageVersion) ||
                                    string.Equals(entry.PackageVersion, "latest", StringComparison.OrdinalIgnoreCase);
                            }
                            else
                            {
                                entry.PackageName = pkgSpec;
                                entry.PackageVersion = "";
                                entry.IsUnpinnedPackage = true;
                            }
                        }
                    }
                    else
                    {
                        int searchFrom = pkgSpec.StartsWith("@") ? Math.Max(1, pkgSpec.IndexOf('/')) : 0;
                        int at = pkgSpec.IndexOf('@', searchFrom);
                        if (at > 0)
                        {
                            entry.PackageName = pkgSpec.Substring(0, at);
                            entry.PackageVersion = pkgSpec.Substring(at + 1);
                            string vLow = entry.PackageVersion.ToLowerInvariant();
                            entry.IsUnpinnedPackage = string.IsNullOrEmpty(vLow) || vLow == "latest" || vLow == "next" || vLow == "canary" || vLow == "*";
                        }
                        else
                        {
                            entry.PackageName = pkgSpec;
                            entry.PackageVersion = "";
                            entry.IsUnpinnedPackage = true;
                        }
                    }
                }
            }

            if (entry.IsUnpinnedPackage)
            {
                entry.InstallScriptRiskReason = "Unpinned " + leaf + " package '" + entry.PackageName + "'" +
                    (string.IsNullOrEmpty(entry.PackageVersion) ? " (no version pinned)" : " (@" + entry.PackageVersion + ")") +
                    " — upstream install scripts or code can change without the config file changing.";
            }
        }

        private static string ExtractLocalScriptPath(List<string> args, string configPath)
        {
            if (args == null) return "";
            string cfgDir = !string.IsNullOrEmpty(configPath) ? Path.GetDirectoryName(configPath) : "";
            foreach (var a in args)
            {
                if (string.IsNullOrEmpty(a) || a.StartsWith("-")) continue;
                string low = a.ToLowerInvariant();
                if (low.EndsWith(".py") || low.EndsWith(".js") || low.EndsWith(".mjs") || low.EndsWith(".cjs") || low.EndsWith(".ts"))
                {
                    if (File.Exists(a)) return Path.GetFullPath(a);
                    if (!string.IsNullOrEmpty(cfgDir))
                    {
                        try
                        {
                            string rel = Path.Combine(cfgDir, a);
                            if (File.Exists(rel)) return Path.GetFullPath(rel);
                        }
                        catch { }
                    }
                }
            }
            return "";
        }

        private static string FindLocalVenvInterpreter(string resolvedExe, string scriptPath)
        {
            if (!string.IsNullOrEmpty(resolvedExe))
            {
                string low = resolvedExe.ToLowerInvariant();
                if (low.Contains(@"\.venv\") || low.Contains(@"\venv\") || low.Contains(@"\node_modules\"))
                    return resolvedExe;
            }
            if (!string.IsNullOrEmpty(scriptPath))
            {
                try
                {
                    string dir = Path.GetDirectoryName(scriptPath);
                    for (int i = 0; i < 3 && !string.IsNullOrEmpty(dir); i++)
                    {
                        string v1 = Path.Combine(dir, ".venv", "Scripts", "python.exe");
                        if (File.Exists(v1)) return v1;
                        string v2 = Path.Combine(dir, "venv", "Scripts", "python.exe");
                        if (File.Exists(v2)) return v2;
                        var p = Directory.GetParent(dir);
                        dir = p != null ? p.FullName : null;
                    }
                }
                catch { }
            }
            return "";
        }

        public bool IsNeverTouch(string procLow, string exePath, int pid)
        {
            if (pid <= 4) return true;
            try { if (pid == Process.GetCurrentProcess().Id) return true; } catch { }
            if (ProtectedCoreProcesses.Contains(procLow)) return true;
            if (SuspendSafety.IsDefenderComponent(procLow, exePath)) return true;
            if (IsUnsafeProcess != null && IsUnsafeProcess(procLow, exePath ?? "", pid)) return true;
            return false;
        }

        private static bool IsUnsafeProcessReal(string name, string exePath, int pid)
        {
            if (SuspendSafety.IsDefenderComponent(name, exePath)) return true;
            string low = (exePath ?? "").ToLowerInvariant();
            if (low.Contains(@"\windows\system32\csrss") || low.Contains(@"\windows\system32\lsass") || low.Contains(@"\windows\system32\services"))
                return true;
            return false;
        }

        private static bool IsLoopbackAddress(string addr)
        {
            if (string.IsNullOrEmpty(addr)) return true;
            string a = addr.Trim();
            return a == "127.0.0.1" || a == "::1" || a == "0.0.0.0" || a == "::" || a == "*";
        }

        private static string NormalizeExe(string name)
        {
            string n = (name ?? "").Trim().ToLowerInvariant();
            if (n.EndsWith(".exe")) n = n.Substring(0, n.Length - 4);
            else if (n.EndsWith(".cmd")) n = n.Substring(0, n.Length - 4);
            else if (n.EndsWith(".bat")) n = n.Substring(0, n.Length - 4);
            return n;
        }

        private static string ShortFp(string fp)
        {
            return string.IsNullOrEmpty(fp) ? "" : (fp.Length > 12 ? fp.Substring(0, 12) : fp);
        }

        private void LogAudit(string action, string target, string detail)
        {
            try { if (_audit != null) _audit.Append("mcp_gate", action, target ?? "MCP", detail ?? ""); } catch { }
        }

        private void EmitAlert(string ruleId, int level, string desc, int pid, string procName, string procPath, string details, string mitre, string owasp)
        {
            if (EmitSiemAlert == null) return;
            try
            {
                var now = DateTime.UtcNow;
                var a = new RuleAlert
                {
                    Id = SiemUtil.NewId(),
                    TimeUtc = SiemUtil.Iso(now),
                    EventTicks = now.Ticks,
                    RuleId = ruleId,
                    Level = level,
                    Severity = SiemUtil.Severity(level),
                    Channel = "MCP Gate",
                    Computer = Environment.MachineName,
                    Description = desc,
                    Pid = pid,
                    ProcessName = procName ?? "",
                    ProcessPath = procPath ?? "",
                    Details = SiemUtil.Cut(details ?? "", 500)
                };
                if (!string.IsNullOrEmpty(mitre)) a.Mitre.Add(mitre);
                a.Groups.Add("mcp");
                a.Groups.Add("mcp_gate");
                if (!string.IsNullOrEmpty(owasp)) a.Groups.Add(owasp);
                EmitSiemAlert(a);
            }
            catch { }
        }

        public static List<KeyValuePair<string, string>> DiscoverConfigFilesReal()
        {
            var list = new List<KeyValuePair<string, string>>();
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

            Action<string, string> add = (client, path) => list.Add(new KeyValuePair<string, string>(client, path));
            add("Claude Desktop", Path.Combine(appData, "Claude", "claude_desktop_config.json"));
            add("Claude Code", Path.Combine(home, ".claude.json"));
            add("Claude Code", Path.Combine(home, ".claude", "settings.json"));
            add("Cursor", Path.Combine(home, ".cursor", "mcp.json"));
            add("VS Code", Path.Combine(appData, "Code", "User", "mcp.json"));
            add("VS Code", Path.Combine(appData, "Code", "User", "settings.json"));
            add("VS Code Insiders", Path.Combine(appData, "Code - Insiders", "User", "mcp.json"));
            add("Cline (VS Code)", Path.Combine(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"));
            add("Roo Code (VS Code)", Path.Combine(appData, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"));
            add("Windsurf", Path.Combine(home, ".codeium", "windsurf", "mcp_config.json"));
            add("Kimi", Path.Combine(home, ".kimi", "mcp.json"));
            add("Gemini CLI", Path.Combine(home, ".gemini", "settings.json"));
            add("Project / User .mcp.json", Path.Combine(home, ".mcp.json"));
            return list;
        }

        private static string ResolveExecutableReal(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return "";
            string c = cmd.Trim().Trim('"');
            if (File.Exists(c)) return Path.GetFullPath(c);
            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            string[] exts = { "", ".exe", ".cmd", ".bat" };
            foreach (var dir in pathEnv.Split(Path.PathSeparator))
            {
                if (string.IsNullOrEmpty(dir)) continue;
                foreach (var ex in exts)
                {
                    try
                    {
                        string cand = Path.Combine(dir.Trim(), c + ex);
                        if (File.Exists(cand)) return Path.GetFullPath(cand);
                    }
                    catch { }
                }
            }
            return "";
        }

        private static string ComputeFileSha256Real(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return "";
                using (var fs = SafeFile.OpenShared(path))
                using (var sha = SHA256.Create())
                {
                    var hash = sha.ComputeHash(fs);
                    return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
                }
            }
            catch { return ""; }
        }

        private static bool TerminatePidReal(int pid)
        {
            try
            {
                if (pid <= 4 || pid == Process.GetCurrentProcess().Id) return false;
                using (var p = Process.GetProcessById(pid))
                {
                    p.Kill();
                    return true;
                }
            }
            catch { return false; }
        }

        private static bool ApplyFirewallOutBlockReal(string ruleName, string exePath)
        {
            if (string.IsNullOrEmpty(ruleName) || string.IsNullOrEmpty(exePath)) return false;
            try
            {
                SafeProcess.Run("netsh.exe", "advfirewall firewall delete rule name=\"" + ruleName + "\"", 3000);
                var r = SafeProcess.Run("netsh.exe", "advfirewall firewall add rule name=\"" + ruleName + "\" dir=out action=block program=\"" + exePath + "\"", 3000);
                return r != null && r.ExitCode == 0;
            }
            catch { return false; }
        }

        private static bool RemoveFirewallOutBlockReal(string ruleName)
        {
            if (string.IsNullOrEmpty(ruleName)) return false;
            try
            {
                var r = SafeProcess.Run("netsh.exe", "advfirewall firewall delete rule name=\"" + ruleName + "\"", 3000);
                return r != null && r.ExitCode == 0;
            }
            catch { return false; }
        }

        public void Dispose()
        {
            _disposed = true;
            try { if (_wmiWatcher != null) { _wmiWatcher.Stop(); _wmiWatcher.Dispose(); } } catch { }
            try { if (_pollTimer != null) _pollTimer.Dispose(); } catch { }
            foreach (var w in _cfgWatchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
            }
            _cfgWatchers.Clear();
            WatcherMode = "Stopped";
        }
    }
}
