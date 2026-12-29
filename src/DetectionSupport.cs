using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Threading;

namespace HashaGoAiManager
{
    /// <summary>Recognize tunnel tools in command lines.</summary>
    public static class TunnelDetector
    {
        private const string B = @"(?:^|[\s\\/""'&;(])";
        private const string E = @"(?:\.exe)?[""']?";
        private const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

        private static readonly KeyValuePair<string, Regex>[] Rules =
        {
            R("Cloudflare Tunnel", B + @"cloudflared" + E + @"\s+(?:[^\r\n;|]*\s)?(?:tunnel|--url)\b"),
            R("ngrok", B + @"ngrok" + E + @"\s+(?:http|tcp|tls|start|service|tunnel)\b|pyngrok|@ngrok/ngrok"),
            R("frp", B + @"frp[cs]" + E + @"\s+(?:-c|--config|tcp|http|https|stcp|xtcp)\b"),
            R("bore", B + @"bore" + E + @"\s+(?:local|server)\b"),
            R("chisel", B + @"chisel" + E + @"\s+(?:client|server)\b"),
            R("rathole", B + @"rathole" + E + @"\s+(?:-c|--client|-s|--server|\S+\.toml)"),
            R("Tailscale Funnel", B + @"tailscale" + E + @"\s+funnel\b(?!\s+status)"),
            R("localtunnel", B + @"(?:localtunnel" + E + @"\s|lt" + E + @"\s+(?:--port|-p)\b)"),
            R("zrok", B + @"zrok2?" + E + @"\s+share\b"),
            R("Pinggy", @"a\.pinggy\.io|localhost\.run|serveo\.net|trycloudflare\.com"),
            R("PageKite", B + @"pagekite(?:\.py|\.exe)?[""']?\s+\S"),
            R("Dev Tunnels", B + @"devtunnel" + E + @"\s+host\b"),
            R("VS Code-tunnel", B + @"(?:code|code-tunnel)" + E + @"\s+tunnel\b"),
            R("ligolo", B + @"ligolo(?:-ng)?(?:-agent)?" + E + @"\s+-connect")
        };

        // ssh -R is case sensitive (-r is something else).
        private static readonly Regex SshReverse = new Regex(
            B + @"(?i:ssh|autossh|plink)" + @"(?i:\.exe)?[""']?\s+(?:[^\r\n;|]*?\s)?(?:-[46AaCfGgKkMNnqsTtVvXxYy]*R(?:\s|\d|\[|localhost|\*)|-o\s*[""']?(?i:RemoteForward))",
            RegexOptions.CultureInvariant);

        private static KeyValuePair<string, Regex> R(string n, string rx) { return new KeyValuePair<string, Regex>(n, new Regex(rx, O)); }

        public static bool IsSshReverse(string cmdLine) { return !string.IsNullOrEmpty(cmdLine) && SshReverse.IsMatch(cmdLine); }

        /// <summary>Returns the tunnel tool's name or null.</summary>
        public static string Detect(string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine)) return null;
            if (cmdLine.Length > 8192) cmdLine = cmdLine.Substring(0, 8192);
            if (IsSshReverse(cmdLine)) return "Reverse SSH tunnel (ssh -R)";
            foreach (var r in Rules) if (r.Value.IsMatch(cmdLine)) return r.Key;
            return null;
        }

        private static readonly Dictionary<string, string> Binaries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "ngrok", "ngrok" }, { "cloudflared", "Cloudflare Tunnel" }, { "frpc", "frp" }, { "frps", "frp" }, { "chisel", "chisel" },
            { "rathole", "rathole" }, { "pagekite", "PageKite" }, { "localtunnel", "localtunnel" }, { "zrok", "zrok" }, { "zrok2", "zrok" },
            { "pinggy", "Pinggy" }, { "ligolo-agent", "ligolo" }, { "ligolo-ng", "ligolo" }, { "ligolo-proxy", "ligolo" }, { "bore", "bore" },
            { "iodine", "iodine (DNS-tunnel)" }, { "iodined", "iodine (DNS-tunnel)" }, { "dnscat2", "dnscat2 (DNS-tunnel)" }, { "dnscat", "dnscat2 (DNS-tunnel)" },
            { "gost", "gost" }, { "inlets", "inlets" }, { "inlets-pro", "inlets" }, { "earthworm", "EarthWorm" }
        };
        private static readonly Regex VersionedBinary = new Regex(@"^(ngrok|cloudflared|frpc|frps|chisel|rathole|ligolo)[-_](?:v?\d|windows|win|amd64|x64|stable)", O);
        private static readonly Regex PortProxy = new Regex(B + @"netsh" + E + @"\s+int\w*\s+portproxy\s+(?:add|set)\b", O);

        /// <summary>v3.1.1: recognizes known tunnel binaries on the file name, even with version or platform suffix.</summary>
        public static string DetectBinary(string exeName)
        {
            string n = SuspendSafety.NormalizeName(exeName);
            if (n.Length == 0) return null;
            string v;
            if (Binaries.TryGetValue(n, out v)) return v;
            var m = VersionedBinary.Match(n);
            if (!m.Success) return null;
            string k = m.Groups[1].Value.ToLowerInvariant();
            return k == "ligolo" ? "ligolo" : Binaries[k];
        }

        /// <summary>Reverse SSH tunnel or port forwarding via netsh.</summary>
        public static string DetectProxy(string exeName, string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine)) return null;
            if (cmdLine.Length > 8192) cmdLine = cmdLine.Substring(0, 8192);
            string n = SuspendSafety.NormalizeName(exeName);
            string c = (n == "ssh" || n == "autossh" || n == "plink" || n == "netsh") ? n + " " + cmdLine : cmdLine;
            if (IsSshReverse(c)) return "Reverse SSH tunnel (ssh -R)";
            if (PortProxy.IsMatch(c)) return "Port Forwarding (netsh port proxy)";
            return null;
        }

        public static string Detect(string exeName, string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine)) return null;
            string n = SuspendSafety.NormalizeName(exeName);
            if (n == "ssh" || n == "autossh" || n == "plink") return IsSshReverse(n + " " + cmdLine) ? "Reverse SSH tunnel (ssh -R)" : Detect(cmdLine);
            return Detect(cmdLine);
        }
    }

    public class ProcResult
    {
        public int ExitCode = -1;
        public string StdOut = "";
        public string StdErr = "";
        public bool TimedOut;
    }

    /// <summary>Runs helper processes without deadlock: stdout and stderr are read asynchronously.</summary>
    public static class SafeProcess
    {
        private static readonly HashSet<Process> Running = new HashSet<Process>();

        public static string SystemExe(string name)
        {
            if (name.IndexOf('\\') >= 0 || name.IndexOf('/') >= 0) return name;
            string file = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name : name + ".exe";
            string p = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), file);
            return File.Exists(p) ? p : name;
        }

        public static ProcResult Run(string file, string args, int timeoutMs)
        {
            var res = new ProcResult();
            Process p = null;
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = SystemExe(file), Arguments = args, UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true
                };
                var so = new StringBuilder(); var se = new StringBuilder();
                var outDone = new ManualResetEvent(false); var errDone = new ManualResetEvent(false);
                p = new Process { StartInfo = psi };
                p.OutputDataReceived += (s, e) => { if (e.Data == null) outDone.Set(); else lock (so) so.AppendLine(e.Data); };
                p.ErrorDataReceived += (s, e) => { if (e.Data == null) errDone.Set(); else lock (se) se.AppendLine(e.Data); };
                p.Start();
                lock (Running) Running.Add(p);
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs))
                {
                    res.TimedOut = true;
                    try { p.Kill(); p.WaitForExit(2000); } catch { }
                }
                else
                {
                    outDone.WaitOne(2000); errDone.WaitOne(500);
                    res.ExitCode = p.ExitCode;
                }
                lock (so) res.StdOut = so.ToString();
                lock (se) res.StdErr = se.ToString();
            }
            catch (Exception ex) { res.ExitCode = -1; res.StdErr = ex.Message; }
            finally
            {
                if (p != null) { lock (Running) Running.Remove(p); p.Dispose(); }
            }
            return res;
        }

        public static void KillAllRunning()
        {
            lock (Running) foreach (var p in Running) { try { p.Kill(); } catch { } }
        }
    }

    /// <summary>Timeout ensuring that a helper process is terminated.</summary>
    public static class Watchdog
    {
        public static Timer Start(int timeoutMs, Action onTimeout)
        {
            return new Timer(_ => onTimeout(), null, timeoutMs, Timeout.Infinite);
        }
    }

    /// <summary>Thread-safe set of suspended PIDs with start time as protection against PID reuse.</summary>
    public class SuspendedPidSet
    {
        private readonly Dictionary<int, long> _map = new Dictionary<int, long>();
        private readonly object _lock = new object();

        public static long StartTicks(int pid)
        {
            try { using (var p = Process.GetProcessById(pid)) return p.StartTime.ToUniversalTime().Ticks; }
            catch { return 0; }
        }

        public bool Add(int pid) { long t = StartTicks(pid); lock (_lock) { bool n = !_map.ContainsKey(pid); _map[pid] = t; return n; } }
        public bool Remove(int pid) { lock (_lock) return _map.Remove(pid); }
        public void Clear() { lock (_lock) _map.Clear(); }
        public bool Contains(int pid)
        {
            long t;
            lock (_lock) { if (!_map.TryGetValue(pid, out t)) return false; }
            long now = StartTicks(pid);
            if (t != 0 && now != 0 && t != now) { Remove(pid); return false; }
            return true;
        }
        public List<int> ToList() { List<int> l; lock (_lock) l = _map.Keys.ToList(); return l.Where(Contains).ToList(); }
    }

    /// <summary>Makes sure a requested full scan is queued instead of dropped.</summary>
    public class ScanScheduler
    {
        private readonly object _lock = new object();
        private bool _running, _pendingFull;
        private int _sinceFull;

        public bool IsRunning { get { lock (_lock) return _running; } }

        /// <summary>Returns false if a scan is already underway (full scan is queued then).</summary>
        public bool TryBegin(bool wantFull, int slowEvery, out bool doFull)
        {
            lock (_lock)
            {
                doFull = false;
                if (_running) { if (wantFull) _pendingFull = true; return false; }
                _running = true;
                _sinceFull++;
                doFull = wantFull || _pendingFull || (slowEvery > 0 && _sinceFull >= slowEvery);
                _pendingFull = false;
                if (doFull) _sinceFull = 0;
                return true;
            }
        }

        /// <summary>Ends ongoing scan; true if a queued full scan is waiting.</summary>
        public bool End() { lock (_lock) { _running = false; return _pendingFull; } }
    }

    public class ThreatEvent
    {
        public string Key, Action, Target, Details;
        public bool HighRisk;
        public bool Uncertain;
    }

    /// <summary>Writes new threat findings to the hash-chained log, once per find.</summary>
    public class ThreatLogger
    {
        private readonly Dictionary<string, DateTime> _seen = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly object _lock = new object();
        public const int MaxPerCycle = 50;
        public const int SeenRetentionDays = 7;
        private string _seenPath;
        private bool _dirty;
        private bool _summaryPending;

        /// <summary>Saves the set of already logged findings in threat-seen.json in the app folder so that
        /// existing findings are not logged/notified again at each start.</summary>
        public void EnablePersistence(string baseDir)
        {
            if (string.IsNullOrEmpty(baseDir)) return;
            lock (_lock)
            {
                _seenPath = Path.Combine(baseDir, "threat-seen.json");
                _summaryPending = true;
                try
                {
                    if (!File.Exists(_seenPath)) return;
                    var js = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
                    var d = js.Deserialize<Dictionary<string, string>>(File.ReadAllText(_seenPath, Encoding.UTF8));
                    if (d == null) return;
                    DateTime cutoff = DateTime.UtcNow.AddDays(-SeenRetentionDays);
                    foreach (var kv in d)
                    {
                        DateTime t;
                        if (DateTime.TryParse(kv.Value, System.Globalization.CultureInfo.InvariantCulture,
                                System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out t)
                            && t >= cutoff)
                            _seen[LegacyTerms.MapSeenKey(kv.Key)] = t;
                        else _dirty = true;
                    }
                }
                catch { /* oläsbar fil: börja om, skrivs över vid nästa sparning */ _dirty = true; }
            }
        }

        private void SaveSeen()
        {
            if (_seenPath == null || !_dirty) return;
            try
            {
                DateTime cutoff = DateTime.UtcNow.AddDays(-SeenRetentionDays);
                var d = new Dictionary<string, string>();
                foreach (var kv in _seen)
                    if (kv.Value >= cutoff) d[kv.Key] = kv.Value.ToString("o", System.Globalization.CultureInfo.InvariantCulture);
                var js = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
                SafeFile.WriteAtomic(_seenPath, new UTF8Encoding(false).GetBytes(js.Serialize(d)), null);
                _dirty = false;
            }
            catch { }
        }

        public static bool IsHigh(string level)
        {
            string l = (level ?? "").ToLowerInvariant();
            return l == "high" || l == "critical" || l == "hog" || l == "h\u00f6g" || l == "kritisk";
        }

        public static List<ThreatEvent> Collect(ScanReport r)
        {
            var l = new List<ThreatEvent>();
            if (r == null) return l;
            foreach (var p in r.Processes)
            {
                if (p.IsSelfProtected) continue;
                bool allowed = p.Decision != null && p.Decision.Status == EffectiveStatus.Allowlisted;
                string tgt = p.Name + " (PID " + p.Pid + ")";
                string det = "[" + (p.RiskLevel ?? "").ToUpperInvariant() + " " + p.RiskScore + "] " + p.Reason + " | " + p.ExePath + " | " + Cut(p.CommandLine);
                if (p.IsRemoteAccess)
                    l.Add(new ThreatEvent { Key = "remote|" + p.Id + "|" + p.Pid, Action = p.IsTunnel ? "THREAT_TUNNEL" : "THREAT_REMOTE", Target = tgt, Details = det, HighRisk = !allowed && (p.IsTunnel || IsHigh(p.RiskLevel)), Uncertain = !allowed });
                else if (IsHigh(p.RiskLevel))
                    l.Add(new ThreatEvent { Key = "proc|" + p.Id + "|" + p.Pid, Action = "THREAT_PROCESS", Target = tgt, Details = det, HighRisk = !allowed, Uncertain = !allowed });
                else if (p.Verdict == "unsafe" && !allowed)
                    l.Add(new ThreatEvent { Key = "unc|" + p.Id + "|" + p.Pid, Action = null, Target = tgt, Details = det, Uncertain = true });
            }
            foreach (var b in r.BehaviorAlerts)
                l.Add(new ThreatEvent { Key = "beh|" + b.RuleId + "|" + b.Pid + "|" + b.ProcessName + "|" + (b.Pid == 0 ? b.CommandLine : ""), Action = "THREAT_BEHAVIOR", Target = b.RuleId + " " + b.ProcessName + " (PID " + b.Pid + ")", Details = b.RuleName + ": " + b.Details + " [" + b.MitreAtlas + "]", HighRisk = true, Uncertain = true });
            foreach (var n in r.Network)
            {
                if (n.IsTunnel) l.Add(new ThreatEvent { Key = "net|" + n.Pid + "|" + n.ProcessName, Action = "THREAT_TUNNEL", Target = n.ProcessName + " (PID " + n.Pid + ")", Details = n.EndpointLabel + " " + n.Protocol + " :" + n.LocalPort, HighRisk = true, Uncertain = true });
                else if (n.IsLanExposed) l.Add(new ThreatEvent { Key = "lan|" + n.ProcessName + "|" + n.LocalPort, Action = "THREAT_EXPOSED_PORT", Target = n.ProcessName + ":" + n.LocalPort, Details = n.EndpointLabel, HighRisk = true, Uncertain = true });
            }
            foreach (var m in r.Models)
                if (m.RiskScore >= 55 || m.Verdict == "unsafe")
                    l.Add(new ThreatEvent { Key = "model|" + m.FilePath + "|" + m.Sha256, Action = "THREAT_MODEL", Target = m.FilePath ?? m.FileName, Details = "[" + (m.RiskLevel ?? "").ToUpperInvariant() + " " + m.RiskScore + "] " + m.Details, HighRisk = true, Uncertain = true });
            foreach (var m in r.McpConfigs)
                l.Add(new ThreatEvent { Key = "mcp|" + m.Id + "|" + m.Sha256 + "|" + m.IsRugPull, Action = "THREAT_MCP", Target = m.ServerName, Details = "[" + (m.RiskLevel ?? "").ToUpperInvariant() + " " + m.RiskScore + "] " + m.Details + " | " + m.ConfigPath, HighRisk = m.IsRugPull || m.RiskScore >= 55, Uncertain = m.IsRugPull || m.RiskScore >= 35 });
            foreach (var p in r.Persistence)
                if (p.IsNewSinceBaseline || p.IsAiRelated || p.RiskScore >= 45)
                    l.Add(new ThreatEvent { Key = "pers|" + p.Source + "|" + p.Name + "|" + p.Command, Action = "THREAT_PERSISTENCE", Target = p.Source + ": " + p.Name, Details = "[" + (p.RiskLevel ?? "").ToUpperInvariant() + " " + p.RiskScore + "]" + (p.IsNewSinceBaseline ? " NEW " : " ") + Cut(p.Command) + (string.IsNullOrEmpty(p.Reason) ? "" : " | " + p.Reason), HighRisk = p.RiskScore >= 70, Uncertain = true });
            foreach (var x in r.Extensions)
                if (x.RiskScore >= 75)
                    l.Add(new ThreatEvent { Key = "ext|" + x.Browser + "|" + x.Profile + "|" + x.ExtensionId, Action = "THREAT_EXTENSION", Target = x.Browser + ": " + x.Name, Details = "High risk permissions: " + x.HighRiskPermissions, HighRisk = true, Uncertain = true });
            return l;
        }

        private static string Cut(string s) { s = s ?? ""; return s.Length > 300 ? s.Substring(0, 300) + "..." : s; }

        /// <summary>Logs new finds and returns them (for notifications).</summary>
        public List<ThreatEvent> LogNew(ScanReport r, AuditLog audit)
        {
            var fresh = new List<ThreatEvent>();
            lock (_lock)
            {
                var all = Collect(r);
                DateTime now = DateTime.UtcNow;
                if (_summaryPending)
                {
                    _summaryPending = false;
                    int known = 0, knownHigh = 0, total = 0;
                    var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var e in all)
                    {
                        if (!keys.Add(e.Key)) continue;
                        total++;
                        if (_seen.ContainsKey(e.Key)) { known++; if (e.HighRisk) knownHigh++; }
                    }
                    try
                    {
                        if (audit != null)
                            audit.Append("threat", "THREAT_START_SUMMARY", "Startup summary",
                                total + " current findings, of which " + known + " already known from a previous run (" + knownHigh +
                                " high risk). Known findings are not logged again (saved in " + SeenRetentionDays + " days).");
                    }
                    catch { }
                }
                foreach (var e in all)
                {
                    if (_seen.ContainsKey(e.Key))
                    {
                        // Renew the time stamp no more than once a day (the find still exists).
                        if ((now - _seen[e.Key]).TotalHours >= 24) { _seen[e.Key] = now; _dirty = true; }
                        continue;
                    }
                    if (fresh.Count >= MaxPerCycle) break; // the rest is handled next round
                    if (e.Action != null && audit != null) audit.Append("threat", e.Action, e.Target ?? "", e.Details ?? "");
                    _seen[e.Key] = now;
                    _dirty = true;
                    fresh.Add(e);
                }
                SaveSeen();
            }
            return fresh;
        }

        /// <summary>Serious SIEM alarms (level 10+) are written once each as threats. All alarms are already logged by the rule engine.</summary>
        public List<ThreatEvent> LogSiemAlerts(IEnumerable<RuleAlert> alerts, AuditLog audit)
        {
            var fresh = new List<ThreatEvent>();
            if (alerts == null) return fresh;
            lock (_lock)
            {
                DateTime now = DateTime.UtcNow;
                foreach (var a in alerts)
                {
                    if (a == null || a.Level < 10) continue;
                    if (a.Channel == HashaGoSiemSuite.LiveChannel) continue; // redan loggad som THREAT_TUNNEL
                    if (fresh.Count >= MaxPerCycle) break;
                    string k = a.Channel == FimBridge.Channel ? "fim|" + a.Id : "siem|" + a.RuleId + "|" + a.Channel + "|" + a.Computer + "|" + a.RecordId + "|" + a.EventTicks + "|" + a.TimeUtc;
                    if (_seen.ContainsKey(k)) continue;
                    string who = !string.IsNullOrEmpty(a.SourceIp) ? a.SourceIp : !string.IsNullOrEmpty(a.ProcessName) ? a.ProcessName : (a.User ?? "");
                    bool fim = a.Channel == FimBridge.Channel;
                    var e = new ThreatEvent { Key = k, Action = fim ? "THREAT_FIM" : "THREAT_SIEM", Target = fim ? a.FilePath : a.RuleId + " " + a.Description + (who.Length > 0 ? " (" + who + ")" : ""),
                        Details = "[Level " + a.Level + "] " + (fim ? "[" + SiemUtil.Severity(a.Level).ToUpperInvariant() + " " + FimBridge.ScoreOf(a.Level) + "] " + a.RuleId + " " + a.Description + " · " : "") + Cut(a.Details) + " [" + string.Join(",", (a.Mitre ?? new List<string>()).ToArray()) + "]", HighRisk = true, Uncertain = true };
                    if (audit != null) audit.Append("threat", e.Action, e.Target, e.Details);
                    _seen[k] = now;
                    _dirty = true;
                    fresh.Add(e);
                }
                SaveSeen();
            }
            return fresh;
        }

        public bool LogErrorOnce(AuditLog audit, string source, string message)
        {
            lock (_lock)
            {
                string k = "err|" + source + "|" + message;
                if (_seen.ContainsKey(k)) { _seen[k] = DateTime.UtcNow; return false; }
                _seen[k] = DateTime.UtcNow;
                _dirty = true;
                try { if (audit != null) audit.Append("scanner", "SCAN_ERROR", source, Cut(message)); } catch { }
                SaveSeen();
                return true;
            }
        }

        public static List<ThreatEvent> SelectForToast(IEnumerable<ThreatEvent> fresh, AppSettings s)
        {
            if (fresh == null || s == null) return new List<ThreatEvent>();
            return fresh.Where(e => e.HighRisk ? s.ToastHighRisk : (e.Uncertain && s.ToastOsaker)).ToList();
        }
    }

    /// <summary>Central gate for critical actions: Admin PIN/four-eyes lock and brute-force lockout.</summary>
    public class AdminGate
    {
        public const string RemoveNetLock = "remove-net-lock", EditRule = "edit-rule", DeleteRule = "delete-rule",
            ChangeSettings = "change-settings", RestoreQuarantine = "restore-quarantine", UnlockLockdown = "unlock-lockdown",
            ExitApp = "exit-app", PinMcp = "pin-mcp", SaveBaseline = "save-baseline", ResumeProcess = "resume-process",
            SignAirGap = "sign-airgap", Other = "other",
            SiemSettings = "siem-settings", SiemFimPaths = "siem-fim-paths", SiemFimBaseline = "siem-fim-baseline",
            SiemResponseLive = "siem-response-live", SiemRevert = "siem-revert", SiemImport = "siem-import";

        public static readonly string[] CriticalActions = { RemoveNetLock, EditRule, DeleteRule, ChangeSettings, RestoreQuarantine, UnlockLockdown, ExitApp, PinMcp, SaveBaseline, ResumeProcess, SignAirGap,
            SiemSettings, SiemFimPaths, SiemFimBaseline, SiemResponseLive, SiemRevert, SiemImport };
        public const int MaxFailures = 5;
        public const int LockoutSeconds = 60;

        private int _failures;
        private DateTime _lockedUntil = DateTime.MinValue;

        public static bool RequiresAuth(AppSettings s, string action)
        {
            // Unknown actions that reach the gate are protected too.
            return s != null && s.AdminPinEnabled;
        }

        public int SecondsLocked(DateTime nowUtc) { return nowUtc < _lockedUntil ? (int)Math.Ceiling((_lockedUntil - nowUtc).TotalSeconds) : 0; }

        /// <summary>prompt returns [pin1, pin2] or null on cancel.</summary>
        public bool Authorize(AppSettings s, string action, Func<string[]> prompt, DateTime nowUtc)
        {
            if (!RequiresAuth(s, action)) return true;
            if (SecondsLocked(nowUtc) > 0) return false;
            var pins = prompt == null ? null : prompt();
            if (pins == null || pins.Length == 0) return false;
            if (PinManager.VerifyAuthorization(s, pins[0], pins.Length > 1 ? pins[1] : "")) { _failures = 0; return true; }
            if (++_failures >= MaxFailures) { _failures = 0; _lockedUntil = nowUtc.AddSeconds(LockoutSeconds); }
            return false;
        }
    }

    public static class SafeFile
    {
        /// <summary>Atomic writing via temporary file and replacement.</summary>
        public static void WriteAtomic(string path, byte[] data, string backupPath)
        {
            OwnWrites.Record(path, data);
            string tmp = path + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".tmp";
            try
            {
                using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                { fs.Write(data, 0, data.Length); fs.Flush(true); }
                if (File.Exists(path))
                {
                    try { File.Replace(tmp, path, backupPath, true); }
                    catch (Exception rex)
                    {
                        if (!(rex is IOException) && !(rex is UnauthorizedAccessException)) throw;
                        // Some protected files (e.g. hosts) do not allow File.Replace.
                        if (backupPath != null) File.Copy(path, backupPath, true);
                        File.Copy(tmp, path, true);
                    }
                }
                else File.Move(tmp, path);
            }
            finally { try { if (File.Exists(tmp)) File.Delete(tmp); } catch { } }
        }

        public static FileStream OpenShared(string path)
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
    }
}
