using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace HashaGoAiManager
{
    public class LockdownResult
    {
        public int ProcessesSuspended;
        public int ProcessesNetworkIsolated;
        public int ProcessesClosed;
        public int DefenderProtected;
        public int AllowlistedOverridden;
        public bool FirewallApplied;
        public bool HostsApplied;
        public bool DotBlocked;
        public bool DohBlocked;
        public int AiIpsBlocked;
        public int ProgramsBlocked;
        public string Summary;
        public bool CleanupIncomplete;
    }

    public class LockdownEnforcer
    {
        private static readonly string HostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
        private const string HostsStartMarker = "# >>> HASHAGO-AI-MANAGER-LOCKDOWN-START >>>";
        private const string HostsEndMarker = "# <<< HASHAGO-AI-MANAGER-LOCKDOWN-END <<<";
        public const string FwRulePrefix = "HashaGO-AI-Lockdown-";

        private readonly SignatureDb _sigs;
        private readonly PolicyEngine _policy;
        private readonly ProcessGuard _procGuard;
        private readonly AuditLog _audit;

        public LockdownEnforcer(SignatureDb sigs, PolicyEngine policy, ProcessGuard procGuard, AuditLog audit)
        {
            _sigs = sigs;
            _policy = policy;
            _procGuard = procGuard;
            _audit = audit;
        }

        public static bool IsElevated()
        {
            try
            {
                using (var id = WindowsIdentity.GetCurrent())
                {
                    var pr = new WindowsPrincipal(id);
                    return pr.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        public bool IsHostsLockdownActive()
        {
            try
            {
                if (!File.Exists(HostsPath)) return false;
                return File.ReadAllText(HostsPath, Encoding.UTF8).Contains(HostsStartMarker);
            }
            catch { return false; }
        }

        public bool IsFirewallLockdownActive()
        {
            return HasFirewallRule(FwRulePrefix + "Ports-Out");
        }

        public bool IsDotBlocked()
        {
            return HasFirewallRule(FwRulePrefix + "DoT-853-TCP");
        }

        public bool IsDohBlocked()
        {
            return HasFirewallRule(FwRulePrefix + "DoH-TCP");
        }

        private static bool HasFirewallRule(string ruleName)
        {
            try
            {
                var p = RunProcess("netsh", "advfirewall firewall show rule name=\"" + ruleName + "\"");
                return p.ExitCode == 0 && p.StdOut.IndexOf(ruleName, StringComparison.OrdinalIgnoreCase) >= 0;
            }
            catch { return false; }
        }

        private readonly object _lock = new object();
        private readonly HashSet<int> _networkIsolatedPids = new HashSet<int>();
        private readonly HashSet<string> _networkIsolatedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>AI executable paths that must be cut off at the network layer (GUI apps etc.).</summary>
        public List<string> CollectAiExePaths(List<ProcessFinding> findings)
        {
            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (findings == null) return paths.ToList();
            foreach (var pf in findings)
            {
                if (!pf.IsAi || !pf.IsConfirmedAi || pf.IsSelfProtected) continue;
                if (!IsAllowedProgramRule(pf.ExePath)) continue;
                if (!string.IsNullOrEmpty(pf.ExePath) && File.Exists(pf.ExePath))
                    paths.Add(pf.ExePath);
            }
            return paths.ToList();
        }

        private enum LockdownAction { None, Suspended, NetworkIsolated, Closed, Protected }

        private static readonly HashSet<string> NeverKill = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "system", "idle", "smss", "csrss", "wininit", "services", "lsass", "lsaiso", "svchost", "dwm", "winlogon", "fontdrvhost", "conhost", "explorer", "spoolsv", "wudfhost", "audiodg", "ctfmon", "registry", "msedgewebview2" };

        public static bool IsSystemProcess(string name, string exePath)
        {
            string n = SuspendSafety.NormalizeName(name);
            if (NeverKill.Contains(n) || SignatureDb.IsShell(n) || SuspendSafety.IsDefenderComponent(name, exePath)) return true;
            string p = (exePath ?? "").Replace('/', '\\').ToLowerInvariant();
            string win = (Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? "").ToLowerInvariant().TrimEnd('\\');
            if (win.Length == 0) win = @"c:\windows";
            return p.StartsWith(win + "\\") || p.StartsWith(@"c:\windows\");
        }

        /// <summary>May the process be terminated on lockdown? Only confirmed AI without a window and outside the system.</summary>
        public static bool MayTerminate(ProcessFinding pf, bool unsafeToSuspend)
        {
            if (pf == null || !pf.IsAi || !pf.IsConfirmedAi || pf.IsSelfProtected || unsafeToSuspend) return false;
            if (pf.Pid <= 4 || string.IsNullOrEmpty(pf.ExePath)) return false;
            if (IsSystemProcess(pf.Name, pf.ExePath)) return false;
            return !SuspendSafety.IsUnsafeToSuspend(pf.Name, pf.ExePath, IntPtr.Zero);
        }

        /// <summary>Checks that the PID still belongs to the same process.</summary>
        public static bool IsSameProcess(ProcessFinding pf)
        {
            try
            {
                using (var p = Process.GetProcessById(pf.Pid))
                {
                    if (SuspendSafety.NormalizeName(p.ProcessName) != SuspendSafety.NormalizeName(pf.Name)) return false;
                    return pf.StartTicks == 0 || p.StartTime.ToUniversalTime().Ticks == pf.StartTicks;
                }
            }
            catch { return false; }
        }

        private bool MarkIsolated(ProcessFinding pf)
        {
            lock (_lock) { _networkIsolatedNames.Add(pf.Name ?? ""); return _networkIsolatedPids.Add(pf.Pid); }
        }

        private LockdownAction ApplyProcessLockdown(ProcessFinding pf, bool ongoing)
        {
            if (pf == null || !pf.IsAi || pf.IsSelfProtected) return LockdownAction.Protected;
            if (SuspendSafety.IsDefenderComponent(pf.Name, pf.ExePath)) return LockdownAction.Protected;

            var dec = _policy.Evaluate(pf.Id, true, pf.IsSelfProtected, pf.Verdict);
            if (!dec.IsBlocked) return LockdownAction.None;

            bool unsafeToSuspend = SuspendSafety.IsUnsafeToSuspend(pf);
            bool terminate = _policy.Settings.TerminateOnLockdown && MayTerminate(pf, unsafeToSuspend);

            // Windowed, system and unconfirmed processes are never terminated or suspended.
            if (unsafeToSuspend || !pf.IsConfirmedAi || (IsSystemProcess(pf.Name, pf.ExePath) && !SignatureDb.IsShell(pf.Name)))
            {
                bool isNew = MarkIsolated(pf);
                if (ongoing && isNew)
                    _audit.Append("lockdown", "NETWORK_ISOLATE_GUI_AI", pf.Name,
                        "New AI window process (PID " + pf.Pid + ") network isolated during Total AI lockdown (does not pause — GUI-safe).");
                return LockdownAction.NetworkIsolated;
            }

            if (!IsSameProcess(pf)) return LockdownAction.None;

            if (terminate)
            {
                try
                {
                    using (var p = Process.GetProcessById(pf.Pid)) p.Kill();
                    _procGuard.SuspendedPids.Remove(pf.Pid);
                    _audit.Append("lockdown", "TERMINATE_AI", pf.Name, "Confirmed AI process terminated on lockdown (PID " + pf.Pid + "): " + pf.ExePath);
                    return LockdownAction.Closed;
                }
                catch { return LockdownAction.None; }
            }

            if (_procGuard.SuspendedPids.Contains(pf.Pid)) return LockdownAction.Suspended;
            if (NativeProcessOps.SuspendProcess(pf.Pid))
            {
                _procGuard.SuspendedPids.Add(pf.Pid);
                if (ongoing)
                    _audit.Append("lockdown", "AUTO_SUSPEND_NEW_AI", pf.Name, "New AI background engine (PID " + pf.Pid + ") automatically paused during Total AI lockdown.");
                return LockdownAction.Suspended;
            }
            MarkIsolated(pf);
            return LockdownAction.NetworkIsolated;
        }

        public LockdownResult ActivateTotalLockdown(List<ProcessFinding> currentFindings, bool requestUacForNetwork)
        {
            _policy.TotalLockdownActive = true;
            var res = new LockdownResult();
            lock (_lock) { _networkIsolatedPids.Clear(); _networkIsolatedNames.Clear(); }
            var aiExePaths = CollectAiExePaths(currentFindings);
            int overridden = 0;

            if (currentFindings != null)
            {
                foreach (var pf in currentFindings)
                {
                    if (!pf.IsAi || pf.IsSelfProtected) continue;
                    if (SuspendSafety.IsDefenderComponent(pf.Name, pf.ExePath)) { res.DefenderProtected++; continue; }
                    var dec = _policy.Evaluate(pf.Id, true, pf.IsSelfProtected, pf.Verdict);
                    if (dec.IsBlocked && dec.OverriddenAllowlist) overridden++;

                    switch (ApplyProcessLockdown(pf, false))
                    {
                        case LockdownAction.Suspended: res.ProcessesSuspended++; break;
                        case LockdownAction.NetworkIsolated: res.ProcessesNetworkIsolated++; break;
                        case LockdownAction.Closed: res.ProcessesClosed++; break;
                    }
                }
            }
            res.AllowlistedOverridden = overridden;

            bool blockDoh = _policy.Settings.BlockPublicDohOnLockdown;
            bool blockAiIps = _policy.Settings.BlockResolvedAiIpsOnLockdown;

            if (IsElevated())
            {
                var fwRes = ApplyFirewallLockdown(_sigs, aiExePaths, blockDoh, blockAiIps);
                res.FirewallApplied = fwRes.FirewallApplied;
                res.DotBlocked = fwRes.DotBlocked;
                res.DohBlocked = fwRes.DohBlocked;
                res.AiIpsBlocked = fwRes.AiIpsBlocked;
                res.ProgramsBlocked = fwRes.ProgramsBlocked;
                res.HostsApplied = ApplyHostsLockdown(_sigs.CloudAiBlockHosts);
            }
            else if (requestUacForNetwork)
            {
                // Pass the detected AI executables so GUI apps get per-program outbound blocks.
                string listFile = WriteProgramListFile(aiExePaths);
                string extra = blockDoh ? " --block-doh" : "";
                if (!blockAiIps) extra += " --no-ai-ips";
                if (!string.IsNullOrEmpty(listFile)) extra += " --programs \"" + listFile + "\"";
                bool ok = RunElevatedSelf("--elevated-action block-all" + extra);
                res.FirewallApplied = ok && IsFirewallLockdownActive();
                res.DotBlocked = ok && IsDotBlocked();
                res.DohBlocked = ok && IsDohBlocked();
                res.HostsApplied = ok && IsHostsLockdownActive();
                res.ProgramsBlocked = ok ? aiExePaths.Count : 0;
                if (!string.IsNullOrEmpty(listFile)) { try { File.Delete(listFile); } catch { } }
            }

            res.Summary = "TOTAL AI LOCKDOWN ENABLED: " +
                          res.ProcessesNetworkIsolated + " network isolated (GUI safe), " +
                          res.ProcessesSuspended + " paused (background engines)" +
                          (res.ProcessesClosed > 0 ? ", " + res.ProcessesClosed + " terminated" : "") +
                          " (of which " + res.AllowlistedOverridden + " previously allowed). " +
                          "Windowed applications (e.g. Copilot, browsers, Electron apps) are never frozen; they are blocked on the network so Windows stays responsive." +
                          (res.DefenderProtected > 0 ? " Windows Defender components were left untouched (" + res.DefenderProtected + ")." : "") + " " +
                          "Firewall=" + (res.FirewallApplied ? "ACTIVE" : "Requires Admin/UAC") +
                          ", Program rules=" + res.ProgramsBlocked +
                          ", DoT(853)=" + (res.DotBlocked ? "BLOCKED" : "OFF") +
                          ", DoH=" + (res.DohBlocked ? "BLOCKED" : "OPTIONAL/OFF") +
                          ", Hosts=" + (res.HostsApplied ? "ACTIVE" : "Requires Admin/UAC") + ".";

            _audit.Append("lockdown", "ACTIVATE_TOTAL_LOCKDOWN", "ALL_AI", res.Summary);
            return res;
        }

        public static string WriteProgramListFile(IEnumerable<string> paths)
        {
            try
            {
                string f = Path.Combine(Path.GetTempPath(), "hashago-lockdown-programs-" + Guid.NewGuid().ToString("N") + ".txt");
                File.WriteAllLines(f, (paths ?? new string[0]).ToArray(), new UTF8Encoding(false));
                return f;
            }
            catch { return null; }
        }

        public static List<string> ReadProgramListFile(string file)
        {
            var list = new List<string>();
            try
            {
                if (string.IsNullOrEmpty(file) || !File.Exists(file)) return list;
                foreach (var line in File.ReadAllLines(file, Encoding.UTF8))
                {
                    string t = line.Trim();
                    if (t.Length == 0 || !Path.IsPathRooted(t) || !File.Exists(t)) continue;
                    if (!IsAllowedProgramRule(t)) continue;
                    list.Add(t);
                }
            }
            catch { }
            return list;
        }

        public LockdownResult DeactivateTotalLockdown(bool requestUacForNetwork)
        {
            _policy.TotalLockdownActive = false;
            var res = new LockdownResult();

            int resumed = 0;
            foreach (int pid in _procGuard.SuspendedPids.ToList())
            {
                try { if (NativeProcessOps.ResumeProcess(pid)) resumed++; } catch { }
            }
            _procGuard.SuspendedPids.Clear();
            int isolated; lock (_lock) isolated = _networkIsolatedPids.Count;
            lock (_lock) { _networkIsolatedPids.Clear(); _networkIsolatedNames.Clear(); }

            if (IsElevated())
            {
                RemoveFirewallLockdown();
                RemoveHostsLockdown();
            }
            else if (requestUacForNetwork && (IsHostsLockdownActive() || IsFirewallLockdownActive() || IsDotBlocked() || IsDohBlocked()))
            {
                RunElevatedSelf("--elevated-action unblock-all");
            }

            res.CleanupIncomplete = IsHostsLockdownActive() || IsFirewallLockdownActive() || IsDotBlocked() || IsDohBlocked();
            res.Summary = "TOTAL AI LOCKDOWN ENDED: " + isolated + " network isolated (GUI safe) released, " + resumed + " paused background engine(s) resumed. " +
                (res.CleanupIncomplete
                    ? "WARNING: Firewall or hosts rules remain (UAC aborted or failed). Use 'Remove Network Lock'."
                    : "No HashaGO-AI-Lockdown firewall rules or hosts blocks remain.") +
                " Saved rules in overrides.json restored.";
            _audit.Append("lockdown", "DEACTIVATE_TOTAL_LOCKDOWN", "ALL_AI", res.Summary);
            return res;
        }

        public void EnforceOngoingLockdown(List<ProcessFinding> findings)
        {
            if (!_policy.TotalLockdownActive || findings == null) return;
            foreach (var pf in findings)
            {
                if (!pf.IsAi || pf.IsSelfProtected) continue;
                if (_procGuard.SuspendedPids.Contains(pf.Pid)) continue;
                lock (_lock) { if (_networkIsolatedPids.Contains(pf.Pid)) continue; }
                ApplyProcessLockdown(pf, true);
            }
        }

        private static string Q(string v)
        {
            var sb = new StringBuilder("\"");
            foreach (char c in v ?? "") if (c != '"' && !char.IsControl(c)) sb.Append(c);
            return sb.Append('"').ToString();
        }

        public static bool IsValidIp(string ip)
        {
            if (string.IsNullOrEmpty(ip) || !System.Text.RegularExpressions.Regex.IsMatch(ip, @"^[0-9a-fA-F:.]{2,45}\z")) return false;
            if (ip.IndexOf(':') < 0 && ip.Split('.').Length != 4) return false;
            IPAddress a;
            return IPAddress.TryParse(ip, out a);
        }

        public static bool IsValidHostName(string h)
        {
            return !string.IsNullOrEmpty(h) && h.Length <= 253 &&
                System.Text.RegularExpressions.Regex.IsMatch(h, @"^(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.)+[a-zA-Z0-9-]{2,63}\z") &&
                !h.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsSafeProgramPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || path.Length > 1024) return false;
            foreach (char c in path)
                if (char.IsControl(c) || c == '"' || c == '<' || c == '>' || c == '|' || c == '*' || c == '?' || c == '\u2028' || c == '\u2029') return false;
            return path.StartsWith("/") || System.Text.RegularExpressions.Regex.IsMatch(path, @"^[a-zA-Z]:\\");
        }

        /// <summary>Program rules must never cover system shells, shared interpreters or system processes.</summary>
        public static bool IsAllowedProgramRule(string path)
        {
            if (!IsSafeProgramPath(path)) return false;
            string n = SuspendSafety.NormalizeName(path);
            return !IsSystemProcess(n, path) && !SignatureDb.IsGenericInterpreter(n) && n != "hashago-ai-manager";
        }

        private static List<string> ValidIps(IEnumerable<string> ips, int max)
        {
            return (ips ?? new string[0]).Where(IsValidIp).Distinct().Take(max).ToList();
        }

        private static List<string> ValidPrograms(IEnumerable<string> paths)
        {
            return (paths ?? new string[0]).Where(IsAllowedProgramRule).Distinct(StringComparer.OrdinalIgnoreCase).Take(40).ToList();
        }

        public static bool IsOwnFirewallCommand(string cmdLine)
        {
            var m = System.Text.RegularExpressions.Regex.Match(cmdLine ?? "", @"-EncodedCommand\s+([A-Za-z0-9+/=]+)\s*$");
            if (!m.Success) return false;
            try
            {
                string s = Encoding.Unicode.GetString(Convert.FromBase64String(m.Groups[1].Value));
                return s.StartsWith("$ErrorActionPreference='") && s.Contains("NetFirewallRule -DisplayName '" + FwRulePrefix);
            }
            catch { return false; }
        }

        /// <summary>Builds ONE netsh script that adds every lockdown rule (run with: netsh -f script).</summary>
        public static string BuildFirewallAddScript(SignatureDb sigs, IEnumerable<string> aiExePaths, bool blockPublicDoh, bool blockResolvedAiIps, IEnumerable<string> resolvedIps)
        {
            var sb = new StringBuilder();
            string ports = string.Join(",", sigs.AiPorts.OrderBy(x => x).Select(x => x.ToString()).ToArray());
            sb.AppendLine("advfirewall firewall add rule name=" + Q(FwRulePrefix + "Ports-Out") + " dir=out action=block protocol=TCP remoteport=" + ports);
            sb.AppendLine("advfirewall firewall add rule name=" + Q(FwRulePrefix + "Ports-In") + " dir=in action=block protocol=TCP localport=" + ports);
            sb.AppendLine("advfirewall firewall add rule name=" + Q(FwRulePrefix + "DoT-853-TCP") + " dir=out action=block protocol=TCP remoteport=853");
            sb.AppendLine("advfirewall firewall add rule name=" + Q(FwRulePrefix + "DoT-853-UDP") + " dir=out action=block protocol=UDP remoteport=853");
            if (blockPublicDoh && ValidIps(sigs.PublicDohResolverIps, 60).Count > 0)
            {
                string dohIps = string.Join(",", ValidIps(sigs.PublicDohResolverIps, 60));
                sb.AppendLine("advfirewall firewall add rule name=" + Q(FwRulePrefix + "DoH-TCP") + " dir=out action=block protocol=TCP remoteport=443 remoteip=" + dohIps);
                sb.AppendLine("advfirewall firewall add rule name=" + Q(FwRulePrefix + "DoH-UDP") + " dir=out action=block protocol=UDP remoteport=443 remoteip=" + dohIps);
            }
            if (blockResolvedAiIps && resolvedIps != null)
            {
                var ips = ValidIps(resolvedIps, 60);
                if (ips.Count > 0)
                    sb.AppendLine("advfirewall firewall add rule name=" + Q(FwRulePrefix + "AiIPs-Out") + " dir=out action=block remoteip=" + string.Join(",", ips));
            }
            if (aiExePaths != null)
            {
                int idx = 0;
                foreach (var exe in ValidPrograms(aiExePaths))
                {
                    
                    idx++;
                    sb.AppendLine("advfirewall firewall add rule name=" + Q(FwRulePrefix + "App-" + idx) + " dir=out action=block program=" + Q(exe));
                }
            }
            return sb.ToString();
        }

        /// <summary>Builds ONE netsh script that deletes every known lockdown rule name.</summary>
        public static string BuildFirewallRemoveScript()
        {
            var sb = new StringBuilder();
            string[] fixedRules = { "Ports-Out", "Ports-In", "DoT-853-TCP", "DoT-853-UDP", "DoH-TCP", "DoH-UDP", "AiIPs-Out" };
            foreach (var r in fixedRules)
                sb.AppendLine("advfirewall firewall delete rule name=" + Q(FwRulePrefix + r));
            for (int i = 1; i <= 40; i++)
                sb.AppendLine("advfirewall firewall delete rule name=" + Q(FwRulePrefix + "App-" + i));
            return sb.ToString();
        }

        public static int CountScriptCommands(string script)
        {
            if (string.IsNullOrEmpty(script)) return 0;
            return script.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries).Count(l => l.Trim().Length > 0);
        }

        private static bool RunNetshScript(string script)
        {
            string f = null;
            try
            {
                f = Path.Combine(Path.GetTempPath(), "hashago-fw-" + Guid.NewGuid().ToString("N") + ".txt");
                File.WriteAllText(f, script, Encoding.ASCII);
                var r = RunProcess("netsh", "-f \"" + f + "\"", 15000);
                return r.ExitCode == 0;
            }
            catch { return false; }
            finally { if (f != null) { try { File.Delete(f); } catch { } } }
        }

        public static string PsQuote(string v)
        {
            // PowerShell also interprets typographic apostrophes as quotation marks.
            var sb = new StringBuilder("'");
            foreach (char c in v ?? "")
            {
                if (c == '\'' || (c >= '\u2018' && c <= '\u201B')) sb.Append(c);
                sb.Append(c);
            }
            return sb.Append('\'').ToString();
        }

        private static string PsExe()
        {
            string p = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
            return File.Exists(p) ? p : "powershell.exe";
        }

        /// <summary>Single PowerShell invocation that adds all rules via NetSecurity cmdlets.</summary>
        public static string BuildFirewallAddPowerShell(SignatureDb sigs, IEnumerable<string> aiExePaths, bool blockPublicDoh, bool blockResolvedAiIps, IEnumerable<string> resolvedIps)
        {
            var sb = new StringBuilder();
            sb.Append("$ErrorActionPreference='Stop'; $n=0; ");
            string ports = string.Join(",", sigs.AiPorts.OrderBy(x => x).Select(x => x.ToString()).ToArray());
            sb.Append("New-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "Ports-Out") + " -Direction Outbound -Action Block -Protocol TCP -RemotePort " + ports + " | Out-Null; $n++; ");
            sb.Append("New-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "Ports-In") + " -Direction Inbound -Action Block -Protocol TCP -LocalPort " + ports + " | Out-Null; $n++; ");
            sb.Append("New-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "DoT-853-TCP") + " -Direction Outbound -Action Block -Protocol TCP -RemotePort 853 | Out-Null; $n++; ");
            sb.Append("New-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "DoT-853-UDP") + " -Direction Outbound -Action Block -Protocol UDP -RemotePort 853 | Out-Null; $n++; ");
            if (blockPublicDoh && ValidIps(sigs.PublicDohResolverIps, 60).Count > 0)
            {
                string doh = string.Join(",", ValidIps(sigs.PublicDohResolverIps, 60).Select(PsQuote));
                sb.Append("New-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "DoH-TCP") + " -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -RemoteAddress " + doh + " | Out-Null; $n++; ");
                sb.Append("New-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "DoH-UDP") + " -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -RemoteAddress " + doh + " | Out-Null; $n++; ");
            }
            if (blockResolvedAiIps && resolvedIps != null)
            {
                var ips = ValidIps(resolvedIps, 60);
                if (ips.Count > 0)
                    sb.Append("New-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "AiIPs-Out") + " -Direction Outbound -Action Block -RemoteAddress " + string.Join(",", ips.Select(PsQuote)) + " | Out-Null; $n++; ");
            }
            if (aiExePaths != null)
            {
                int idx = 0;
                foreach (var exe in ValidPrograms(aiExePaths))
                {
                    
                    idx++;
                    sb.Append("try { New-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "App-" + idx) + " -Direction Outbound -Action Block -Program " + PsQuote(exe) + " | Out-Null; $n++ } catch { }; ");
                }
            }
            sb.Append("Write-Output ('ADDED=' + $n)");
            return sb.ToString();
        }

        public static LockdownResult ApplyFirewallLockdown(SignatureDb sigs, IEnumerable<string> aiExePaths, bool blockPublicDoh, bool blockResolvedAiIps)
        {
            var res = new LockdownResult();
            try
            {
                RemoveFirewallLockdown();

                List<string> ips = new List<string>();
                if (blockResolvedAiIps && sigs.MajorAiResolveDomains != null)
                    ips = ResolveDomainIps(sigs.MajorAiResolveDomains);

                var exeList = ValidPrograms(aiExePaths).Where(File.Exists).ToList();

                bool added = false;
                // Primary: ONE PowerShell process that adds all rules.
                try
                {
                    string ps = BuildFirewallAddPowerShell(sigs, exeList, blockPublicDoh, blockResolvedAiIps, ips);
                    string enc = Convert.ToBase64String(Encoding.Unicode.GetBytes(ps));
                    var r = enc.Length > 30000 ? new ProcResult() : RunProcess(PsExe(), "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + enc, 25000);
                    added = r.ExitCode == 0 && r.StdOut.Contains("ADDED=");
                }
                catch { added = false; }

                // Fallback: ONE netsh script containing all rules.
                if (!added || !HasFirewallRule(FwRulePrefix + "Ports-Out"))
                {
                    RemoveFirewallLockdown();
                    RunNetshScript(BuildFirewallAddScript(sigs, exeList, blockPublicDoh, blockResolvedAiIps, ips));
                }

                res.FirewallApplied = HasFirewallRule(FwRulePrefix + "Ports-Out");
                res.DotBlocked = HasFirewallRule(FwRulePrefix + "DoT-853-TCP");
                res.DohBlocked = blockPublicDoh && HasFirewallRule(FwRulePrefix + "DoH-TCP");
                res.AiIpsBlocked = HasFirewallRule(FwRulePrefix + "AiIPs-Out") ? Math.Min(ips.Count, 60) : 0;
                res.ProgramsBlocked = exeList.Count > 0 && HasFirewallRule(FwRulePrefix + "App-1") ? exeList.Count : 0;
            }
            catch { }
            return res;
        }

        /// <summary>Resolves domains in parallel with a hard ~1.5 s cap.</summary>
        public static List<string> ResolveDomainIps(IEnumerable<string> domains)
        {
            return ResolveDomainIps(domains, 1500);
        }

        public static List<string> ResolveDomainIps(IEnumerable<string> domains, int timeoutMs)
        {
            var ips = new System.Collections.Concurrent.ConcurrentDictionary<string, byte>();
            var tasks = new List<Task>();
            foreach (var d in domains ?? new string[0])
            {
                string dom = d;
                tasks.Add(Task.Factory.StartNew(() =>
                {
                    try
                    {
                        var addrs = Dns.GetHostAddresses(dom);
                        foreach (var a in addrs)
                        {
                            if (a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a) && !a.Equals(IPAddress.Any))
                                ips.TryAdd(a.ToString(), 1);
                        }
                    }
                    catch { }
                }));
            }
            try { Task.WaitAll(tasks.ToArray(), Math.Max(200, timeoutMs)); } catch { }
            return ips.Keys.OrderBy(x => x).ToList();
        }

        public static bool RemoveFirewallLockdown()
        {
            bool done = false;
            try
            {
                // ONE PowerShell call removes every HashaGO-AI-Lockdown-* rule (wildcard).
                string ps = "$ErrorActionPreference='SilentlyContinue'; Get-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "*") +
                            " | Remove-NetFirewallRule; $left = @(Get-NetFirewallRule -DisplayName " + PsQuote(FwRulePrefix + "*") + ").Count; Write-Output ('LEFT=' + $left)";
                string enc = Convert.ToBase64String(Encoding.Unicode.GetBytes(ps));
                var r = RunProcess(PsExe(), "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + enc, 25000);
                done = r.ExitCode == 0 && r.StdOut.Contains("LEFT=0");
            }
            catch { done = false; }

            if (!done)
            {
                // Fallback: ONE netsh script deleting all known rule names.
                RunNetshScript(BuildFirewallRemoveScript());
            }
            return !HasFirewallRule(FwRulePrefix + "Ports-Out");
        }

        public static bool ApplyHostsLockdown(IEnumerable<string> hosts)
        {
            try
            {
                if (!ApplyHostsToFile(HostsPath, hosts)) return false;
                RunProcess("ipconfig", "/flushdns");
                return true;
            }
            catch { return false; }
        }

        public static bool RemoveHostsLockdown()
        {
            try
            {
                bool changed;
                if (!RemoveHostsFromFile(HostsPath, out changed)) return false;
                if (changed) RunProcess("ipconfig", "/flushdns");
                return true;
            }
            catch { return false; }
        }

        // Latin-1 preserves each byte in the user's existing host file.
        private static readonly Encoding Raw = Encoding.GetEncoding(28591);

        /// <summary>Removes the marker block. If the end marker is missing, only lines that look like ours are removed.</summary>
        public static string StripHostsBlock(string content)
        {
            if (string.IsNullOrEmpty(content) || !content.Contains(HostsStartMarker)) return content ?? "";
            var lines = content.Split('\n');
            var kept = new List<string>();
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].Trim() != HostsStartMarker) { kept.Add(lines[i]); continue; }
                int end = -1;
                for (int j = i + 1; j < lines.Length; j++)
                {
                    string t = lines[j].Trim();
                    if (t == HostsEndMarker) { end = j; break; }
                    if (t == HostsStartMarker) break;
                }
                if (end > 0) { i = end; continue; }
                while (i + 1 < lines.Length && System.Text.RegularExpressions.Regex.IsMatch(lines[i + 1].Trim(), @"^(0\.0\.0\.0|::) \S+$")) i++;
            }
            return string.Join("\n", kept);
        }

        public static bool ApplyHostsToFile(string path, IEnumerable<string> hosts)
        {
            string existing = File.Exists(path) ? Raw.GetString(File.ReadAllBytes(path)) : "";
            string clean = StripHostsBlock(existing).TrimEnd();
            var sb = new StringBuilder(clean);
            if (clean.Length > 0) sb.Append("\r\n\r\n");
            sb.Append(HostsStartMarker).Append("\r\n");
            foreach (var h in (hosts ?? new string[0]).Select(x => (x ?? "").Trim()).Where(IsValidHostName).Distinct(StringComparer.OrdinalIgnoreCase))
                sb.Append("0.0.0.0 ").Append(h).Append("\r\n:: ").Append(h).Append("\r\n");
            sb.Append(HostsEndMarker).Append("\r\n");
            SafeFile.WriteAtomic(path, Raw.GetBytes(sb.ToString()), path + ".hashago.bak");
            return true;
        }

        public static bool RemoveHostsFromFile(string path, out bool changed)
        {
            changed = false;
            if (!File.Exists(path)) return true;
            string existing = Raw.GetString(File.ReadAllBytes(path));
            string clean = StripHostsBlock(existing);
            if (clean == existing) return true; // no marker: do not touch the file
            clean = clean.TrimEnd();
            if (clean.Length > 0) clean += "\r\n";
            SafeFile.WriteAtomic(path, Raw.GetBytes(clean), path + ".hashago.bak");
            changed = true;
            return true;
        }

        public static bool RunElevatedSelf(string arguments)
        {
            try
            {
                string exe = Process.GetCurrentProcess().MainModule.FileName;
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = arguments,
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null) return false;
                    if (!p.WaitForExit(ElevatedWatchdogMs + 5000)) return false;
                    return p.ExitCode == 0;
                }
            }
            catch { return false; }
        }

        public const int ElevatedWatchdogMs = 60000;

        private static ProcResult RunProcess(string file, string args) { return SafeProcess.Run(file, args, 10000); }
        private static ProcResult RunProcess(string file, string args, int timeoutMs) { return SafeProcess.Run(file, args, timeoutMs); }
    }
}
