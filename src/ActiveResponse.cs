using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace HashaGoAiManager
{
    public enum ResponseAction { Notify, BlockIp, SuspendProcess, KillProcess, QuarantineFile, TotalLockdown }
    public enum ResponseStatus { DryRun, Executed, Refused, Failed, Reverted, Expired }

    /// <summary>Kopplar larm till en åtgärd. Tom RuleIds/Groups betyder alla.</summary>
    public class ResponseBinding
    {
        public string Name = "";
        public bool Enabled = true;
        public int MinLevel = 10;
        public List<string> RuleIds = new List<string>();
        public List<string> Groups = new List<string>();
        public ResponseAction Action = ResponseAction.Notify;
        /// <summary>Sekunder tills åtgärden återställs automatiskt. 0 = manuellt (gäller inte IP-blockering).</summary>
        public int TimeoutSeconds = 600;
    }

    public class ActiveResponseConfig
    {
        public bool Enabled = true;
        /// <summary>Testläge: loggar vad som skulle ha gjorts utan att ändra något. Påslaget som standard.</summary>
        public bool DryRun = true;
        /// <summary>Att avsluta en process går inte att ångra och kräver uttryckligt godkännande.</summary>
        public bool AllowKill = false;
        public int MaxActionsPerHour = 10;
        public int MaxAlertAgeSeconds = 600;
        public int MaxBlockSeconds = 86400;
        public List<string> AllowlistIps = new List<string>();
        public List<string> AllowlistProcesses = new List<string>();
        public List<string> AllowlistPaths = new List<string>();
        public List<ResponseBinding> Bindings = new List<ResponseBinding>();
        /// <summary>Sant när kopplingen till filintegriteten har lagts in en gång.</summary>
        public bool FimLinked;

        /// <summary>Uppgraderar sparade inställningar från v3.1.0.</summary>
        public void LinkFim()
        {
            if (FimLinked) return;
            FimLinked = true;
            foreach (var b in Bindings ?? new List<ResponseBinding>())
                if (b != null && b.Action == ResponseAction.QuarantineFile && b.RuleIds != null && b.RuleIds.Contains("HG-4040"))
                    foreach (var id in new[] { FimBridge.RuleStartupAdded, FimBridge.RuleStartupModified })
                        if (!b.RuleIds.Contains(id)) b.RuleIds.Add(id);
        }

        public static ActiveResponseConfig CreateDefault()
        {
            var c = new ActiveResponseConfig { FimLinked = true };
            c.Bindings.Add(new ResponseBinding { Name = "Block password guessing", MinLevel = 10, RuleIds = { "HG-1001", "HG-1002" }, Action = ResponseAction.BlockIp, TimeoutSeconds = 900 });
            c.Bindings.Add(new ResponseBinding { Name = "Suspend suspicious process", MinLevel = 12, Groups = { "process" }, Action = ResponseAction.SuspendProcess, TimeoutSeconds = 600 });
            c.Bindings.Add(new ResponseBinding { Name = "Quarantine suspicious startup file", MinLevel = 8, RuleIds = { "HG-4040", FimBridge.RuleStartupAdded, FimBridge.RuleStartupModified }, Action = ResponseAction.QuarantineFile, TimeoutSeconds = 0 });
            c.Bindings.Add(new ResponseBinding { Name = "Total AI lockdown", Enabled = false, MinLevel = 14, Groups = { "ai" }, Action = ResponseAction.TotalLockdown, TimeoutSeconds = 0 });
            c.Bindings.Add(new ResponseBinding { Name = "Notify", MinLevel = 10, Action = ResponseAction.Notify, TimeoutSeconds = 0 });
            return c;
        }
    }

    public class ResponseRecord
    {
        public string Id = "", TimeUtc = "", ExpiresUtc = "", EndedUtc = "";
        public string Binding = "", AlertId = "", RuleId = "";
        public ResponseAction Action;
        public ResponseStatus Status;
        public string ActionText = "", StatusText = "", Target = "", Message = "";
        public bool Reversible;
        public int Pid;
        public long ProcessStartTicks;
        public string Handle = "";
        public bool IsActive { get { return Status == ResponseStatus.Executed && Reversible; } }
    }

    public class ResponseTargetProcess { public int Pid; public string Name = "", Path = ""; public long StartTicks; public bool HasWindow; }

    /// <summary>Utför själva åtgärderna. Utbytbar i tester.</summary>
    public interface IResponseExecutor
    {
        bool BlockIp(string ruleName, string ip, out string error);
        bool UnblockIp(string ruleName, out string error);
        ResponseTargetProcess Inspect(int pid);
        bool Suspend(int pid);
        bool Resume(int pid);
        bool Kill(int pid);
        string Quarantine(string path, string reason);
        bool Restore(string id);
    }

    public class WindowsResponseExecutor : IResponseExecutor
    {
        private readonly ModelScanner _q;
        private readonly AuditLog _audit;
        public WindowsResponseExecutor(string dataDir, AuditLog audit) { _q = new ModelScanner(dataDir); _audit = audit; }

        private static bool SafeName(string n) { return Regex.IsMatch(n ?? "", "^" + Regex.Escape(ActiveResponse.FwPrefix) + "[a-f0-9]+$"); }

        public bool BlockIp(string ruleName, string ip, out string error)
        {
            error = "";
            if (!SafeName(ruleName) || !LockdownEnforcer.IsValidIp(ip)) { error = "Invalid parameters"; return false; }
            if (!LockdownEnforcer.IsElevated()) { error = "Firewall blocking requires the program to be run as an administrator"; return false; }
            foreach (var dir in new[] { "in", "out" })
            {
                var r = SafeProcess.Run("netsh", "advfirewall firewall add rule name=\"" + ruleName + "\" dir=" + dir + " action=block remoteip=" + ip, 15000);
                if (r.ExitCode != 0 || r.TimedOut) { string ig; UnblockIp(ruleName, out ig); error = "netsh failed: " + SiemUtil.Cut((r.StdOut + r.StdErr).Trim(), 200); return false; }
            }
            return true;
        }

        public bool UnblockIp(string ruleName, out string error)
        {
            error = "";
            if (!SafeName(ruleName)) { error = "Invalid rule name"; return false; }
            var r = SafeProcess.Run("netsh", "advfirewall firewall delete rule name=\"" + ruleName + "\"", 15000);
            if (r.ExitCode == 0 && !r.TimedOut) return true;
            // Regeln kan redan vara borttagen manuellt.
            if (!r.TimedOut && LockdownEnforcer.IsElevated())
            {
                var s = SafeProcess.Run("netsh", "advfirewall firewall show rule name=\"" + ruleName + "\"", 15000);
                if (!s.TimedOut && s.ExitCode == 1 && !s.StdOut.Contains(ruleName)) return true;
            }
            error = "Could not remove the firewall rule";
            return false;
        }

        public ResponseTargetProcess Inspect(int pid)
        {
            try
            {
                using (var p = Process.GetProcessById(pid))
                {
                    var t = new ResponseTargetProcess { Pid = pid, Name = p.ProcessName, StartTicks = p.StartTime.ToUniversalTime().Ticks };
                    try { t.Path = p.MainModule.FileName; } catch { }
                    t.HasWindow = SuspendSafety.OwnsTopLevelWindow(pid);
                    return t;
                }
            }
            catch { return null; }
        }
        public bool Suspend(int pid) { return !SuspendSafety.IsUnsafeToSuspendPid(pid) && NativeProcessOps.SuspendProcess(pid); }
        public bool Resume(int pid) { return NativeProcessOps.ResumeProcess(pid); }
        public bool Kill(int pid)
        {
            try { using (var p = Process.GetProcessById(pid)) { p.Kill(); return p.WaitForExit(5000); } } catch { return false; }
        }
        public string Quarantine(string path, string reason) { return _q.QuarantineFile(path, reason, _audit).Id; }
        public bool Restore(string id) { return _q.RestoreQuarantinedFile(id, _audit); }
    }

    /// <summary>Automatiska motåtgärder med testläge, skyddslista och automatisk återställning.</summary>
    public class ActiveResponse
    {
        public const string FwPrefix = "HashaGO-AR-";
        private readonly object _lock = new object();
        private readonly IResponseExecutor _exec;
        private readonly AuditLog _audit;
        private readonly string _statePath;
        private readonly List<ResponseRecord> _records;
        private readonly Dictionary<string, string> _protected = new Dictionary<string, string>();
        private readonly SignatureDb _sigs;
        private readonly string _dataDir;

        public ActiveResponseConfig Config;
        public Func<DateTime> Clock = () => DateTime.UtcNow;
        /// <summary>Kopplas av gränssnittet. Returnerar true vid lyckat utfall.</summary>
        public Func<RuleAlert, bool> ActivateLockdown;
        public Func<bool> DeactivateLockdown;
        public Func<bool> IsLockdownActive;
        public Action<RuleAlert> Notify;
        /// <summary>Valfri uppslagning av ProcessGuard-klassning, krävs för att få avsluta en process.</summary>
        public Func<int, ProcessFinding> FindProcess;

        public ActiveResponse(string statePath, string dataDir, ActiveResponseConfig config, IResponseExecutor exec, AuditLog audit, SignatureDb sigs)
        {
            _statePath = statePath; _dataDir = dataDir ?? ""; _exec = exec; _audit = audit; _sigs = sigs ?? new SignatureDb();
            Config = config ?? ActiveResponseConfig.CreateDefault();
            if (Config.Bindings == null) Config.Bindings = new List<ResponseBinding>();
            if (Config.AllowlistIps == null) Config.AllowlistIps = new List<string>();
            if (Config.AllowlistProcesses == null) Config.AllowlistProcesses = new List<string>();
            if (Config.AllowlistPaths == null) Config.AllowlistPaths = new List<string>();
            foreach (var b in Config.Bindings) if (b != null) b.Name = LegacyTerms.Map(b.Name);
            _records = SiemUtil.Load<List<ResponseRecord>>(statePath) ?? new List<ResponseRecord>();
            foreach (var r in _records)
            {
                if (r == null) continue;
                r.Binding = LegacyTerms.Map(r.Binding);
                r.ActionText = ActionName(r.Action);
                r.StatusText = StatusName(r.Status);
            }
        }

        public List<ResponseRecord> GetHistory() { lock (_lock) return _records.ToList(); }
        public List<ResponseRecord> GetActive() { lock (_lock) return _records.Where(r => r.IsActive).ToList(); }

        // ---------- Skyddslista ----------

        private static IPAddress ParseIp(string s)
        {
            IPAddress a;
            if (string.IsNullOrWhiteSpace(s) || !IPAddress.TryParse(s.Trim(), out a)) return null;
            if (a.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (a.IsIPv4MappedToIPv6) return a.MapToIPv4();
                if (a.ScopeId != 0) return new IPAddress(a.GetAddressBytes());
            }
            return a;
        }

        /// <summary>Lägger till en adress som aldrig får blockeras.</summary>
        public void ProtectIp(string ip, string reason)
        {
            var a = ParseIp(ip);
            if (a != null) lock (_lock) _protected[a.ToString()] = reason;
        }

        /// <summary>Skyddar en värd (IP eller namn). Namnuppslag kan ta tid; anropa utanför UI-tråden.</summary>
        public void ProtectHost(string host, string reason)
        {
            if (string.IsNullOrWhiteSpace(host)) return;
            if (ParseIp(host) != null) { ProtectIp(host, reason); return; }
            try { foreach (var a in Dns.GetHostAddresses(host.Trim())) ProtectIp(a.ToString(), reason); }
            catch (Exception ex) { SiemUtil.Log(_audit, "response", "AR_PROTECT_ERROR", host, ex.Message); }
        }

        /// <summary>Läser in gateway, DNS-servrar och egna adresser.</summary>
        public void LoadNetworkProtection()
        {
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    var ip = ni.GetIPProperties();
                    foreach (var g in ip.GatewayAddresses) ProtectIp(g.Address.ToString(), "the network gateway");
                    foreach (var d in ip.DnsAddresses) ProtectIp(d.ToString(), "DNS-server");
                    foreach (var d in ip.DhcpServerAddresses) ProtectIp(d.ToString(), "DHCP-server");
                    foreach (var u in ip.UnicastAddresses) ProtectIp(u.Address.ToString(), "the computer's own address");
                }
            }
            catch (Exception ex) { SiemUtil.Log(_audit, "response", "AR_PROTECT_ERROR", "network", ex.Message); }
        }

        private static bool InCidr(IPAddress a, string entry)
        {
            var parts = (entry ?? "").Trim().Split('/');
            var b = ParseIp(parts[0]);
            if (b == null || b.AddressFamily != a.AddressFamily) return false;
            if (parts.Length == 1) return a.Equals(b);
            int bits;
            byte[] x = a.GetAddressBytes(), y = b.GetAddressBytes();
            if (!int.TryParse(parts[1], out bits) || bits < 0 || bits > x.Length * 8) return false;
            for (int i = 0; i < bits; i++) { int m = 0x80 >> (i % 8); if ((x[i / 8] & m) != (y[i / 8] & m)) return false; }
            return true;
        }

        /// <summary>Returnerar orsaken till att adressen inte får blockeras, annars null.</summary>
        public string CheckIp(string ip)
        {
            var a = ParseIp(ip);
            if (a == null || !LockdownEnforcer.IsValidIp((ip ?? "").Trim())) return "Invalid IP address";
            if (IPAddress.IsLoopback(a)) return "Loopback address is protected";
            byte[] b = a.GetAddressBytes();
            if (a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any) || a.Equals(IPAddress.Broadcast)) return "Unspecified address or broadcast";
            if (b.Length == 4 && (b[0] == 0 || b[0] >= 224 || (b[0] == 169 && b[1] == 254))) return "Reserved address";
            if (b.Length == 16 && (a.IsIPv6Multicast || a.IsIPv6LinkLocal)) return "Reserved address";
            string why;
            lock (_lock) if (_protected.TryGetValue(a.ToString(), out why)) return "Protected address (" + why + ")";
            if (Config.AllowlistIps.Any(e => InCidr(a, e))) return "The address is in the allowlist";
            return null;
        }

        public string CheckProcess(ResponseTargetProcess p, ResponseAction action)
        {
            if (p == null) return "The process does not exist or cannot be audited";
            int self; using (var me = Process.GetCurrentProcess()) self = me.Id;
            if (p.Pid <= 4 || p.Pid == self) return "Protected process";
            if (string.IsNullOrEmpty(p.Path)) return "Process path is unknown";
            string n = SuspendSafety.NormalizeName(p.Name);
            if (n.StartsWith("hashago") || _sigs.IsSelfProtected(p.Name, p.Path, p.Pid)) return "Protected process";
            if (LockdownEnforcer.IsSystemProcess(p.Name, p.Path)) return "System process or command shell";
            if (Config.AllowlistProcesses.Any(x => SuspendSafety.NormalizeName(x) == n)) return "The process is in the allowlist";
            if (p.HasWindow || SuspendSafety.IsUnsafeToSuspend(p.Name, p.Path, IntPtr.Zero)) return "Windowed or system-integrated process";
            if (action == ResponseAction.KillProcess)
            {
                if (!Config.AllowKill) return "Termination of processes is not allowed in the settings";
                var pf = FindProcess == null ? null : FindProcess(p.Pid);
                if (!LockdownEnforcer.MayTerminate(pf, false)) return "Only confirmed windowless AI processes may be terminated";
            }
            return null;
        }

        public string CheckFile(string path)
        {
            if (!LockdownEnforcer.IsSafeProgramPath(path)) return "Invalid path";
            string full;
            try { full = Path.GetFullPath(path); } catch { return "Invalid path"; }
            if (!File.Exists(full)) return "The file does not exist";
            if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0) return "Links are not moved";
            var guarded = new List<string> { _dataDir, AppDomain.CurrentDomain.BaseDirectory, Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) };
            if (guarded.Any(g => !string.IsNullOrEmpty(g) && SignatureDb.IsPathUnder(full, g))) return "The file is located in a protected system or program folder";
            if (SuspendSafety.IsDefenderComponent(Path.GetFileName(full), full)) return "Protected security component";
            if (Config.AllowlistPaths.Any(g => string.Equals(g, full, StringComparison.OrdinalIgnoreCase) || SignatureDb.IsPathUnder(full, g))) return "The path is in the allowlist";
            return null;
        }

        // ---------- Utförande ----------

        public static string ActionName(ResponseAction a)
        {
            switch (a)
            {
                case ResponseAction.BlockIp: return "Block IP address";
                case ResponseAction.SuspendProcess: return "Suspend process";
                case ResponseAction.KillProcess: return "Terminate process";
                case ResponseAction.QuarantineFile: return "Quarantine file";
                case ResponseAction.TotalLockdown: return "Total AI lockdown";
                default: return "Notify";
            }
        }

        private static string StatusName(ResponseStatus s)
        {
            switch (s)
            {
                case ResponseStatus.DryRun: return "Dry run";
                case ResponseStatus.Executed: return "Executed";
                case ResponseStatus.Refused: return "Denied";
                case ResponseStatus.Failed: return "Failed";
                case ResponseStatus.Reverted: return "Reverted";
                default: return "Expired";
            }
        }

        public List<ResponseRecord> Handle(RuleAlert alert)
        {
            var res = new List<ResponseRecord>();
            if (alert == null || !Config.Enabled) return res;
            foreach (var b in Config.Bindings.ToList())
            {
                if (b == null || !b.Enabled || alert.Level < b.MinLevel) continue;
                if (b.RuleIds != null && b.RuleIds.Count > 0 && !b.RuleIds.Contains(alert.RuleId, StringComparer.OrdinalIgnoreCase)) continue;
                if (b.Groups != null && b.Groups.Count > 0 && !b.Groups.Any(g => alert.Groups.Contains(g, StringComparer.OrdinalIgnoreCase))) continue;
                if (b.Action == ResponseAction.QuarantineFile && FimBridge.IsFim(alert) && !FimBridge.IsRunnable(alert.FilePath)) continue;
                res.Add(Execute(b, alert));
            }
            return res;
        }

        public ResponseRecord Execute(ResponseBinding b, RuleAlert alert)
        {
            var now = Clock();
            var r = new ResponseRecord { Id = SiemUtil.NewId(), TimeUtc = SiemUtil.Iso(now), Binding = b.Name ?? "", AlertId = alert.Id ?? "", RuleId = alert.RuleId ?? "", Action = b.Action, ActionText = ActionName(b.Action) };
            r.Reversible = b.Action == ResponseAction.BlockIp || b.Action == ResponseAction.SuspendProcess || b.Action == ResponseAction.QuarantineFile || b.Action == ResponseAction.TotalLockdown;
            try
            {
                if (b.Action == ResponseAction.Notify)
                {
                    r.Target = alert.Description ?? "";
                    var n = Notify;
                    if (n != null) n(alert);
                    return Done(r, ResponseStatus.Executed, "Notice sent");
                }
                string refuse = null;
                ResponseTargetProcess proc = null;
                switch (b.Action)
                {
                    case ResponseAction.BlockIp:
                        r.Target = (alert.SourceIp ?? "").Trim();
                        refuse = CheckIp(r.Target);
                        if (refuse == null) r.Target = ParseIp(r.Target).ToString();
                        break;
                    case ResponseAction.SuspendProcess:
                    case ResponseAction.KillProcess:
                        r.Pid = alert.Pid; r.Target = alert.ProcessName + " (PID " + alert.Pid + ")";
                        proc = alert.Pid > 4 ? _exec.Inspect(alert.Pid) : null;
                        refuse = CheckProcess(proc, b.Action);
                        if (refuse == null)
                        {
                            r.Target = proc.Name + " (PID " + proc.Pid + ")";
                            r.ProcessStartTicks = proc.StartTicks;
                            if (!string.IsNullOrEmpty(alert.ProcessName) && SuspendSafety.NormalizeName(alert.ProcessName) != SuspendSafety.NormalizeName(proc.Name)) refuse = "The PID now belongs to another process";
                            else if (alert.EventTicks > 0 && proc.StartTicks > alert.EventTicks + TimeSpan.TicksPerSecond * 5) refuse = "Process started after the event (reused PID)";
                        }
                        break;
                    case ResponseAction.QuarantineFile:
                        r.Target = alert.FilePath ?? "";
                        refuse = CheckFile(r.Target);
                        break;
                    case ResponseAction.TotalLockdown:
                        r.Target = "This computer";
                        if (IsLockdownActive != null && IsLockdownActive()) refuse = "Total AI lockdown is already active";
                        break;
                    default: refuse = "Unknown action"; break;
                }
                if (refuse == null && Config.MaxAlertAgeSeconds > 0 && alert.EventTicks > 0 && (now.Ticks - alert.EventTicks) > Config.MaxAlertAgeSeconds * TimeSpan.TicksPerSecond)
                    refuse = "The alert is too old for automatic action";
                if (refuse == null)
                    lock (_lock)
                    {
                        if (_records.Any(x => x.IsActive && x.Action == r.Action && string.Equals(x.Target, r.Target, StringComparison.OrdinalIgnoreCase))) refuse = "The same action is already active";
                        else if (!Config.DryRun && _records.Count(x => x.Action != ResponseAction.Notify && (x.Status == ResponseStatus.Executed || x.Status == ResponseStatus.Reverted || x.Status == ResponseStatus.Expired) && (now - SiemUtil.ParseIso(x.TimeUtc)).TotalHours < 1) >= Config.MaxActionsPerHour)
                            refuse = "The limit for the number of actions per hour has been reached";
                    }
                if (refuse != null) return Done(r, ResponseStatus.Refused, refuse);

                int timeout = Math.Max(0, b.TimeoutSeconds);
                if (b.Action == ResponseAction.BlockIp) timeout = Math.Min(timeout == 0 ? 600 : timeout, Math.Max(60, Config.MaxBlockSeconds));
                if (r.Reversible && timeout > 0) r.ExpiresUtc = SiemUtil.Iso(now.AddSeconds(timeout));
                if (Config.DryRun) return Done(r, ResponseStatus.DryRun, "Dry run: the action would have been performed");

                string err = ""; bool ok = false;
                switch (b.Action)
                {
                    case ResponseAction.BlockIp:
                        r.Handle = FwPrefix + r.Id;
                        // Spara före blockering så att regeln kan städas bort även efter en krasch.
                        SetStatus(r, ResponseStatus.Executed, "In progress");
                        lock (_lock) { _records.Add(r); Persist(); }
                        ok = _exec.BlockIp(r.Handle, r.Target, out err);
                        break;
                    case ResponseAction.SuspendProcess: ok = _exec.Suspend(r.Pid); break;
                    case ResponseAction.KillProcess: ok = _exec.Kill(r.Pid); break;
                    case ResponseAction.QuarantineFile:
                        r.Handle = _exec.Quarantine(r.Target, "Automatic action " + r.RuleId + ": " + alert.Description) ?? "";
                        ok = r.Handle.Length > 0; break;
                    case ResponseAction.TotalLockdown:
                        if (ActivateLockdown == null || DeactivateLockdown == null) err = "Lockdown is not engaged";
                        else ok = ActivateLockdown(alert);
                        break;
                }
                return ok ? Done(r, ResponseStatus.Executed, "Action performed") : Done(r, ResponseStatus.Failed, string.IsNullOrEmpty(err) ? "The operation failed" : err);
            }
            catch (Exception ex) { return Done(r, ResponseStatus.Failed, ex.Message); }
        }

        private static void SetStatus(ResponseRecord r, ResponseStatus s, string msg) { r.Status = s; r.StatusText = StatusName(s); r.Message = msg; }

        private ResponseRecord Done(ResponseRecord r, ResponseStatus s, string msg)
        {
            lock (_lock)
            {
                SetStatus(r, s, msg);
                if (!_records.Contains(r)) _records.Add(r);
                while (_records.Count > 1000) { int i = _records.FindIndex(x => !x.IsActive); if (i < 0) break; _records.RemoveAt(i); }
                Persist();
            }
            SiemUtil.Log(_audit, "response", "AR_" + s.ToString().ToUpperInvariant(), r.Target, r.ActionText + " [" + r.RuleId + ", " + r.Binding + "] " + msg + (r.ExpiresUtc.Length > 0 && s == ResponseStatus.Executed ? " (until " + r.ExpiresUtc + ")" : ""));
            return r;
        }

        private void Persist() { try { SiemUtil.Save(_statePath, _records); } catch (Exception ex) { SiemUtil.Log(_audit, "response", "AR_STATE_ERROR", _statePath, ex.Message); } }

        /// <summary>Ångrar en aktiv åtgärd.</summary>
        public bool Revert(string id) { return Undo(id, ResponseStatus.Reverted); }

        private bool Undo(string id, ResponseStatus end)
        {
            ResponseRecord r;
            lock (_lock) { r = _records.FirstOrDefault(x => x.Id == id); if (r == null || !r.IsActive) return false; }
            bool ok = false; string err = "";
            try
            {
                switch (r.Action)
                {
                    case ResponseAction.BlockIp: ok = _exec.UnblockIp(r.Handle, out err); break;
                    case ResponseAction.SuspendProcess:
                    {
                        var p = _exec.Inspect(r.Pid);
                        ok = p == null || p.StartTicks != r.ProcessStartTicks || _exec.Resume(r.Pid);
                        break;
                    }
                    case ResponseAction.QuarantineFile: ok = _exec.Restore(r.Handle); break;
                    case ResponseAction.TotalLockdown: ok = DeactivateLockdown != null && DeactivateLockdown(); break;
                }
            }
            catch (Exception ex) { err = ex.Message; }
            if (!ok)
            {
                string m = "Revert failed" + (string.IsNullOrEmpty(err) ? "" : ": " + err);
                if (r.Message != m) { r.Message = m; SiemUtil.Log(_audit, "response", "AR_REVERT_FAILED", r.Target, m); }
                return false;
            }
            r.EndedUtc = SiemUtil.Iso(Clock());
            Done(r, end, end == ResponseStatus.Expired ? "Time limit reached, action reverted" : "Action reverted");
            return true;
        }

        /// <summary>Återställer åtgärder vars tidsgräns passerat.</summary>
        public int ExpireDue()
        {
            var now = Clock();
            return GetActive().Where(r => !string.IsNullOrEmpty(r.ExpiresUtc) && SiemUtil.ParseIso(r.ExpiresUtc) <= now).Count(r => Undo(r.Id, ResponseStatus.Expired));
        }

        /// <summary>Låsningen avslutades på annat sätt: en gammal åtgärd får inte senare låsa upp en ny, manuell låsning.</summary>
        public void MarkLockdownEnded()
        {
            foreach (var r in GetActive().Where(x => x.Action == ResponseAction.TotalLockdown))
            {
                r.EndedUtc = SiemUtil.Iso(Clock());
                Done(r, ResponseStatus.Reverted, "The lockdown ended outside of the countermeasures");
            }
        }

        public int RevertAll() { return GetActive().Count(r => Revert(r.Id)); }
    }
}
