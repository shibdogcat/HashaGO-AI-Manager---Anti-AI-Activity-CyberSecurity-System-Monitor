using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace HashaGoAiManager
{
    /// <summary>Suite settings, saved in siem/siem-config.json.</summary>
    public class SiemSuiteConfig
    {
        public bool FimEnabled = true;
        public bool ScaEnabled = true;
        public bool InventoryEnabled = true;
        public bool VulnEnabled = true;
        public bool LogRulesEnabled = true;
        public bool FimRealtime = true;
        public int FimIntervalSeconds = 3600;
        public int MinAlertLevel = 3;
        public List<string> FimUserFolders = new List<string>();
        public List<string> FimIgnorePatterns = new List<string>();
        public List<string> FimIgnoreExtensions = new List<string>();
        public List<string> ExtraPythonRoots = new List<string>();
        public List<string> ExtraComfyRoots = new List<string>();
        public ActiveResponseConfig Response = ActiveResponseConfig.CreateDefault();
    }

    public class SiemCycleResult
    {
        public string TimeUtc = "";
        /// <summary>True if a similar cycle was already running and this one was skipped.</summary>
        public bool Skipped;
        public List<FimEvent> FimEvents = new List<FimEvent>();
        public List<RuleAlert> Alerts = new List<RuleAlert>();
        public List<ResponseRecord> Responses = new List<ResponseRecord>();
        public List<InventoryEvent> InventoryEvents = new List<InventoryEvent>();
        public List<VulnFinding> NewVulnerabilities = new List<VulnFinding>();
        public List<string> Errors = new List<string>();
    }

    public class SiemSummary
    {
        public int FimFiles, FimEvents;
        public int ScaScorePercent, ScaPassed, ScaFailed, ScaNotApplicable;
        public int Programs, ListeningPorts, Services, Users;
        public int Vulnerabilities, CriticalVulnerabilities, KevVulnerabilities;
        public int Alerts, HighAlerts, CriticalAlerts, HighestAlertLevel;
        public int ActiveResponses, DryRunResponses;
        public bool ResponseDryRun;
        public string LastFastCycleUtc = "", LastSlowCycleUtc = "", LastError = "", Text = "";
    }

    /// <summary>Collection point for file integrity, configuration review, inventory, vulnerabilities, log rules, actions and compliance.</summary>
    public class HashaGoSiemSuite : IDisposable
    {
        private readonly string _dataDir, _installDir, _dir, _cfgPath;
        private readonly AuditLog _audit;
        private readonly object _lock = new object();
        private int _fastBusy, _slowBusy;
        private readonly List<RuleAlert> _alerts = new List<RuleAlert>();
        private readonly List<InventoryEvent> _invEvents = new List<InventoryEvent>();
        private readonly List<FimEvent> _pendingFim = new List<FimEvent>();
        private List<VulnFinding> _vulns = new List<VulnFinding>();
        private HashSet<string> _seenVulns;
        private ScaReport _sca;
        private ScanReport _scan;
        private DateTime _lastFim = DateTime.MinValue;
        private string _lastFast = "", _lastSlow = "", _lastError = "";

        public SiemSuiteConfig Config { get; private set; }
        public FileIntegrityMonitor Fim { get; private set; }
        public ConfigAssessment Sca { get; private set; }
        public SystemInventory Inventory { get; private set; }
        public VulnerabilityDetector Vulnerabilities { get; private set; }
        public LogRuleEngine Rules { get; private set; }
        public ActiveResponse Response { get; private set; }
        /// <summary>Optional substitute source for the configuration assessment.</summary>
        public IScaProbe ScaProbe;
        public string StateDir { get { return _dir; } }
        public string VulnFeedPath { get { return Path.Combine(_dataDir, "vuln-feed.json"); } }
        public string RulesPath { get { return Path.Combine(_dataDir, "rules.local.json"); } }
        public string KevPath { get { return Path.Combine(_dir, "known_exploited_vulnerabilities.json"); } }

        public HashaGoSiemSuite(string dataDir, AuditLog audit, SignatureDb sigs, AppSettings settings)
            : this(dataDir, AppDomain.CurrentDomain.BaseDirectory, audit, sigs, settings, null, null) { }

        public HashaGoSiemSuite(string dataDir, string installDir, AuditLog audit, SignatureDb sigs, AppSettings settings, ILogEventSource logSource, IResponseExecutor executor)
        {
            _dataDir = dataDir; _installDir = installDir; _audit = audit;
            _dir = Path.Combine(dataDir, "siem");
            Directory.CreateDirectory(_dir);
            _cfgPath = Path.Combine(_dir, "siem-config.json");
            string err;
            Config = SiemUtil.Load<SiemSuiteConfig>(_cfgPath, out err) ?? new SiemSuiteConfig();
            if (err != null) { _lastError = err; SiemUtil.Log(audit, "siem", "SIEM_CONFIG_ERROR", _cfgPath, err); }
            if (Config.Response == null) Config.Response = ActiveResponseConfig.CreateDefault();
            Config.Response.LinkFim();

            Fim = new FileIntegrityMonitor(Path.Combine(_dir, "fim-baseline.json"), BuildFimConfig(), audit);
            Fim.OnEvents = ev => { lock (_pendingFim) _pendingFim.AddRange(ev); };
            if (!string.IsNullOrEmpty(installDir))
            {
                Fim.UpgradeMarkerPath = Path.Combine(_dir, FimBridge.MarkerName);
                Fim.UpgradeInstallDir = installDir;
                try { using (var me = System.Diagnostics.Process.GetCurrentProcess()) Fim.UpgradeRunningExe = me.MainModule.FileName; } catch { }
            }
            Sca = new ConfigAssessment();
            Inventory = new SystemInventory(Path.Combine(_dir, "inventory.json"), audit);
            if (Config.ExtraPythonRoots != null) Inventory.ExtraPythonRoots.AddRange(Config.ExtraPythonRoots);
            if (Config.ExtraComfyRoots != null) Inventory.ExtraComfyRoots.AddRange(Config.ExtraComfyRoots);
            Vulnerabilities = new VulnerabilityDetector();
            Vulnerabilities.LoadFeedFile(VulnFeedPath);
            Vulnerabilities.ImportKevFile(KevPath);
            _seenVulns = new HashSet<string>(SiemUtil.Load<List<string>>(Path.Combine(_dir, "vulns-seen.json")) ?? new List<string>());

            Rules = new LogRuleEngine(logSource ?? new WindowsLogSource(), Path.Combine(_dir, "log-bookmarks.json"), audit, sigs == null ? null : sigs.CloudAiBlockHosts);
            Rules.MinAlertLevel = Config.MinAlertLevel;
            Rules.LoadCustomRules(RulesPath);

            Response = new ActiveResponse(Path.Combine(_dir, "responses.json"), dataDir, Config.Response, executor ?? new WindowsResponseExecutor(dataDir, audit), audit, sigs);
            if (executor == null) Response.LoadNetworkProtection();
            ApplySettings(settings);
            foreach (var e in Vulnerabilities.Errors.Concat(Rules.Errors).Take(20)) { _lastError = e; SiemUtil.Log(audit, "siem", "SIEM_LOAD_ERROR", "", e); }
        }

        /// <summary>Protects the cluster controller and syslog server from blocking.</summary>
        public void ApplySettings(AppSettings s)
        {
            if (s == null) return;
            Response.ProtectHost(s.ClusterControllerHost, "klusterkontroller");
            if (s.SyslogEnabled) Response.ProtectHost(s.SyslogHost, "syslog-server");
        }

        private FimConfig BuildFimConfig()
        {
            var c = FileIntegrityMonitor.CreateDefaultConfig(_installDir, _dataDir, Config.FimUserFolders);
            c.Realtime = Config.FimRealtime;
            c.ScanIntervalSeconds = 0; // scheduling is managed by RunFastCycle
            if (Config.FimIgnorePatterns != null) c.IgnorePatterns.AddRange(Config.FimIgnorePatterns);
            if (Config.FimIgnoreExtensions != null) c.IgnoreExtensions.AddRange(Config.FimIgnoreExtensions);
            return c;
        }

        /// <summary>Saves and applies Config. The interface should require Admin-PIN before the call.</summary>
        public void SaveConfig()
        {
            Config.Response = Response.Config;
            SiemUtil.Save(_cfgPath, Config);
            bool running = _started;
            Fim.Stop();
            Fim.Configure(BuildFimConfig());
            Rules.MinAlertLevel = Config.MinAlertLevel;
            if (running && Config.FimEnabled) Fim.Start();
            SiemUtil.Log(_audit, "siem", "SIEM_CONFIG_SAVED", _cfgPath, "Actions: " + (Response.Config.Enabled ? (Response.Config.DryRun ? "dry run" : "live mode") : "off"));
        }

        /// <summary>Starts real-time monitoring of files.</summary>
        private volatile bool _started;
        public void Start() { _started = true; if (Config.FimEnabled) Fim.Start(); }
        public void Stop() { _started = false; Fim.Stop(); }
        public void Dispose() { Stop(); }

        private void Step(SiemCycleResult r, string name, Action a)
        {
            try { a(); }
            catch (Exception ex)
            {
                string m = name + ": " + ex.Message;
                r.Errors.Add(m);
                if (m != _lastError) SiemUtil.Log(_audit, "siem", "SIEM_ERROR", name, ex.Message);
                _lastError = m;
            }
        }

        /// <summary>Fast cycle (about 10-60 s): log rules, actions, expired actions and file integrity.</summary>
        public SiemCycleResult RunFastCycle()
        {
            var r = new SiemCycleResult { TimeUtc = SiemUtil.Iso(DateTime.UtcNow) };
            if (Interlocked.CompareExchange(ref _fastBusy, 1, 0) != 0) { r.Skipped = true; return r; }
            try
            {
                Step(r, "Actions", () => Response.ExpireDue());
                if (Config.LogRulesEnabled)
                {
                    Step(r, "Log rules", () => r.Alerts = Rules.Poll());
                    Keep(_alerts, r.Alerts, 2000);
                    Step(r, "Actions", () => { foreach (var a in r.Alerts) r.Responses.AddRange(Response.Handle(a)); });
                }
                if (Config.FimEnabled)
                {
                    lock (_pendingFim) { r.FimEvents.AddRange(_pendingFim); _pendingFim.Clear(); }
                    if ((DateTime.UtcNow - _lastFim).TotalSeconds >= Math.Max(30, Config.FimIntervalSeconds))
                    {
                        _lastFim = DateTime.UtcNow;
                        Step(r, "File integrity", () => r.FimEvents.AddRange(Fim.Scan()));
                    }
                }
                // v3.1.1: file changes become alerts and feed counters, the threat log and countermeasures.
                if (r.FimEvents.Count > 0)
                {
                    var fa = r.FimEvents.Where(e => e.Level > 0 && e.Level >= Math.Max(1, Config.MinAlertLevel)).OrderByDescending(e => e.Level).Take(200).Select(FimBridge.ToAlert).ToList();
                    r.Alerts = r.Alerts.Concat(fa).ToList();
                    Keep(_alerts, fa, 2000);
                    Step(r, "Actions", () => { foreach (var a in fa.Take(25)) r.Responses.AddRange(Response.Handle(a)); });
                }
                if (Config.LogRulesEnabled) Step(r, "Tunnel rules", () =>
                {
                    var ta = LiveTunnelAlerts();
                    if (ta.Count == 0) return;
                    r.Alerts = r.Alerts.Concat(ta).ToList();
                    Keep(_alerts, ta, 2000);
                    foreach (var a in ta) r.Responses.AddRange(Response.Handle(a));
                });
                _lastFast = r.TimeUtc;
            }
            finally { Interlocked.Exchange(ref _fastBusy, 0); }
            return r;
        }

        public bool HasPendingFim { get { lock (_pendingFim) return Config.FimEnabled && _pendingFim.Count > 0; } }

        /// <summary>Changes the ignore list. Files no longer ignored are silently added to the baseline.</summary>
        public void SetFimIgnore(List<string> patterns, List<string> extensions)
        {
            if (Config.FimEnabled && Fim.HasBaseline) ScanFimNow();
            var oldCfg = Fim.Config;
            Config.FimIgnorePatterns = patterns;
            Config.FimIgnoreExtensions = extensions;
            SaveConfig();
            if (Fim.HasBaseline)
            {
                var ev = Fim.AdoptUnignored(oldCfg);
                lock (_pendingFim) _pendingFim.AddRange(ev);
            }
            SiemUtil.Log(_audit, "fim", "FIM_IGNORE_CHANGED", _cfgPath, patterns.Count + " patterns, " + extensions.Count + " file extensions: " + SiemUtil.Cut(string.Join(" ; ", patterns.Concat(extensions).ToArray()), 600));
        }

        /// <summary>Manual file scan whose findings also go to alarms and countermeasures.</summary>
        public List<FimEvent> ScanFimNow()
        {
            var ev = Fim.Scan("manual");
            lock (_pendingFim) _pendingFim.AddRange(ev);
            return ev;
        }

        public const string LiveChannel = "Process monitoring";
        private readonly HashSet<string> _liveSeen = new HashSet<string>();

        /// <summary>Tunnel processes from the usual scan, so that they can be seen in SIEM even without Sysmon and admin rights.</summary>
        private List<RuleAlert> LiveTunnelAlerts()
        {
            ScanReport s; lock (_lock) s = _scan;
            var l = new List<RuleAlert>();
            if (s == null || s.Processes == null || Config.MinAlertLevel > 10) return l;
            foreach (var p in s.Processes)
            {
                if (p == null || !p.IsTunnel || p.IsSelfProtected || (p.Decision != null && p.Decision.Status == EffectiveStatus.Allowlisted)) continue;
                if (!_liveSeen.Add(p.Pid + "|" + p.StartTicks + "|" + p.Name)) continue;
                var now = DateTime.UtcNow;
                var a = new RuleAlert { Id = SiemUtil.NewId(), TimeUtc = SiemUtil.Iso(now), EventTicks = now.Ticks, RuleId = "HG-6001", Level = 10, Severity = SiemUtil.Severity(10),
                    Channel = LiveChannel, Computer = Environment.MachineName, Description = "Tunnel tool is running", Pid = p.Pid, ProcessName = p.Name ?? "", ProcessPath = p.ExePath ?? "",
                    Details = SiemUtil.Cut((p.Reason ?? "") + " | " + (p.CommandLine ?? ""), 400) };
                a.Mitre.Add("T1572"); a.Mitre.Add("T1090");
                a.Groups.Add("process"); a.Groups.Add("tunnel");
                l.Add(a);
            }
            if (_liveSeen.Count > 5000) _liveSeen.Clear();
            return l;
        }

        /// <summary>Slow cycle (about once per hour to once per day): inventory, vulnerabilities and configuration assessment.</summary>
        public SiemCycleResult RunSlowCycle()
        {
            var r = new SiemCycleResult { TimeUtc = SiemUtil.Iso(DateTime.UtcNow) };
            if (Interlocked.CompareExchange(ref _slowBusy, 1, 0) != 0) { r.Skipped = true; return r; }
            try
            {
                if (Config.InventoryEnabled)
                {
                    Step(r, "Inventory", () => { r.InventoryEvents = Inventory.Refresh(); r.Errors.AddRange(Inventory.Current.Errors); });
                    Keep(_invEvents, r.InventoryEvents, 1000);
                }
                if (Config.VulnEnabled && Inventory.Current != null) Step(r, "Vulnerabilities", () =>
                {
                    var v = Vulnerabilities.Scan(Inventory.Current);
                    var now = new HashSet<string>();
                    foreach (var f in v)
                    {
                        string k = f.Cve + "|" + f.InstalledName + "|" + f.InstalledVersion;
                        now.Add(k);
                        if (!_seenVulns.Contains(k)) r.NewVulnerabilities.Add(f);
                    }
                    foreach (var f in r.NewVulnerabilities.Take(100))
                        SiemUtil.Log(_audit, "vuln", f.Kev ? "VULN_KEV" : "VULN_FOUND", f.Cve, "[CVSS " + f.Cvss.ToString("0.0", CultureInfo.InvariantCulture) + "] " + f.InstalledName + " " + f.InstalledVersion + ": " + f.Title);
                    _seenVulns = now;
                    SiemUtil.Save(Path.Combine(_dir, "vulns-seen.json"), now.ToList());
                    lock (_lock) _vulns = v;
                });
                if (Config.ScaEnabled) Step(r, "Configuration assessment", () =>
                {
                    var s = ScaProbe == null ? Sca.Run() : Sca.Run(ScaProbe);
                    bool changed = _sca == null || _sca.Summary != s.Summary;
                    lock (_lock) _sca = s;
                    if (changed) SiemUtil.Log(_audit, "sca", "SCA_RESULT", s.PolicyName, s.Summary);
                });
                _lastSlow = r.TimeUtc;
            }
            finally { Interlocked.Exchange(ref _slowBusy, 0); }
            return r;
        }

        private void Keep<T>(List<T> l, List<T> add, int max) { lock (_lock) { l.AddRange(add); if (l.Count > max) l.RemoveRange(0, l.Count - max); } }

        public void RecordExternalAlert(RuleAlert alert) { if (alert == null) return; Keep(_alerts, new List<RuleAlert> { alert }, 2000); }
        public List<RuleAlert> GetAlerts() { lock (_lock) return _alerts.ToList(); }
        public List<InventoryEvent> GetInventoryEvents() { lock (_lock) return _invEvents.ToList(); }
        public List<VulnFinding> GetVulnerabilities() { lock (_lock) return _vulns.ToList(); }
        public ScaReport GetScaReport() { lock (_lock) return _sca; }

        /// <summary>Handing over the latest scan report from the main program to the compliance view.</summary>
        public void UpdateScanReport(ScanReport report) { lock (_lock) _scan = report; }

        public ComplianceReport GetComplianceReport()
        {
            ScanReport s; lock (_lock) s = _scan;
            return ComplianceDashboard.Build(new ComplianceInput { Scan = s, Fim = Fim.GetEvents(), Sca = GetScaReport(), Vulnerabilities = GetVulnerabilities(), Alerts = GetAlerts().Where(a => !FimBridge.IsFim(a) && a.Channel != LiveChannel).ToList(), Inventory = GetInventoryEvents() });
        }

        public void ExportReportHtml(string path) { ComplianceDashboard.ExportHtml(GetComplianceReport(), path); }
        public void ExportReportCsv(string path) { ComplianceDashboard.ExportCsv(GetComplianceReport(), path); }

        /// <summary>Importing a CISA KEV file and saving a copy. Returns the number of CVEs.</summary>
        public int ImportKev(string path)
        {
            int n = Vulnerabilities.ImportKevFile(path);
            if (n > 0)
            {
                if (!string.Equals(Path.GetFullPath(path), Path.GetFullPath(KevPath), StringComparison.OrdinalIgnoreCase)) SafeFile.WriteAtomic(KevPath, File.ReadAllBytes(path), null);
                SiemUtil.Log(_audit, "vuln", "KEV_IMPORTED", path, n + " CVEs, catalog " + Vulnerabilities.KevVersion);
            }
            return n;
        }

        public SiemSummary GetSummary()
        {
            var s = new SiemSummary { FimFiles = Fim.BaselineCount, FimEvents = Fim.GetEvents().Count, LastFastCycleUtc = _lastFast, LastSlowCycleUtc = _lastSlow, LastError = _lastError };
            var sca = GetScaReport();
            if (sca != null) { s.ScaScorePercent = sca.ScorePercent; s.ScaPassed = sca.Passed; s.ScaFailed = sca.Failed; s.ScaNotApplicable = sca.NotApplicable; }
            var inv = Inventory.Current;
            if (inv != null) { s.Programs = inv.Programs.Count; s.ListeningPorts = inv.Ports.Count; s.Services = inv.Services.Count; s.Users = inv.Users.Count; }
            var v = GetVulnerabilities();
            s.Vulnerabilities = v.Count; s.CriticalVulnerabilities = v.Count(x => x.Cvss >= 9); s.KevVulnerabilities = v.Count(x => x.Kev);
            var a = GetAlerts();
            s.Alerts = a.Count; s.HighAlerts = a.Count(x => x.Level >= 10); s.CriticalAlerts = a.Count(x => x.Level >= 12);
            s.HighestAlertLevel = a.Count == 0 ? 0 : a.Max(x => x.Level);
            s.ActiveResponses = Response.GetActive().Count;
            s.DryRunResponses = Response.GetHistory().Count(x => x.Status == ResponseStatus.DryRun);
            s.ResponseDryRun = Response.Config.DryRun;
            s.Text = "Configuration " + (sca == null ? "not assessed" : s.ScaScorePercent + " %") + " · " + s.Vulnerabilities + " vulnerabilities (" + s.KevVulnerabilities + " actively exploited) · " + s.HighAlerts + " severe alerts · " + s.FimEvents + " file changes";
            return s;
        }
    }
}
