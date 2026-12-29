using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace HashaGoAiManager
{
    public static partial class SelfTests
    {
        private static FimEvent Fe(string path, string cat, FimChangeType t, int level, DateTime when)
        {
            return new FimEvent { Id = SiemUtil.NewId(), Path = path, Category = cat, Change = t, Level = level, TimeUtc = SiemUtil.Iso(when), Mitre = "T1547.001",
                ChangeText = t == FimChangeType.Added ? "Added" : t == FimChangeType.Deleted ? "Deleted" : "Modified" };
        }

        private static List<string> RuleHits(string ch, int id, params string[] kv)
        {
            var src = new MemoryLogSource();
            src.Add(ch, id, DateTime.UtcNow, kv);
            var eng = new LogRuleEngine(src, null, null, null);
            if (eng.Errors.Count > 0) throw new Exception(eng.Errors[0]);
            return eng.Evaluate(src.Events).Select(a => a.RuleId).ToList();
        }

        // === v3.1.1 (114–) ===
        private static void RunV311Tests(string tmpDir, Action<bool, string> A)
        {
            string root = Path.Combine(tmpDir, "v311");
            Directory.CreateDirectory(root);
            Func<string, string> none = p => null;
            Func<string, string> ms = p => "Microsoft Windows";
            const string legacy = "{\"version\":2,\"taken_unix\":1797610644,\"items\":{\"run:hkcu\\\\software\\\\microsoft\\\\windows\\\\currentversion\\\\run\\\\gammal\":{},\"startup:user:gammal.lnk\":{},\"svc:cdpusersvc_abf1243\":{},\"fw:x\":{}}}";
            try
            {
                Check(A, "114. Older baseline.json is converted to current keys", () =>
                {
                    var b = ThreatEngine.MigrateLegacy(legacy);
                    return b != null && b.Format == ThreatEngine.BaselineFormat && b.PersistenceIds.Count == 3 &&
                        b.PersistenceIds.Contains(PersistenceAuditor.BaselineKey("HKCU\\Run", "Gammal")) &&
                        b.PersistenceIds.Contains(PersistenceAuditor.BaselineKey("Startup (User)", "gammal.lnk")) &&
                        b.PersistenceIds.Contains(PersistenceAuditor.BaselineKey(PersistenceAuditor.ServiceSource, "CDPUserSvc_1a2b3c")) &&
                        b.PendingSources.Contains("Scheduled task") && !b.PendingSources.Contains("HKCU\\Run") &&
                        ThreatEngine.MigrateLegacy("{}") == null;
                });

                var entries = new List<string[]> { new[] { "HKCU\\Run", "Gammal" }, new[] { "HKCU\\Run", "Synk" }, new[] { "Scheduled task", "\\Uppgift" } };
                var pa = new PersistenceAuditor();
                pa.ScanOverride = keys => entries.Select(e => PersistenceAuditor.Evaluate(e[0], e[1], @"C:\Program Files\Verktyg\verktyg.exe", keys, none)).ToList();

                Check(A, "115. Migration saves baseline-v2.json, leaving the original and flagging new entries", () =>
                {
                    string d = Path.Combine(root, "mig"); Directory.CreateDirectory(d);
                    File.WriteAllText(Path.Combine(d, "baseline.json"), legacy);
                    var log = new AuditLog(d);
                    var r = new ThreatEngine(d).ScanWithBaseline(pa, log, null);
                    var again = new ThreatEngine(d);
                    return File.ReadAllText(Path.Combine(d, "baseline.json")) == legacy && again.CurrentBaseline != null && again.CurrentBaseline.PendingSources.Count == 0 &&
                        r.Count(x => x.IsNewSinceBaseline) == 1 && r[0].Name == "Synk" && r[0].RiskScore >= 45 && log.ReadAll().Any(x => x.action == "MIGRATE_BASELINE");
                });
                Check(A, "116. Missing baseline is created automatically and the next new record is flagged", () =>
                {
                    string d = Path.Combine(root, "auto"); Directory.CreateDirectory(d);
                    var log = new AuditLog(d);
                    var te = new ThreatEngine(d);
                    if (te.ScanWithBaseline(pa, log, null).Any(x => x.IsNewSinceBaseline)) return false;
                    entries.Add(new[] { "HKCU\\Run", "Senare" });
                    var r = te.ScanWithBaseline(pa, log, null);
                    return log.ReadAll().Any(x => x.action == "AUTO_BASELINE") && r.Count(x => x.IsNewSinceBaseline) == 1 && r[0].Name == "Senare";
                });
                Check(A, "117. Empty but active baseline flags entries and all scheduled tasks are remembered", () =>
                {
                    var sb = new StringBuilder();
                    for (int i = 0; i < 40; i++) sb.Append("\"PC\",\"\\T" + i + "\",\"\",\"\",\"\",\"\",\"\",\"\",\"cmd.exe /c exit\"\r\n");
                    var items = new List<PersistenceItem>(); var keys = new List<string>();
                    PersistenceAuditor.ParseScheduledTasksCsv(sb.ToString(), items, new HashSet<string>(), keys);
                    var set = new HashSet<string>(keys) { PersistenceAuditor.ActiveMarker };
                    var second = new List<PersistenceItem>();
                    PersistenceAuditor.ParseScheduledTasksCsv(sb.ToString(), second, set);
                    return keys.Count == 40 && !second.Any(x => x.IsNewSinceBaseline) &&
                        PersistenceAuditor.Evaluate("HKCU\\Run", "x", @"C:\a\b.exe", new HashSet<string> { PersistenceAuditor.ActiveMarker }, none).IsNewSinceBaseline;
                });

                var act = new HashSet<string> { PersistenceAuditor.ActiveMarker };
                Check(A, "118. New neutral autostart entry gets at least 45 and is weighted on behavior", () =>
                {
                    string args;
                    if (AutostartScoring.ExtractTarget(@"C:\Program Files\V\v.exe --tyst", out args) != @"C:\Program Files\V\v.exe" || args != "--tyst") return false;
                    var known = PersistenceAuditor.Evaluate("HKCU\\Run", "Synk", @"C:\Program Files\V\v.exe", null, ms);
                    var plain = PersistenceAuditor.Evaluate("HKCU\\Run", "Synk", @"C:\Program Files\V\v.exe", act, ms);
                    var temp = PersistenceAuditor.Evaluate("HKCU\\Run", "Synk", @"wscript.exe C:\Users\x\AppData\Local\Temp\s.vbs", act, ms);
                    var tun = PersistenceAuditor.Evaluate("HKCU\\Run", "Synk", @"C:\V\cloudflared.exe tunnel run", act, ms);
                    return known.RiskScore == 15 && plain.RiskScore == 45 && plain.RiskLevel == "medium" && temp.RiskScore == 80 && tun.RiskScore >= 80 && temp.Reason.Contains("script host");
                });
                Check(A, "119. Unsigned binary in new autostart entry scores higher than signed", () =>
                {
                    string f = Path.Combine(root, "verktyg.exe"); File.WriteAllText(f, "x");
                    var u = PersistenceAuditor.Evaluate("HKCU\\Run", "Synk", "\"" + f + "\"", act, none);
                    var s = PersistenceAuditor.Evaluate("HKCU\\Run", "Synk", "\"" + f + "\"", act, ms);
                    return u.RiskScore == s.RiskScore + 15 && u.Reason.Contains("Unsigned");
                });
                Check(A, "120. Catalog signature: Windows component accepted, unsigned file rejected", () =>
                {
                    string pub;
                    string f = Path.Combine(root, "osignerad.exe"); File.WriteAllText(f, "not signed " + Guid.NewGuid());
                    if (CatalogVerifier.Verify(f, out pub) || CatalogVerifier.CachedSigner(f) != null) return false;
                    if (!CatalogVerifier.IsMicrosoftSigner("Microsoft Windows") || CatalogVerifier.IsMicrosoftSigner("Microsoft Windows Hardware Compatibility Publisher") || CatalogVerifier.IsMicrosoftSigner("Microsoft Fake")) return false;
                    if (!SiemUtil.IsWindows) return true;
                    string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                    bool any = new[] { "svchost.exe", "cmd.exe", "kernel32.dll", "notepad.exe" }.Any(n => { string p; return CatalogVerifier.Verify(Path.Combine(sys, n), out p) && CatalogVerifier.IsMicrosoftSigner(p); });
                    return any && CatalogVerifier.IsMicrosoftSigner(CatalogVerifier.CachedSigner(Path.Combine(sys, @"WindowsPowerShell\v1.0\powershell.exe")));
                });
                Check(A, "121. Sigma rules for tunneling tools and reverse forwarding", () =>
                {
                    var a = BehaviorRules.CheckTunnel(new ProcessFinding { Name = "frpc.exe", CommandLine = "frpc.exe" });
                    var b = BehaviorRules.CheckTunnel(new ProcessFinding { Name = "ssh.exe", CommandLine = "ssh.exe -N -R 8080:localhost:80 test@example.invalid" });
                    var c = BehaviorRules.EvaluateTunnelEventXml(@"<EventData><Data Name='Image'>C:\x\cloudflared-windows-amd64.exe</Data><Data Name='CommandLine'>x</Data></EventData>");
                    return a != null && a.RuleId == "SIGMA-TUN-001" && a.MitreAtlas.Contains("T1572") && b != null && b.RuleId == "SIGMA-TUN-002" && c != null &&
                        BehaviorRules.CheckTunnel(new ProcessFinding { Name = "notepad.exe", CommandLine = "notepad.exe a.txt" }) == null &&
                        BehaviorRules.CheckTunnel(new ProcessFinding { Name = "ssh.exe", CommandLine = "ssh.exe test@example.invalid" }) == null;
                });
                Check(A, "122. Tunnel rules for the event log", () =>
                {
                    const string rev = "ssh.exe -N -R 8080:localhost:80 test@example.invalid";
                    return RuleHits(LogChannels.System, 7045, "ImagePath", @"C:\x\cloudflared.exe").Contains("HG-1035") &&
                        RuleHits(LogChannels.PowerShell, 4104, "ScriptBlockText", "ngrok http 8080").Contains("HG-3006") &&
                        RuleHits(LogChannels.Sysmon, 1, "Image", @"C:\x\frpc.exe", "CommandLine", "frpc.exe -c frpc.toml").Contains("HG-4006") &&
                        RuleHits(LogChannels.Security, 4688, "NewProcessName", @"C:\x\chisel.exe", "CommandLine", "chisel.exe client 192.0.2.1:80").Contains("HG-4008") &&
                        RuleHits(LogChannels.Sysmon, 1, "Image", @"C:\x\ssh.exe", "CommandLine", rev).Contains("HG-4009") &&
                        RuleHits(LogChannels.Security, 4688, "NewProcessName", @"C:\x\netsh.exe", "CommandLine", "netsh interface portproxy add v4tov4 listenport=80").Contains("HG-4013") &&
                        RuleHits(LogChannels.Sysmon, 1, "Image", @"C:\x\uppdatering.exe", "OriginalFileName", "ngrok.exe", "CommandLine", "uppdatering.exe").Contains("HG-4014") &&
                        RuleHits(LogChannels.Sysmon, 22, "QueryName", "abc.loca.lt", "Image", @"C:\x\a.exe").Contains("HG-4022") &&
                        !RuleHits(LogChannels.Sysmon, 1, "Image", @"C:\x\ssh.exe", "CommandLine", "ssh.exe test@example.invalid").Any(i => i == "HG-4009" || i == "HG-4006");
                });
                Check(A, "123. File changes become alerts HG-5001..5006", () =>
                {
                    var n = DateTime.UtcNow;
                    var ids = new[] { Fe("a", "Startup folder", FimChangeType.Added, 10, n), Fe("a", "Startup folder", FimChangeType.Modified, 10, n), Fe("a", "Startup folder", FimChangeType.Deleted, 10, n),
                        Fe("a", "HashaGO installation", FimChangeType.Modified, 12, n), Fe("a", "hosts file", FimChangeType.Modified, 10, n), Fe("a", "Custom folder", FimChangeType.Added, 7, n) }.Select(FimBridge.ToAlert).ToList();
                    return string.Join(",", ids.Select(a => a.RuleId).ToArray()) == "HG-5001,HG-5002,HG-5003,HG-5004,HG-5005,HG-5006" && ids.All(FimBridge.IsFim) && ids[0].Groups.Contains("persistens");
                });
                Check(A, "124. Active file changes count as High Risk and are logged as THREAT_FIM", () =>
                {
                    var n = DateTime.UtcNow;
                    var ev = new List<FimEvent> { Fe(@"C:\s\a.cmd", "Startup folder", FimChangeType.Added, 10, n), Fe(@"C:\s\b.cmd", "Startup folder", FimChangeType.Added, 10, n),
                        Fe(@"C:\s\b.cmd", "Startup folder", FimChangeType.Deleted, 10, n), Fe(@"C:\s\c.cmd", "Startup folder", FimChangeType.Added, 10, n.AddHours(-2)), Fe(@"C:\s\d.txt", "Custom folder", FimChangeType.Added, 7, n) };
                    var r = new ScanReport { FimAlerts = FimBridge.Active(ev, n) };
                    new ThreatEngine(root).Analyze(r, false);
                    var hi = DashboardFilters.Select(r, DashboardFilters.Hogrisk);
                    var log = new AuditLog(Path.Combine(root, "tl"));
                    var tl = new ThreatLogger();
                    return r.FimAlerts.Count == 1 && hi.Count == 1 && hi[0].TargetTab == "SIEM & Compliance" &&
                        tl.LogSiemAlerts(r.FimAlerts, log).Count == 1 && tl.LogSiemAlerts(r.FimAlerts, log).Count == 0 && log.ReadAll().Count(x => x.action == "THREAT_FIM") == 1;
                });
                Check(A, "125. Manual file scan gives quarantine in dry run and tunnel gives HG-6001", () =>
                {
                    string d = Path.Combine(root, "svit"), w = Path.Combine(root, "start");
                    Directory.CreateDirectory(d); Directory.CreateDirectory(w);
                    var fx = new FakeResponseExecutor();
                    using (var suite = new HashaGoSiemSuite(d, "", new AuditLog(d), null, new AppSettings(), new MemoryLogSource(), fx))
                    {
                        var cfg = new FimConfig(); cfg.Paths.Add(new FimPath { Path = w, Category = "Startup folder", Level = 10, Mitre = "T1547.001" });
                        suite.Fim.Configure(cfg);
                        suite.RunFastCycle();
                        File.WriteAllText(Path.Combine(w, "a.cmd"), "@exit"); File.WriteAllText(Path.Combine(w, "b.txt"), "x");
                        if (suite.ScanFimNow().Count != 2 || !suite.HasPendingFim) return false;
                        var rep = new ScanReport();
                        rep.Processes.Add(new ProcessFinding { Pid = 4242, Name = "frpc.exe", IsTunnel = true, ExePath = @"C:\x\frpc.exe" });
                        suite.UpdateScanReport(rep);
                        var c = suite.RunFastCycle();
                        var q = c.Responses.Where(x => x.Action == ResponseAction.QuarantineFile).ToList();
                        var sum = suite.GetSummary();
                        return !suite.HasPendingFim && c.Alerts.Count(FimBridge.IsFim) == 2 && c.Alerts.Count(a => a.RuleId == "HG-6001") == 1 &&
                            q.Count == 1 && q[0].Status == ResponseStatus.DryRun && q[0].Target.EndsWith("a.cmd") && sum.DryRunResponses == 1 && fx.Calls == 0 &&
                            suite.RunFastCycle().Alerts.Count == 0;
                    }
                });
                Check(A, "126. Saved countermeasures from v3.1.0 link to file integrity once", () =>
                {
                    var c = SiemUtil.FromJson<ActiveResponseConfig>("{\"Bindings\":[{\"Action\":4,\"RuleIds\":[\"HG-4040\"]}]}");
                    c.LinkFim();
                    bool linked = c.Bindings[0].RuleIds.Contains("HG-5001") && c.Bindings[0].RuleIds.Contains("HG-5002");
                    c.Bindings[0].RuleIds.Remove("HG-5001"); c.LinkFim();
                    return linked && !c.Bindings[0].RuleIds.Contains("HG-5001");
                });
                Check(A, "127. The McpManagementService exception requires exact path and Microsoft signature", () =>
                {
                    const string sys = @"C:\Windows\System32", img = @"C:\Windows\System32\svchost.exe -k McpManagementServiceGroup -p", dll = @"C:\Windows\System32\McpManagementService.dll";
                    return AutostartScoring.IsLegitWindowsMcpService("McpManagementService", img, dll, sys, ms) &&
                        !AutostartScoring.IsLegitWindowsMcpService("McpManagementService", img, dll, sys, none) &&
                        !AutostartScoring.IsLegitWindowsMcpService("McpManagementService", img, @"C:\Users\x\McpManagementService.dll", sys, ms) &&
                        !AutostartScoring.IsLegitWindowsMcpService("McpManagementService", @"C:\Temp\svchost.exe -k McpManagementServiceGroup -p", dll, sys, ms) &&
                        !AutostartScoring.IsLegitWindowsMcpService("McpServer", img, dll, sys, ms);
                });
                Check(A, "128. HG-3001 ignores environment reset but not other decoding", () =>
                {
                    const string env = "Set-Item -LiteralPath 'Env:FOO' -Value ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('YmFy')))\n";
                    return !RuleHits(LogChannels.PowerShell, 4104, "ScriptBlockText", env + "Invoke-Expression 'Get-Date'").Contains("HG-3001") &&
                        RuleHits(LogChannels.PowerShell, 4104, "ScriptBlockText", env + "IEX ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('eA==')))").Contains("HG-3001");
                });
                Check(A, "129. Own writes are logged as information, external changes raise alerts", () =>
                {
                    string d = Path.Combine(root, "egen"); Directory.CreateDirectory(d);
                    string f = Path.Combine(d, "settings.v2.json"); File.WriteAllText(f, "{}");
                    var log = new AuditLog(Path.Combine(root, "egenlogg"));
                    var cfg = new FimConfig(); cfg.Paths.Add(new FimPath { Path = f, Category = "HashaGO policy file" });
                    using (var fim = new FileIntegrityMonitor(Path.Combine(root, "egen-fim.json"), cfg, log))
                    {
                        fim.UpgradeMarkerPath = Path.Combine(root, "finns-inte.json");
                        fim.Scan();
                        SafeFile.WriteAtomic(f, Encoding.UTF8.GetBytes("{\"a\":1}"), null);
                        if (fim.Scan().Count != 0 || !log.ReadAll().Any(x => x.action == "FIM_OWN_WRITE")) return false;
                        File.WriteAllText(f, "{\"främmande\":true}");
                        return fim.Scan().Count == 1;
                    }
                });
                Check(A, "130. Upgrade token is only accepted with correct hash, version and time", () =>
                {
                    string d = Path.Combine(root, "inst"); Directory.CreateDirectory(d);
                    string exe = Path.Combine(d, "hashago-ai-manager.exe"), shaF = Path.Combine(d, "app.sha256"), other = Path.Combine(d, "annan.dll"), mk = Path.Combine(root, FimBridge.MarkerName);
                    File.WriteAllText(exe, "gammal"); File.WriteAllText(shaF, SiemUtil.Sha256File(exe) + "  hashago-ai-manager.exe");
                    var log = new AuditLog(Path.Combine(root, "upplog"));
                    var cfg = new FimConfig(); cfg.Paths.Add(new FimPath { Path = d, Category = "HashaGO installation", Level = 12, Recursive = false });
                    using (var fim = new FileIntegrityMonitor(Path.Combine(root, "upp-fim.json"), cfg, log))
                    {
                        fim.UpgradeMarkerPath = mk; fim.UpgradeInstallDir = d; fim.UpgradeRunningExe = exe;
                        fim.Scan();
                        string o = SiemUtil.Sha256File(exe);
                        File.WriteAllText(exe, "ny version"); File.WriteAllText(other, "x");
                        string nw = SiemUtil.Sha256File(exe);
                        File.WriteAllText(shaF, nw + "  hashago-ai-manager.exe");
                        var n = DateTime.UtcNow;
                        var e = Fe(exe, "HashaGO installation", FimChangeType.Modified, 12, n); e.BeforeSha256 = o; e.AfterSha256 = nw;
                        var evs = new List<FimEvent> { e };
                        var m = new UpgradeMarker { Version = AppMeta.Version, CreatedUtc = SiemUtil.Iso(n), OldExeSha256 = o, NewExeSha256 = nw };
                        m.Files[other] = SiemUtil.Sha256File(other);
                        if (FimBridge.MatchUpgrade(m, evs, d, exe, AppMeta.Version, "3.1.0", n).Count != 1) return false;
                        if (FimBridge.MatchUpgrade(m, evs, d, exe, AppMeta.Version, "3.1.0", n.AddHours(2)).Count != 0) return false;
                        if (FimBridge.MatchUpgrade(m, evs, d, exe, "9.9.9", "3.1.0", n).Count != 0) return false;
                        if (FimBridge.MatchUpgrade(m, evs, d, exe, AppMeta.Version, "9.9.9", n).Count != 0) return false;
                        SiemUtil.Save(mk, m);
                        var r = fim.Scan();
                        return r.Count == 1 && r[0].Path.EndsWith("annan.dll") && !File.Exists(mk) && log.ReadAll().Any(x => x.action == "FIM_UPGRADE");
                    }
                });
                Check(A, "131. List editor checks input and removed ignore doesn't give false alerts", () =>
                {
                    var z = new List<string>();
                    if (SiemLists.Parse(" a \r\n\r\nA\nb").Count != 2) return false;
                    if (SiemLists.ValidateIgnore(SiemLists.Parse("cache"), SiemLists.Parse(".dat")) != null) return false;
                    if (SiemLists.ValidateIgnore(SiemLists.Parse(".*"), z) == null || SiemLists.ValidateIgnore(SiemLists.Parse("("), z) == null || SiemLists.ValidateIgnore(z, SiemLists.Parse(".exe")) == null) return false;
                    if (SiemLists.ValidateAllow(SiemLists.Parse("192.0.2.0/24"), SiemLists.Parse("v.exe"), SiemLists.Parse(@"C:\V")) != null) return false;
                    if (SiemLists.ValidateAllow(SiemLists.Parse("192.0.2.0/99"), z, z) == null || SiemLists.ValidateAllow(z, z, SiemLists.Parse("relativ")) == null) return false;
                    string w = Path.Combine(root, "ign"); Directory.CreateDirectory(w);
                    File.WriteAllText(Path.Combine(w, "a.dat"), "x");
                    var c1 = new FimConfig(); c1.Paths.Add(new FimPath { Path = w }); c1.IgnoreExtensions.Add(".dat");
                    var c2 = new FimConfig(); c2.Paths.Add(new FimPath { Path = w });
                    string bp = Path.Combine(root, "ign.json");
                    using (var fim = new FileIntegrityMonitor(bp, c1, null))
                    {
                        fim.Scan(); fim.Configure(c2);
                        if (fim.AdoptUnignored(c1).Count != 0 || fim.BaselineCount != 1) return false;
                    }
                    using (var fim = new FileIntegrityMonitor(bp, c2, null)) return fim.Scan().Count == 0 && fim.BaselineCount == 1;
                });
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }
    }
}
