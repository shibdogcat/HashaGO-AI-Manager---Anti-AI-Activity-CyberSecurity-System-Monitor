using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace HashaGoAiManager
{
    public class ThreatEngine
    {
        private readonly string _baselinePath, _legacyPath;
        private readonly object _bLock = new object();
        private readonly HashSet<string> _probeFailed = new HashSet<string>();
        public const int BaselineFormat = 3;

        public BaselineSnapshot CurrentBaseline { get; private set; }

        public ThreatEngine(string baseDir)
        {
            _baselinePath = Path.Combine(baseDir, "baseline-v2.json");
            _legacyPath = Path.Combine(baseDir, "baseline.json");
            LoadBaseline();
        }

        private void LoadBaseline()
        {
            try
            {
                if (File.Exists(_baselinePath))
                    CurrentBaseline = SiemUtil.FromJson<BaselineSnapshot>(File.ReadAllText(_baselinePath, Encoding.UTF8));
            }
            catch { CurrentBaseline = null; }
            var b = CurrentBaseline;
            if (b != null)
            {
                if (b.ProcessIds == null) b.ProcessIds = new List<string>();
                if (b.PersistenceIds == null) b.PersistenceIds = new List<string>();
                if (b.ShadowAiIds == null) b.ShadowAiIds = new List<string>();
                if (b.PendingSources == null) b.PendingSources = new List<string>();
                b.PersistenceIds = b.PersistenceIds.Where(x => x != null).Select(LegacyTerms.MapBaselineKey).ToList();
                b.PendingSources = b.PendingSources.Select(LegacyTerms.Map).ToList();
                b.Origin = LegacyTerms.Map(b.Origin);
            }
        }

        private void Store(BaselineSnapshot b)
        {
            SiemUtil.Save(_baselinePath, b);
            CurrentBaseline = b;
        }

        public void SaveBaseline(ScanReport report, AuditLog audit) { SaveBaseline(report, audit, null); }

        public void SaveBaseline(ScanReport report, AuditLog audit, PersistenceAuditor auditor)
        {
            if (report == null) return;
            lock (_bLock)
            {
                var ids = report.Persistence.Select(p => PersistenceAuditor.BaselineKey(p.Source, p.Name));
                if (auditor != null) ids = ids.Concat(auditor.LastAllServiceKeys);
                var b = new BaselineSnapshot
                {
                    CreatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                    ProcessIds = report.Processes.Select(p => p.Id).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                    PersistenceIds = ids.Distinct().ToList(),
                    ShadowAiIds = report.ShadowAi.Select(s => s.Id).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                    Format = BaselineFormat,
                    Origin = "Saved manually",
                    PendingSources = auditor == null ? new List<string> { PersistenceAuditor.ServiceSource, "Scheduled task" } : auditor.LastFailedSources.ToList()
                };
                Store(b);
                if (audit != null)
                    audit.Append("baseline", "SAVE_BASELINE", "SYSTEM",
                        "New baseline saved (" + b.ProcessIds.Count + " processes, " + b.PersistenceIds.Count + " persistence records, " + b.ShadowAiIds.Count + " Shadow-AI).");
            }
        }

        public HashSet<string> GetBaselinePersistenceSet()
        {
            var b = CurrentBaseline;
            if (b == null || b.PersistenceIds == null)
                return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var set = new HashSet<string>(b.PersistenceIds, StringComparer.OrdinalIgnoreCase);
            if (b.Format >= BaselineFormat) set.Add(PersistenceAuditor.ActiveMarker);
            return set;
        }

        /// <summary>Translates a key in the older baseline.json to the current format. Null if the key does not apply to autostart.</summary>
        public static string MapLegacyKey(string key, out string source)
        {
            source = null;
            string k = (key ?? "").ToLowerInvariant();
            if (k.StartsWith("run:"))
            {
                var m = System.Text.RegularExpressions.Regex.Match(k, @"^run:(hkcu|hklm|hkey_current_user|hkey_local_machine)\\software\\microsoft\\windows\\currentversion\\(run|runonce)\\(.+)$");
                if (!m.Success) return null;
                source = (m.Groups[1].Value == "hkcu" || m.Groups[1].Value == "hkey_current_user" ? "HKCU" : "HKLM") + "\\" + (m.Groups[2].Value == "run" ? "Run" : "RunOnce");
                return PersistenceAuditor.BaselineKey(source, m.Groups[3].Value);
            }
            if (k.StartsWith("startup:user:")) { source = "Startup (User)"; return PersistenceAuditor.BaselineKey(source, k.Substring(13)); }
            if (k.StartsWith("startup:all:") || k.StartsWith("startup:common:")) { source = "Startup (All users)"; return PersistenceAuditor.BaselineKey(source, k.Substring(k.IndexOf(':', 8) + 1)); }
            if (k.StartsWith("svc:")) { source = PersistenceAuditor.ServiceSource; return PersistenceAuditor.BaselineKey(source, k.Substring(4)); }
            return null;
        }

        /// <summary>Reads the older baseline.json without changing it. Sources missing there are filled with the current state.</summary>
        public static BaselineSnapshot MigrateLegacy(string json)
        {
            var root = SiemUtil.Json().DeserializeObject(json) as Dictionary<string, object>;
            object o;
            if (root == null || !root.TryGetValue("items", out o)) return null;
            var items = o as Dictionary<string, object>;
            if (items == null) return null;
            var ids = new HashSet<string>();
            var covered = new HashSet<string>();
            var procs = new List<string>();
            foreach (var k in items.Keys)
            {
                string src;
                string id = MapLegacyKey(k, out src);
                if (id == null) { if (k.StartsWith("proc:", StringComparison.OrdinalIgnoreCase)) procs.Add(k); continue; }
                ids.Add(id);
                if (src.Contains("\\Run")) covered.UnionWith(new[] { "HKCU\\Run", "HKCU\\RunOnce", "HKLM\\Run", "HKLM\\RunOnce" });
                else if (src.StartsWith("Startup")) covered.UnionWith(new[] { "Startup (User)", "Startup (All users)" });
                else covered.Add(src);
            }
            if (ids.Count == 0) return null;
            string created = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            try { if (root.TryGetValue("taken_unix", out o)) created = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(Convert.ToDouble(o)).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"); } catch { }
            return new BaselineSnapshot
            {
                CreatedAt = created, ProcessIds = procs, PersistenceIds = ids.ToList(), Format = BaselineFormat,
                Origin = "Migrated from legacy baseline.json",
                PendingSources = PersistenceAuditor.AllSources.Where(s => !covered.Contains(s)).ToList()
            };
        }

        /// <summary>
        /// v3.1.1: scans autostart and ensures that there is always a valid baseline.
        /// Older formats are migrated; a missing baseline is created automatically on the first scan.
        /// </summary>
        public List<PersistenceItem> ScanWithBaseline(PersistenceAuditor auditor, AuditLog audit, string ownExe)
        {
            lock (_bLock)
            {
                string action = null;
                var b = CurrentBaseline;
                if (b == null || b.Format < BaselineFormat)
                {
                    if (b != null && b.PersistenceIds.Count > 0)
                    {
                        // v3.1.0 saved only one selection of services.
                        b.PersistenceIds = b.PersistenceIds.Select(k => { int i = k.IndexOf("::"); return i > 0 && k.Substring(0, i) == PersistenceAuditor.ServiceSource.ToLowerInvariant() ? PersistenceAuditor.BaselineKey(PersistenceAuditor.ServiceSource, k.Substring(i + 2)) : k; }).Distinct().ToList();
                        b.PendingSources = new List<string> { PersistenceAuditor.ServiceSource, "Scheduled task" };
                        b.Format = BaselineFormat; b.Origin = "Upgraded from v3.1.0";
                        action = "MIGRATE_BASELINE";
                    }
                    else
                    {
                        b = null;
                        try { if (File.Exists(_legacyPath)) b = MigrateLegacy(File.ReadAllText(_legacyPath, Encoding.UTF8)); } catch { b = null; }
                        if (b != null) action = "MIGRATE_BASELINE";
                        else
                        {
                            b = new BaselineSnapshot { CreatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), Format = BaselineFormat, Origin = "Automatically created on first scan", PendingSources = PersistenceAuditor.AllSources.ToList() };
                            action = "AUTO_BASELINE";
                        }
                    }
                    CurrentBaseline = b;
                }
                bool dirty = action != null;
                List<PersistenceItem> items;
                var pending = new HashSet<string>(b.PendingSources);
                if (pending.Any(s => !_probeFailed.Contains(s)))
                {
                    var probe = auditor.ScanDeepPersistence(new HashSet<string>());
                    var ids = new HashSet<string>(b.PersistenceIds, StringComparer.OrdinalIgnoreCase);
                    foreach (var s in pending)
                    {
                        if (auditor.LastFailedSources.Contains(s)) { _probeFailed.Add(s); continue; } // try again on next startup
                        foreach (var p in probe) if (p.Source == s) ids.Add(PersistenceAuditor.BaselineKey(p.Source, p.Name));
                        string prefix = s.ToLowerInvariant() + "::";
                        ids.UnionWith(auditor.LastAllServiceKeys.Where(k => k.StartsWith(prefix)));
                        b.PendingSources.Remove(s);
                        dirty = true;
                    }
                    b.PersistenceIds = ids.ToList();
                }
                items = auditor.ScanDeepPersistence(GetBaselinePersistenceSet());
                var result = new List<PersistenceItem>();
                foreach (var p in items)
                {
                    if (p.IsNewSinceBaseline && (b.PendingSources.Contains(p.Source) || AutostartScoring.IsOwnProgram(p.Source, p.Command, ownExe)))
                    {
                        if (!b.PendingSources.Contains(p.Source)) { b.PersistenceIds.Add(PersistenceAuditor.BaselineKey(p.Source, p.Name)); dirty = true; }
                        if (p.Source == "PowerShell profile")
                        {
                            p.IsNewSinceBaseline = false;
                            if (p.RiskScore < 75) { p.RiskScore = 25; p.RiskLevel = "low"; p.Reason = ""; } else p.Reason = "Suspicious profile content";
                            result.Add(p);
                        }
                        else result.Add(PersistenceAuditor.Evaluate(p.Source, p.Name, p.Command, null, CatalogVerifier.CachedSigner));
                    }
                    else result.Add(p);
                }
                if (dirty)
                {
                    try { Store(b); } catch (Exception ex) { SiemUtil.Log(audit, "baseline", "BASELINE_ERROR", _baselinePath, ex.Message); }
                }
                if (action != null)
                    SiemUtil.Log(audit, "baseline", action, _baselinePath, b.Origin + ": " + b.PersistenceIds.Count + " autostart entries. New Run keys, autostart files and services are flagged from now on.");
                return result.OrderByDescending(p => p.IsNewSinceBaseline).ThenByDescending(p => p.RiskScore).ToList();
            }
        }

        public const int RemoteAlertThreshold = 30; // each remote process receives at least 30 points

        public void Analyze(ScanReport report, bool totalLockdownActive)
        {
            if (report == null) return;
            report.Alerts.Clear();

            report.ActiveCameraUsers = report.Privacy != null ? report.Privacy.ActiveCameraApps.Count : 0;
            report.ActiveMicUsers = report.Privacy != null ? report.Privacy.ActiveMicApps.Count : 0;

            int maxScore = 0;

            foreach (var p in report.Processes)
            {
                if (p.RiskScore > maxScore) maxScore = p.RiskScore;

                if (p.IsAi && !p.IsSigned && p.RiskScore >= 50)
                {
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = "HIGH",
                        Category = "Unsigned AI",
                        Title = "Unsigned AI process: " + p.Name + " (PID " + p.Pid + ")",
                        Details = "Path: " + p.ExePath + " | Parent: " + p.ParentName + " | " + p.Reason,
                        MitreAtlas = "AML.T0011",
                        OwaspTag = "LLM04",
                        Score = p.RiskScore
                    });
                }

                bool allowedClean = DashboardFilters.IsAllowlistedWithoutIntegrityIssue(p);

                if (p.IsAi && !allowedClean && (report.ActiveCameraUsers > 0 || report.ActiveMicUsers > 0) && !totalLockdownActive)
                {
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = "MEDIUM",
                        Category = "Integrity",
                        Title = "Camera/Microphone active while AI is running (" + p.Name + ")",
                        Details = "Active camera users: " + report.ActiveCameraUsers + ", microphone: " + report.ActiveMicUsers + ".",
                        MitreAtlas = "AML.T0126",
                        OwaspTag = "LLM02",
                        Score = 62,
                        SourceProcessName = p.Name,
                        SourcePid = p.Pid
                    });
                }

                // Integrity problems (tunnels, masquerading, binary hash changed) are NEVER silenced by allowlist.
                if (p.IsTunnel || (p.IsRemoteAccess && !allowedClean && p.RiskScore >= RemoteAlertThreshold))
                {
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = p.IsTunnel ? "CRITICAL" : (p.RiskScore >= 45 ? "HIGH" : "MEDIUM"),
                        Category = p.IsTunnel ? "Reverse Tunnel" : "Remote access",
                        Title = (p.IsTunnel ? "Tunnel tool active: " : "Remote access tool active: ") + p.Name + " (PID " + p.Pid + ")",
                        Details = p.Reason + " | Path: " + p.ExePath,
                        MitreAtlas = "AML.T0072",
                        OwaspTag = "ASI07",
                        Score = p.RiskScore,
                        SourceProcessName = p.Name,
                        SourcePid = p.Pid
                    });
                }
                if (p.Category == "spoofing")
                {
                    report.Alerts.Add(new ThreatAlert { Timestamp = DateTime.Now, Severity = "HIGH", Category = "Masquerading", Title = "Masquerading system process: " + p.Name + " (PID " + p.Pid + ")", Details = "Path: " + p.ExePath, MitreAtlas = "AML.T0074", OwaspTag = "ASI03", Score = p.RiskScore, SourceProcessName = p.Name, SourcePid = p.Pid });
                }
                if (p.HashChangedSinceAllow)
                {
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = "CRITICAL",
                        Category = "Binary Integrity",
                        Title = "Allowlisted binary changed (SHA-256 mismatch): " + p.Name + " (PID " + p.Pid + ")",
                        Details = "The executable SHA-256 differs from when the allowlist rule was saved. Path: " + p.ExePath,
                        MitreAtlas = "AML.T0010",
                        OwaspTag = "ASI03",
                        Score = 90,
                        SourceProcessName = p.Name,
                        SourcePid = p.Pid
                    });
                }
            }

            var allowlistedPids = new HashSet<int>(report.Processes.Where(DashboardFilters.IsAllowlistedWithoutIntegrityIssue).Select(p => p.Pid));
            foreach (var n in report.Network)
            {
                bool netAllowed = allowlistedPids.Contains(n.Pid) || (n.Decision != null && n.Decision.Status == EffectiveStatus.Allowlisted);
                if (!netAllowed && n.RiskScore > maxScore) maxScore = n.RiskScore;
                if (n.IsTunnel)
                {
                    if (n.RiskScore > maxScore) maxScore = n.RiskScore;
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = "CRITICAL",
                        Category = "Reverse Tunnel",
                        Title = "Reverse tunnel active: " + n.ProcessName + " (" + n.Protocol + " :" + n.LocalPort + ")",
                        Details = n.EndpointLabel,
                        MitreAtlas = n.MitreAtlas ?? "AML.T0072",
                        OwaspTag = n.OwaspTag ?? "ASI07",
                        Score = n.RiskScore,
                        SourceProcessName = n.ProcessName,
                        SourcePid = n.Pid
                    });
                }
                else if (n.IsLanExposed && !netAllowed)
                {
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = "HIGH",
                        Category = "Exposed AI port",
                        Title = "AI port " + n.LocalPort + " (" + n.Protocol + ") exposed on " + n.LocalAddress + " (" + n.ProcessName + ")",
                        Details = "The service listens on all NICs instead of 127.0.0.1/::1.",
                        MitreAtlas = n.MitreAtlas ?? "AML.T0132",
                        OwaspTag = n.OwaspTag ?? "ASI05",
                        Score = n.RiskScore,
                        SourceProcessName = n.ProcessName,
                        SourcePid = n.Pid
                    });
                }
            }

            foreach (var m in report.Models)
            {
                if (m.RiskScore > maxScore) maxScore = m.RiskScore;
                if (m.RiskScore >= 55)
                {
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = m.RiskScore >= 85 ? "CRITICAL" : "HIGH",
                        Category = "Malicious AI model",
                        Title = m.Format + " threat in " + m.FileName,
                        Details = m.Details,
                        MitreAtlas = m.MitreAtlas ?? "AML.T0010",
                        OwaspTag = m.OwaspTag ?? "LLM04",
                        Score = m.RiskScore
                    });
                }
            }

            foreach (var mcp in report.McpConfigs)
            {
                if (mcp.RiskScore > maxScore) maxScore = mcp.RiskScore;
                if (mcp.IsRugPull || mcp.RiskScore >= 55)
                {
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = mcp.IsRugPull || mcp.RiskScore >= 80 ? "CRITICAL" : "HIGH",
                        Category = mcp.IsRugPull ? "MCP Rug-Pull" : "MCP-risk",
                        Title = (mcp.IsRugPull ? "RUG-PULL: " : "MCP warning: ") + mcp.ServerName,
                        Details = mcp.Details + " (" + mcp.ConfigPath + ")",
                        MitreAtlas = mcp.MitreAtlas ?? (mcp.IsRugPull ? "AML.T0109" : "AML.T0110"),
                        OwaspTag = mcp.OwaspTag ?? "MCP-03",
                        Score = mcp.RiskScore
                    });
                }
            }

            foreach (var b in report.BehaviorAlerts)
            {
                if (b.RiskScore > maxScore) maxScore = b.RiskScore;
                report.Alerts.Add(new ThreatAlert
                {
                    Timestamp = DateTime.Now,
                    Severity = b.RiskScore >= 85 ? "CRITICAL" : "HIGH",
                    Category = b.RuleId,
                    Title = b.RuleName + ": " + b.ProcessName,
                    Details = b.Details,
                    MitreAtlas = b.MitreAtlas ?? "AML.T0050",
                    OwaspTag = b.OwaspTag ?? "ASI02",
                    Score = b.RiskScore
                });
            }

            foreach (var p in report.Persistence)
            {
                if (p.IsNewSinceBaseline || p.RiskScore >= 70)
                {
                    if (p.RiskScore > maxScore) maxScore = p.RiskScore;
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = p.RiskScore >= 75 ? "HIGH" : "MEDIUM",
                        Category = "Persistence",
                        Title = (p.IsNewSinceBaseline ? "New persistence record: " : "Risky persistence: ") + p.Name + " (" + p.Source + ")",
                        Details = (string.IsNullOrEmpty(p.Reason) ? "" : p.Reason + " | ") + p.Command,
                        MitreAtlas = p.MitreAtlas ?? "AML.T0142",
                        OwaspTag = p.OwaspTag ?? "ASI03",
                        Score = p.RiskScore
                    });
                }
            }

            foreach (var ext in report.Extensions)
            {
                if (ext.RiskScore >= 75)
                {
                    if (ext.RiskScore > maxScore) maxScore = ext.RiskScore;
                    report.Alerts.Add(new ThreatAlert
                    {
                        Timestamp = DateTime.Now,
                        Severity = "HIGH",
                        Category = "Browser extension",
                        Title = ext.Browser + " (" + ext.Profile + "): " + ext.Name,
                        Details = "High risk permissions: " + ext.HighRiskPermissions,
                        MitreAtlas = ext.MitreAtlas ?? "AML.T0010",
                        OwaspTag = ext.OwaspTag ?? "ASI05",
                        Score = ext.RiskScore
                    });
                }
            }

            if (report.FimAlerts != null)
                    foreach (var f in report.FimAlerts)
                    {
                        int sc = FimBridge.ScoreOf(f.Level);
                        if (sc > maxScore) maxScore = sc;
                        report.Alerts.Add(new ThreatAlert
                        {
                            Timestamp = SiemUtil.ParseIso(f.TimeUtc).ToLocalTime(),
                            Severity = f.Level >= 12 ? "CRITICAL" : "HIGH",
                            Category = "File integrity",
                            Title = f.Description + ": " + AutostartScoring.FileNameOf(f.FilePath),
                            Details = f.FilePath + " | " + f.Details,
                            MitreAtlas = string.Join(",", f.Mitre.ToArray()),
                            OwaspTag = "",
                            Score = sc
                        });
                    }

                report.Alerts = report.Alerts.OrderByDescending(a => a.Score).ToList();
            report.OverallRiskScore = Math.Min(100, maxScore);
        }
    }

    public static class SelfIntegrityChecker
    {
        public static IntegrityCheckResult Verify(string baseDir, AuditLog audit, PolicyEngine policy, McpAuditor mcp)
        {
            var res = new IntegrityCheckResult { AllValid = true };

            try
            {
                string exePath = Process.GetCurrentProcess().MainModule.FileName;
                string exeSha = ComputeFileSha256(exePath);
                string appShaPath = Path.Combine(baseDir, "app.sha256");
                bool exeOk = true;
                string exeStatus = "OK (SHA-256 verified)";
                if (File.Exists(appShaPath))
                {
                    string expected = File.ReadAllText(appShaPath, Encoding.UTF8).Trim().Split(' ')[0].Trim();
                    if (!string.Equals(expected, exeSha, StringComparison.OrdinalIgnoreCase))
                    {
                        exeOk = false;
                        exeStatus = "DEVIATION! The binary does not match app.sha256";
                        res.AllValid = false;
                    }
                }
                else
                {
                    try { OwnWrites.Record(appShaPath, new UTF8Encoding(false).GetBytes(exeSha + "  hashago-ai-manager.exe\n")); File.WriteAllText(appShaPath, exeSha + "  hashago-ai-manager.exe\n", new UTF8Encoding(false)); } catch { }
                    exeStatus = "Baseline created (app.sha256)";
                }
                res.Items.Add(new IntegrityItem
                {
                    Name = "Program file (hashago-ai-manager.exe)",
                    Path = exePath,
                    Valid = exeOk,
                    Status = exeStatus,
                    Sha256 = exeSha
                });
            }
            catch (Exception ex)
            {
                res.AllValid = false;
                res.Items.Add(new IntegrityItem { Name = "Program file", Valid = false, Status = "Error: " + ex.Message });
            }

            policy.VerifyIntegrity();
            bool polOk = policy.PolicyIntegrityStatus == null || !policy.PolicyIntegrityStatus.StartsWith("WARNING");
            if (!polOk) res.AllValid = false;
            string polPath = Path.Combine(baseDir, "policy.sha256");
            res.Items.Add(new IntegrityItem
            {
                Name = "Policy & Rules (policy.sha256)",
                Path = polPath,
                Valid = polOk,
                Status = policy.PolicyIntegrityStatus,
                Sha256 = File.Exists(polPath) ? ComputeFileSha256(polPath) : "(not created yet)"
            });

            string pinsPath = mcp != null ? mcp.PinsPath : Path.Combine(baseDir, "mcp-pins.json");
            bool pinsExists = File.Exists(pinsPath);
            res.Items.Add(new IntegrityItem
            {
                Name = "MCP-pinning (mcp-pins.json)",
                Path = pinsPath,
                Valid = true,
                Status = pinsExists ? "OK (" + (mcp != null ? mcp.LoadPins().Count : 0) + " pinned servers)" : "No pinned MCP servers yet",
                Sha256 = pinsExists ? ComputeFileSha256(pinsPath) : "-"
            });

            var vr = audit.VerifyChain();
            if (!vr.Valid) res.AllValid = false;
            res.Items.Add(new IntegrityItem
            {
                Name = "SIEM Audit Log (audit-chain.jsonl)",
                Path = audit.LogPath,
                Valid = vr.Valid,
                Status = vr.Message,
                Sha256 = File.Exists(audit.LogPath) ? ComputeFileSha256(audit.LogPath) : "-"
            });

            res.Summary = res.AllValid
                ? "INTACT — Program file, policy, MCP pins and SIEM log verified with SHA-256."
                : "WARNING — Integrity violation detected! Review the details below.";

            return res;
        }

        private static string ComputeFileSha256(string path)
        {
            try { return ComputeFileSha256Core(path); } catch { return "(could not be read)"; }
        }

        private static string ComputeFileSha256Core(string path)
        {
            using (var sha = SHA256.Create())
            using (var fs = SafeFile.OpenShared(path))
            {
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
            }
        }
    }
}
