using System;
using System.Collections.Generic;
using System.Linq;

namespace HashaGoAiManager
{
    /// <summary>One row in the list opened by clicking a dashboard status box.</summary>
    public class DashboardItem
    {
        public string Type;
        public string Name;
        public string Category;
        public string Verdict;
        public string Risk;
        public string Details;
        public string TargetTab;
        public object Source;
    }

    public class NeedsReviewCause
    {
        public string Key;
        public string Label;
        public int Count;
        public string TargetTab;
        public string FilterKey;
    }

    public class NeedsReviewSummary
    {
        public int UnsafeProcCount;
        public int HighRiskProcCount;
        public int UnsafeModelCount;
        public int AlertCount;
        public int PendingMcpCount;
        public int TotalCount { get { return UnsafeProcCount + HighRiskProcCount + UnsafeModelCount + AlertCount + PendingMcpCount; } }
        public List<NeedsReviewCause> Causes = new List<NeedsReviewCause>();
        public bool NeedsReview
        {
            get { return UnsafeProcCount > 0 || HighRiskProcCount > 0 || UnsafeModelCount > 0 || AlertCount > 0 || PendingMcpCount > 0; }
        }
    }

    /// <summary>
    /// Single source of truth for the Overview status boxes (Items, Trusted, Unknown,
    /// Unsafe, High risk, Remote/Tunnel) and Needs review summary so the counts match the lists.
    /// </summary>
    public static class DashboardFilters
    {
        public const string Poster = "poster";
        public const string Trovardiga = "trovardiga";
        public const string Okanda = "okanda";
        public const string Osakra = "osakra";
        public const string Hogrisk = "hogrisk";
        public const string Fjarr = "fjarr";

        public static readonly string[] AllKeys = { Poster, Trovardiga, Okanda, Osakra, Hogrisk, Fjarr };

        public static string DisplayName(string key)
        {
            switch (key)
            {
                case Poster: return "Items";
                case Trovardiga: return "Trusted";
                case Okanda: return "Unknown";
                case Osakra: return "Unsafe";
                case Hogrisk: return "High risk";
                case Fjarr: return "Remote/Tunnel";
                default: return key ?? "";
            }
        }

        public static string Description(string key)
        {
            switch (key)
            {
                case Poster: return "All Monitored Items: AI/Remote Processes + Network Connections.";
                case Trovardiga: return "Processes classified as trusted (known/signed or AI approved by you).";
                case Okanda: return "Processes classified as unknown (not verified).";
                case Osakra: return "Unsafe processes (excluding allowlisted without integrity issues) + unsafe AI model files.";
                case Hogrisk: return "High-risk processes (risk score >= 70, excluding allowlisted without integrity issues) + HIGH/CRITICAL alerts.";
                case Fjarr: return "Remote access processes + tunnel/remote connections in the network.";
                default: return "";
            }
        }

        /// <summary>
        /// True when the process is explicitly allowlisted by the user and has no integrity issue
        /// (not a reverse tunnel, not a masquerading system process, and binary hash has not changed).
        /// </summary>
        public static bool IsAllowlistedWithoutIntegrityIssue(ProcessFinding p)
        {
            if (p == null || p.Decision == null) return false;
            if (p.Decision.Status != EffectiveStatus.Allowlisted) return false;
            if (p.IsTunnel) return false;
            if (string.Equals(p.Category, "spoofing", StringComparison.OrdinalIgnoreCase)) return false;
            if (p.HashChangedSinceAllow) return false;
            return true;
        }

        private static List<ProcessFinding> Procs(ScanReport r)
        {
            return (r != null && r.Processes != null) ? r.Processes : new List<ProcessFinding>();
        }
        private static List<NetworkFinding> Net(ScanReport r)
        {
            return (r != null && r.Network != null) ? r.Network : new List<NetworkFinding>();
        }
        private static List<ModelScanFinding> Models(ScanReport r)
        {
            return (r != null && r.Models != null) ? r.Models : new List<ModelScanFinding>();
        }
        private static List<ThreatAlert> Alerts(ScanReport r)
        {
            return (r != null && r.Alerts != null) ? r.Alerts : new List<ThreatAlert>();
        }

        private static bool IsHighAlert(ThreatAlert a)
        {
            return a != null && (a.Severity == "CRITICAL" || a.Severity == "HIGH");
        }

        public static bool IsUnsafeProcess(ProcessFinding p)
        {
            return p != null && p.Verdict == "unsafe" && !IsAllowlistedWithoutIntegrityIssue(p);
        }

        public static bool IsHighRiskProcess(ProcessFinding p)
        {
            return p != null && (p.RiskScore >= 70 || p.HashChangedSinceAllow) && !IsAllowlistedWithoutIntegrityIssue(p);
        }

        public static NeedsReviewSummary ComputeNeedsReview(ScanReport r)
        {
            var s = new NeedsReviewSummary();
            if (r == null) return s;
            s.UnsafeProcCount = Procs(r).Count(IsUnsafeProcess);
            s.HighRiskProcCount = Procs(r).Count(IsHighRiskProcess);
            s.UnsafeModelCount = Models(r).Count(m => m.Verdict == "unsafe");
            s.AlertCount = Alerts(r).Count;
            s.PendingMcpCount = (r.McpGateEntries != null) ? r.McpGateEntries.Count(e => e != null && e.Status == McpApprovalStatus.Pending && !e.IsTrustedAndClean) : 0;

            if (s.UnsafeProcCount > 0)
                s.Causes.Add(new NeedsReviewCause { Key = "unsafe_procs", Label = "Unsafe processes", Count = s.UnsafeProcCount, TargetTab = "Processes", FilterKey = Osakra });
            if (s.HighRiskProcCount > 0)
                s.Causes.Add(new NeedsReviewCause { Key = "high_procs", Label = "High-risk processes", Count = s.HighRiskProcCount, TargetTab = "Processes", FilterKey = Hogrisk });
            if (s.UnsafeModelCount > 0)
                s.Causes.Add(new NeedsReviewCause { Key = "unsafe_models", Label = "Unsafe AI model files", Count = s.UnsafeModelCount, TargetTab = "Models & MCP", FilterKey = Osakra });
            if (s.PendingMcpCount > 0)
                s.Causes.Add(new NeedsReviewCause { Key = "pending_mcp", Label = "Pending MCP servers (pre-approval)", Count = s.PendingMcpCount, TargetTab = "Models & MCP", FilterKey = Osakra });
            if (s.AlertCount > 0)
                s.Causes.Add(new NeedsReviewCause { Key = "alerts", Label = "Security alerts", Count = s.AlertCount, TargetTab = "Filter list", FilterKey = Hogrisk });
            return s;
        }

        /// <summary>The count shown on the status box.</summary>
        public static int Count(ScanReport r, string key)
        {
            switch (key)
            {
                case Poster: return Procs(r).Count + Net(r).Count;
                case Trovardiga: return Procs(r).Count(p => p.Verdict == "trusted" || IsAllowlistedWithoutIntegrityIssue(p));
                case Okanda: return Procs(r).Count(p => p.Verdict == "unknown" && !IsAllowlistedWithoutIntegrityIssue(p));
                case Osakra: return Procs(r).Count(IsUnsafeProcess) + Models(r).Count(m => m.Verdict == "unsafe");
                case Hogrisk: return Procs(r).Count(IsHighRiskProcess) + Alerts(r).Count(IsHighAlert);
                case Fjarr: return Procs(r).Count(p => p.IsRemoteAccess) + Net(r).Count(n => n.IsTunnel);
                default: return 0;
            }
        }

        private static string RiskText(string level, int score)
        {
            return (level ?? "").ToUpperInvariant() + " (" + score + ")";
        }

        private static DashboardItem FromProcess(ProcessFinding p)
        {
            bool allowed = IsAllowlistedWithoutIntegrityIssue(p);
            string verdict = allowed ? "Allowed by you" : (p.HashChangedSinceAllow ? "HASH CHANGED" : (p.Verdict ?? ""));
            string risk = RiskText(p.RiskLevel, p.RiskScore) + (allowed ? " (allowed)" : "");
            return new DashboardItem
            {
                Type = "Process",
                Name = (p.Name ?? "") + " (PID " + p.Pid + ")" + (p.IsSuspended ? " [PAUSED]" : ""),
                Category = p.Category ?? "",
                Verdict = verdict,
                Risk = risk,
                Details = (p.IsSigned ? ("✓ " + p.Publisher) : "✗ Unsigned") + " · " + (p.Reason ?? "") +
                          (string.IsNullOrEmpty(p.ExePath) ? "" : " · " + p.ExePath),
                TargetTab = "Processes",
                Source = p
            };
        }

        private static DashboardItem FromNetwork(NetworkFinding n)
        {
            return new DashboardItem
            {
                Type = n.IsTunnel ? "Network (tunnel)" : "Network",
                Name = (n.ProcessName ?? "") + " (PID " + n.Pid + ")",
                Category = n.EndpointLabel ?? "",
                Verdict = n.Verdict ?? "",
                Risk = RiskText(n.RiskLevel, n.RiskScore),
                Details = (n.Protocol ?? "TCP") + " " + n.LocalAddress + ":" + n.LocalPort + " → " +
                          n.RemoteAddress + ":" + n.RemotePort + " " + (n.State ?? ""),
                TargetTab = "Network",
                Source = n
            };
        }

        private static DashboardItem FromModel(ModelScanFinding m)
        {
            return new DashboardItem
            {
                Type = "Model",
                Name = m.FileName ?? "",
                Category = m.Format ?? "",
                Verdict = m.Verdict ?? "",
                Risk = RiskText(m.RiskLevel, m.RiskScore),
                Details = (m.Details ?? "") + (string.IsNullOrEmpty(m.FilePath) ? "" : " · " + m.FilePath),
                TargetTab = "Models & MCP",
                Source = m
            };
        }

        private static DashboardItem FromAlert(ThreatAlert a)
        {
            string tags = (!string.IsNullOrEmpty(a.MitreAtlas) ? a.MitreAtlas : "") +
                          (!string.IsNullOrEmpty(a.OwaspTag) ? " / " + a.OwaspTag : "");
            string tab = "Overview";
            if (a.Category == "File integrity") tab = "SIEM & Compliance";
            else if (a.Category == "Exposed AI port" || a.Category == "Reverse Tunnel") tab = "Network";
            else if (a.Category == "Binary Integrity" || a.Category == "Masquerading" || a.Category == "Remote access") tab = "Processes";
            return new DashboardItem
            {
                Type = "Alert",
                Name = a.Title ?? "",
                Category = a.Category ?? "",
                Verdict = a.Severity ?? "",
                Risk = (a.Severity ?? "") + " (" + a.Score + ")",
                Details = (a.Details ?? "") + (tags.Length > 0 ? " · " + tags : ""),
                TargetTab = tab,
                Source = a
            };
        }

        /// <summary>The exact items counted by the status box.</summary>
        public static List<DashboardItem> Select(ScanReport r, string key)
        {
            var list = new List<DashboardItem>();
            switch (key)
            {
                case Poster:
                    foreach (var p in Procs(r)) list.Add(FromProcess(p));
                    foreach (var n in Net(r)) list.Add(FromNetwork(n));
                    break;
                case Trovardiga:
                    foreach (var p in Procs(r).Where(x => x.Verdict == "trusted" || IsAllowlistedWithoutIntegrityIssue(x))) list.Add(FromProcess(p));
                    break;
                case Okanda:
                    foreach (var p in Procs(r).Where(x => x.Verdict == "unknown" && !IsAllowlistedWithoutIntegrityIssue(x))) list.Add(FromProcess(p));
                    break;
                case Osakra:
                    foreach (var p in Procs(r).Where(IsUnsafeProcess)) list.Add(FromProcess(p));
                    foreach (var m in Models(r).Where(x => x.Verdict == "unsafe")) list.Add(FromModel(m));
                    break;
                case Hogrisk:
                    foreach (var p in Procs(r).Where(IsHighRiskProcess)) list.Add(FromProcess(p));
                    foreach (var a in Alerts(r).Where(IsHighAlert)) list.Add(FromAlert(a));
                    break;
                case Fjarr:
                    foreach (var p in Procs(r).Where(x => x.IsRemoteAccess)) list.Add(FromProcess(p));
                    foreach (var n in Net(r).Where(x => x.IsTunnel)) list.Add(FromNetwork(n));
                    break;
            }
            return list;
        }

        public static string BannerText(ScanReport r, string key, int shownCount)
        {
            string title = DisplayName(key);
            string desc = Description(key);
            return "Filter active: " + title + " (" + shownCount + " items) — " + desc;
        }
    }
}
