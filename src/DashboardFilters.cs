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

    /// <summary>
    /// v2.1.1: Single source of truth for the Overview status boxes (Poster, Trovärdiga, Okända,
    /// Osäkra, Högrisk, Fjärr/Tunnel) so the number on each box matches 1-to-1 the list it opens.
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
                case Osakra: return "Unsafe processes + unsafe AI model files.";
                case Hogrisk: return "High-risk processes (risk score ≥ 70) + alerts with severity HIGH or CRITICAL.";
                case Fjarr: return "Remote access processes + tunnel/remote connections in the network.";
                default: return "";
            }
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

        /// <summary>The count shown on the status box.</summary>
        public static int Count(ScanReport r, string key)
        {
            switch (key)
            {
                case Poster: return Procs(r).Count + Net(r).Count;
                case Trovardiga: return Procs(r).Count(p => p.Verdict == "trusted");
                case Okanda: return Procs(r).Count(p => p.Verdict == "unknown");
                case Osakra: return Procs(r).Count(p => p.Verdict == "unsafe") + Models(r).Count(m => m.Verdict == "unsafe");
                case Hogrisk: return Procs(r).Count(p => p.RiskScore >= 70) + Alerts(r).Count(IsHighAlert);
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
            return new DashboardItem
            {
                Type = "Process",
                Name = (p.Name ?? "") + " (PID " + p.Pid + ")" + (p.IsSuspended ? " [PAUSED]" : ""),
                Category = p.Category ?? "",
                Verdict = p.Verdict ?? "",
                Risk = RiskText(p.RiskLevel, p.RiskScore),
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
            return new DashboardItem
            {
                Type = "Alert",
                Name = a.Title ?? "",
                Category = a.Category ?? "",
                Verdict = a.Severity ?? "",
                Risk = (a.Severity ?? "") + " (" + a.Score + ")",
                Details = (a.Details ?? "") + (tags.Length > 0 ? " · " + tags : ""),
                TargetTab = a.Category == "File integrity" ? "SIEM & Compliance" : "Overview",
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
                    foreach (var p in Procs(r).Where(p => p.Verdict == "trusted")) list.Add(FromProcess(p));
                    break;
                case Okanda:
                    foreach (var p in Procs(r).Where(p => p.Verdict == "unknown")) list.Add(FromProcess(p));
                    break;
                case Osakra:
                    foreach (var p in Procs(r).Where(p => p.Verdict == "unsafe")) list.Add(FromProcess(p));
                    foreach (var m in Models(r).Where(m => m.Verdict == "unsafe")) list.Add(FromModel(m));
                    break;
                case Hogrisk:
                    foreach (var p in Procs(r).Where(p => p.RiskScore >= 70)) list.Add(FromProcess(p));
                    foreach (var a in Alerts(r).Where(IsHighAlert)) list.Add(FromAlert(a));
                    break;
                case Fjarr:
                    foreach (var p in Procs(r).Where(p => p.IsRemoteAccess)) list.Add(FromProcess(p));
                    foreach (var n in Net(r).Where(n => n.IsTunnel)) list.Add(FromNetwork(n));
                    break;
            }
            return list;
        }

        public static string BannerText(ScanReport r, string key, int shown)
        {
            return "Filter active: " + DisplayName(key) + " (" + shown + " items) — " + Description(key);
        }
    }
}
