using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace HashaGoAiManager
{
    /// <summary>Minns innehållet i de egna filer som den här processen själv har skrivit.</summary>
    public static class OwnWrites
    {
        private static readonly HashSet<string> Names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "policy.sha256", "settings.v2.json", "overrides.json", "mcp-pins.json", "app.sha256" };
        private static readonly ConcurrentDictionary<string, string> Map = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public static void Record(string path, byte[] data)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || data == null || !Names.Contains(Path.GetFileName(path))) return;
                Map[Path.GetFullPath(path)] = SiemUtil.Sha256(data);
            }
            catch { }
        }

        public static bool IsOwn(string path, string sha)
        {
            string v;
            return !string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(sha) && Map.TryGetValue(path, out v) && v == sha;
        }
    }

    /// <summary>Markör som installationsskriptet lämnar vid en uppgradering (siem/upgrade-marker.json).</summary>
    public class UpgradeMarker
    {
        public string Version = "";
        public string CreatedUtc = "";
        public string OldExeSha256 = "";
        public string NewExeSha256 = "";
        /// <summary>Fullständig sökväg → SHA-256 för filer som installationen skrev.</summary>
        public Dictionary<string, string> Files = new Dictionary<string, string>();
    }

    /// <summary>v3.1.1: kopplar filändringar till larmräknare, hotlogg och motåtgärder.</summary>
    public static class FimBridge
    {
        public const string Channel = "File integrity";
        public const string RuleStartupAdded = "HG-5001", RuleStartupModified = "HG-5002", RuleStartupDeleted = "HG-5003",
            RuleInstall = "HG-5004", RuleSystem = "HG-5005", RuleOther = "HG-5006";
        public const int ActiveMinutes = 60;
        public const int UpgradeWindowMinutes = 60;
        public const string MarkerName = "upgrade-marker.json";
        private static readonly Regex Runnable = new Regex(@"\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|lnk|url|hta|scr|pif|msi|jar|py|pyw|cpl|reg)$", RegexOptions.IgnoreCase);

        public static int ScoreOf(int level) { return level >= 12 ? 90 : level >= 10 ? 75 : level >= 7 ? 50 : 25; }
        public static bool IsFim(RuleAlert a) { return a != null && a.Channel == Channel; }

        public static RuleAlert ToAlert(FimEvent e)
        {
            string id;
            switch (e.Category)
            {
                case "Startup folder": id = e.Change == FimChangeType.Added ? RuleStartupAdded : e.Change == FimChangeType.Modified ? RuleStartupModified : RuleStartupDeleted; break;
                case "HashaGO installation": id = RuleInstall; break;
                case "hosts file": case "PowerShell profile": case "System32\\drivers\\etc": id = RuleSystem; break;
                default: id = RuleOther; break;
            }
            var a = new RuleAlert
            {
                Id = string.IsNullOrEmpty(e.Id) ? SiemUtil.NewId() : e.Id, TimeUtc = e.TimeUtc, EventTicks = SiemUtil.ParseIso(e.TimeUtc).Ticks,
                RuleId = id, Level = e.Level, Severity = SiemUtil.Severity(e.Level), Channel = Channel, Computer = Environment.MachineName,
                Description = "File " + (e.ChangeText ?? "").ToLowerInvariant() + " (" + e.Category + ")", FilePath = e.Path ?? "",
                Details = e.Path + ((e.ChangedFields != null && e.ChangedFields.Count > 0) ? " · " + string.Join(", ", e.ChangedFields.ToArray()) : "")
            };
            if (!string.IsNullOrEmpty(e.Mitre)) a.Mitre.Add(e.Mitre);
            a.Groups.Add("fim");
            if (e.Category == "Startup folder") a.Groups.Add("persistens");
            return a;
        }

        /// <summary>Karantän föreslås bara för filtyper som kan starta kod.</summary>
        public static bool IsRunnable(string path) { return Runnable.IsMatch(path ?? ""); }

        /// <summary>Senaste allvarliga ändring per fil. En fil som lades till och sedan togs bort räknas inte.</summary>
        public static List<RuleAlert> Active(IEnumerable<FimEvent> events, DateTime nowUtc)
        {
            var map = new Dictionary<string, FimEvent>(StringComparer.OrdinalIgnoreCase);
            var added = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var e in events ?? new FimEvent[0])
            {
                if (e == null || e.Level < 10 || string.IsNullOrEmpty(e.Path)) continue;
                if ((nowUtc - SiemUtil.ParseIso(e.TimeUtc)).TotalMinutes > ActiveMinutes) continue;
                if (e.Change == FimChangeType.Added) added.Add(e.Path);
                if (e.Change == FimChangeType.Deleted && added.Remove(e.Path)) { map.Remove(e.Path); continue; }
                map[e.Path] = e;
            }
            return map.Values.OrderByDescending(e => e.Level).Take(20).Select(ToAlert).ToList();
        }

        /// <summary>
        /// Avgör vilka ändringar som hör till en uppgradering. Kräver en färsk markör där den gamla hashen
        /// stämmer med baslinjen och den nya med både den körande programfilen och app.sha256.
        /// </summary>
        public static List<FimEvent> MatchUpgrade(UpgradeMarker m, List<FimEvent> events, string installDir, string runningExe, string runningVersion, string previousVersion, DateTime nowUtc)
        {
            var ok = new List<FimEvent>();
            if (m == null || events == null || string.IsNullOrEmpty(installDir) || string.IsNullOrEmpty(runningExe)) return ok;
            try
            {
                var cmp = StringComparer.OrdinalIgnoreCase;
                string dir = Path.GetFullPath(installDir).TrimEnd('\\', '/');
                string exe = Path.Combine(dir, "hashago-ai-manager.exe");
                string shaFile = Path.Combine(dir, "app.sha256");
                if (!cmp.Equals(Path.GetFullPath(runningExe), exe)) return ok;
                if (m.Version != runningVersion) return ok;
                Version prev, cur;
                if (!string.IsNullOrEmpty(previousVersion) && Version.TryParse(previousVersion, out prev) && Version.TryParse(runningVersion, out cur) && cur < prev) return ok;
                double age = (nowUtc - SiemUtil.ParseIso(m.CreatedUtc)).TotalMinutes;
                if (age > UpgradeWindowMinutes || age < -5) return ok;
                string newSha = (m.NewExeSha256 ?? "").ToLowerInvariant(), oldSha = (m.OldExeSha256 ?? "").ToLowerInvariant();
                if (newSha.Length != 64 || oldSha.Length != 64) return ok;
                var exeEv = events.FirstOrDefault(e => cmp.Equals(e.Path, exe) && e.Change == FimChangeType.Modified);
                if (exeEv == null || exeEv.BeforeSha256 != oldSha || exeEv.AfterSha256 != newSha) return ok;
                if (!File.Exists(shaFile)) return ok;
                string recorded = File.ReadAllText(shaFile, Encoding.UTF8).Trim().Split(' ')[0].Trim().ToLowerInvariant();
                if (recorded != newSha) return ok;
                var files = new Dictionary<string, string>(cmp);
                if (m.Files != null) foreach (var kv in m.Files) files[kv.Key] = (kv.Value ?? "").ToLowerInvariant();
                foreach (var e in events)
                {
                    if (e.Change == FimChangeType.Deleted) continue;
                    if (e == exeEv || cmp.Equals(e.Path, shaFile)) { ok.Add(e); continue; }
                    string want;
                    if (!files.TryGetValue(e.Path, out want) || want != e.AfterSha256) continue;
                    string name = Path.GetFileName(e.Path);
                    bool own = (cmp.Equals(Path.GetDirectoryName(e.Path), dir) && cmp.Equals(name, "uninstall.ps1")) ||
                               (e.Category == "Startup folder" && cmp.Equals(name, "HashaGO-AI Manager.lnk") && AutostartScoring.IsOwnProgram("Startup", e.Path, exe));
                    if (own) ok.Add(e);
                }
            }
            catch { ok.Clear(); }
            return ok;
        }
    }
}
