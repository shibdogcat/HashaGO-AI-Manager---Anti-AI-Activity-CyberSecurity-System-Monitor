using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace HashaGoAiManager
{
    public class PersistenceAuditor
    {
        public List<string> LastScanErrors { get; private set; }

        public PersistenceAuditor() { LastScanErrors = new List<string>(); LastAllServiceKeys = new List<string>(); LastFailedSources = new HashSet<string>(NoFail); }

        /// <summary>Samma nyckelformat som ThreatEngine.SaveBaseline använder.</summary>
        public static string BaselineKey(string source, string name)
        {
            string n = (name ?? "").ToLowerInvariant();
            // Användarspecifika tjänster får ett nytt suffix vid varje inloggning.
            if (source == ServiceSource) n = System.Text.RegularExpressions.Regex.Replace(n, "_[0-9a-f]{4,8}$", "");
            return (source + "::" + n).ToLowerInvariant();
        }

        public const string ServiceSource = "Windows-tjänst";
        /// <summary>Markör som visar att en baslinje finns även om den inte innehåller några poster.</summary>
        public const string ActiveMarker = "#baslinje-aktiv";
        public static readonly string[] AllSources = { "HKCU\\Run", "HKCU\\RunOnce", "HKLM\\Run", "HKLM\\RunOnce", "Autostart (Användare)", "Autostart (Alla användare)", "Schemalagd aktivitet", ServiceSource, "PowerShell-profil", "WMI-prenumeration" };

        /// <summary>Nycklar för alla tjänster och schemalagda aktiviteter från senaste skanningen, även de som inte listas.</summary>
        public List<string> LastAllServiceKeys { get; private set; }
        /// <summary>Källor som inte kunde läsas i senaste skanningen.</summary>
        public HashSet<string> LastFailedSources { get; private set; }
        private static readonly HashSet<string> NoFail = new HashSet<string>();

        public static bool IsNewKey(HashSet<string> baselineKeys, string key)
        {
            return baselineKeys != null && baselineKeys.Count > 0 && !baselineKeys.Contains(key);
        }

        private static void AddErr(List<string> errors, string source, Exception ex)
        {
            if (errors == null) return;
            string m = source + ": " + (ex != null ? ex.Message : "okänt fel");
            if (errors.Count < 200 && !errors.Contains(m)) errors.Add(m);
        }

        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 10485760 };

        private static readonly string[] AiKeywords =
        {
            "ollama", "openai", "anthropic", "claude", "chatgpt", "copilot", "gemini",
            "deepseek", "mistral", "kimi", "lmstudio", "llama", "comfyui", "langchain",
            "mcp", "huggingface", "perplexity", "grok", "ai-agent", "cursor", "windsurf"
        };

        private static readonly string[] HighRiskExtPermissions =
        {
            "<all_urls>", "http://*/*", "https://*/*", "*://*/*",
            "webrequest", "webrequestblocking", "clipboardread", "nativemessaging",
            "cookies", "tabs", "scripting", "debugger", "proxy", "management", "history"
        };

        /// <summary>Ersättningskälla för självtester.</summary>
        public Func<HashSet<string>, List<PersistenceItem>> ScanOverride;

        public List<PersistenceItem> ScanDeepPersistence(HashSet<string> baselineKeys)
        {
            var items = new List<PersistenceItem>();
            var errors = new List<string>();
            LastScanErrors = errors;
            if (ScanOverride != null) { LastAllServiceKeys = new List<string>(); LastFailedSources = new HashSet<string>(); return ScanOverride(baselineKeys); }

            ScanRunKey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run", items, baselineKeys, errors);
            ScanRunKey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce", items, baselineKeys, errors);
            ScanRunKey(Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run", items, baselineKeys, errors);
            ScanRunKey(Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce", items, baselineKeys, errors);

            ScanStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "Autostart (Användare)", items, baselineKeys, errors);
            ScanStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Autostart (Alla användare)", items, baselineKeys, errors);

            var allSvc = new List<string>();
            ScanScheduledTasks(items, baselineKeys, errors, allSvc);
            ScanServices(items, baselineKeys, errors, allSvc);
            LastAllServiceKeys = allSvc;
            ScanPowerShellProfiles(items, baselineKeys, errors);
            ScanWmiSubscriptionsSafe(items, baselineKeys, errors);
            var failed = new HashSet<string>();
            foreach (var e in errors)
            {
                if (e.StartsWith("schtasks")) failed.Add("Schemalagd aktivitet");
                else if (e.StartsWith("Windows-tjänster")) failed.Add(ServiceSource);
                else if (e.StartsWith("WMI")) failed.Add("WMI-prenumeration");
                else if (e.StartsWith("PowerShell")) failed.Add("PowerShell-profil");
                else foreach (var s in AllSources) if (e.Contains(s + ":")) failed.Add(s);
            }
            LastFailedSources = failed;

            return items;
        }

        private static void ScanRunKey(RegistryKey hive, string subPath, string sourceLabel, List<PersistenceItem> items, HashSet<string> baselineKeys, List<string> errors)
        {
            try
            {
                using (var k = hive.OpenSubKey(subPath, false))
                {
                    if (k == null) return;
                    foreach (var name in k.GetValueNames())
                    {
                        string val = (k.GetValue(name) ?? "").ToString();
                        AddPersistenceItem(items, sourceLabel, name, val, baselineKeys);
                    }
                }
            }
            catch (Exception ex) { AddErr(errors, "Registernyckel " + sourceLabel, ex); }
        }

        private static void ScanStartupFolder(string folder, string sourceLabel, List<PersistenceItem> items, HashSet<string> baselineKeys, List<string> errors)
        {
            try
            {
                if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) return;
                foreach (var f in Directory.GetFiles(folder))
                {
                    string name = Path.GetFileName(f);
                    if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    AddPersistenceItem(items, sourceLabel, name, f, baselineKeys);
                }
            }
            catch (Exception ex) { AddErr(errors, "Autostartmapp " + sourceLabel, ex); }
        }

        private static void ScanScheduledTasks(List<PersistenceItem> items, HashSet<string> baselineKeys, List<string> errors, List<string> allKeys)
        {
            try
            {
                // SafeProcess läser stdout och stderr parallellt och avbryter vid tidsgränsen.
                var r = SafeProcess.Run("schtasks.exe", "/query /fo CSV /v", 15000);
                if (r.TimedOut) { errors.Add("schtasks: tidsgränsen överskreds."); return; }
                if (r.ExitCode != 0 && string.IsNullOrWhiteSpace(r.StdOut)) { errors.Add("schtasks: " + r.StdErr.Trim()); return; }
                ParseScheduledTasksCsv(r.StdOut, items, baselineKeys, allKeys);
            }
            catch (Exception ex) { errors.Add("schtasks: " + ex.Message); }
        }

        public static void ParseScheduledTasksCsv(string output, List<PersistenceItem> items, HashSet<string> baselineKeys) { ParseScheduledTasksCsv(output, items, baselineKeys, null); }

        public static void ParseScheduledTasksCsv(string output, List<PersistenceItem> items, HashSet<string> baselineKeys, List<string> allKeys)
        {
            var lines = (output ?? "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int added = 0;
            foreach (var line in lines)
            {
                var cols = SplitCsvLine(line);
                if (cols.Count < 9) continue;
                string taskName = cols[1];
                string taskRun = cols[8];
                // Aktivitetsnamn börjar alltid med "\"; det sållar bort upprepade rubrikrader på alla språk.
                if (!taskName.StartsWith("\\")) continue;
                if (taskName.StartsWith("\\Microsoft\\Windows\\", StringComparison.OrdinalIgnoreCase)) continue;
                if (string.IsNullOrWhiteSpace(taskRun) || taskRun == "N/A") continue;

                string low = (taskName + " " + taskRun).ToLowerInvariant();
                bool relevant = AiKeywords.Any(k => low.Contains(k)) ||
                                low.Contains("powershell") || low.Contains("pwsh") || low.Contains("python") ||
                                low.Contains("node") || low.Contains("wscript") || low.Contains("cmd") ||
                                low.Contains("mshta") || low.Contains("cloudflared") || low.Contains("ngrok");
                if (!relevant) relevant = AutostartScoring.TunnelIndicator("", taskRun) != null || AutostartScoring.HasModelIndicator(low);
                if (!relevant || !seen.Add(taskName + "|" + taskRun)) continue;
                string tkey = BaselineKey("Schemalagd aktivitet", taskName);
                if (allKeys != null) allKeys.Add(tkey);
                bool fresh = IsNewKey(baselineKeys, tkey);
                if (added >= 35 && !fresh) continue;
                added++;
                AddPersistenceItem(items, "Schemalagd aktivitet", taskName, taskRun, baselineKeys);
            }
        }

        private static void ScanServices(List<PersistenceItem> items, HashSet<string> baselineKeys, List<string> errors, List<string> allKeys)
        {
            try
            {
                string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                using (var svcs = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false))
                {
                    if (svcs == null) return;
                    int added = 0, addedNew = 0;
                    foreach (var svcName in svcs.GetSubKeyNames())
                    {
                        try
                        {
                            using (var sk = svcs.OpenSubKey(svcName, false))
                            {
                                if (sk == null) continue;
                                string img = (sk.GetValue("ImagePath") ?? "").ToString();
                                if (string.IsNullOrWhiteSpace(img)) continue;
                                string key = BaselineKey(ServiceSource, svcName);
                                allKeys.Add(key);
                                int type = 0;
                                try { type = Convert.ToInt32(sk.GetValue("Type") ?? 0); } catch { }
                                string low = (svcName + " " + img).ToLowerInvariant();
                                bool interesting = AiKeywords.Any(k => low.Contains(k)) ||
                                    low.Contains("ngrok") || low.Contains("cloudflared") ||
                                    low.Contains("tailscaled") || low.Contains("powershell") ||
                                    AutostartScoring.TunnelIndicator("", img) != null;
                                // v3.1.1: varje ny tjänst (inte drivrutiner) listas oavsett namn.
                                bool fresh = (type & 0x30) != 0 && IsNewKey(baselineKeys, key);
                                // En drivrutin som inte fanns i den äldre baslinjen är inte ny.
                                if ((type & 0x30) == 0 && IsNewKey(baselineKeys, key) && baselineKeys.Contains(ActiveMarker))
                                {
                                    if (!interesting || added++ >= 30) continue;
                                    AddPersistenceItem(items, ServiceSource, svcName, img, null);
                                    continue;
                                }
                                if (!interesting && !fresh) continue;
                                if (svcName.IndexOf("mcp", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    string dll = "";
                                    using (var pk = sk.OpenSubKey("Parameters", false))
                                        if (pk != null) dll = (pk.GetValue("ServiceDll") ?? "").ToString();
                                    if (AutostartScoring.IsLegitWindowsMcpService(svcName, img, dll, sys, CatalogVerifier.CachedSigner)) continue;
                                }
                                if (fresh) { if (addedNew++ >= 100) continue; }
                                else if (added++ >= 30) continue;
                                AddPersistenceItem(items, ServiceSource, svcName, img, baselineKeys);
                            }
                        }
                        catch (System.Security.SecurityException) { } // skyddade tjänstnycklar
                        catch (Exception ex) { AddErr(errors, "Windows-tjänster", ex); }
                    }
                }
            }
            catch (Exception ex) { AddErr(errors, "Windows-tjänster", ex); }
        }

        private static void ScanPowerShellProfiles(List<PersistenceItem> items, HashSet<string> baselineKeys, List<string> errors)
        {
            string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var profiles = new[]
            {
                Path.Combine(docs, "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
                Path.Combine(docs, "WindowsPowerShell", "profile.ps1"),
                Path.Combine(docs, "PowerShell", "Microsoft.PowerShell_profile.ps1"),
                Path.Combine(docs, "PowerShell", "profile.ps1"),
                Path.Combine(winDir, @"System32\WindowsPowerShell\v1.0\profile.ps1")
            };

            foreach (var p in profiles)
            {
                if (!File.Exists(p)) continue;
                try
                {
                    string content;
                    using (var sr = new StreamReader(SafeFile.OpenShared(p), Encoding.UTF8)) content = sr.ReadToEnd();
                    string low = content.ToLowerInvariant();
                    bool suspicious = System.Text.RegularExpressions.Regex.IsMatch(low, @"\biex\b") || low.Contains("invoke-expression") ||
                                      low.Contains("downloadstring") || low.Contains("-enc") ||
                                      AiKeywords.Any(k => low.Contains(k));
                    bool isNew = IsNewKey(baselineKeys, BaselineKey("PowerShell-profil", Path.GetFileName(p)));
                    int score = suspicious ? 75 : (isNew ? 45 : 25);
                    items.Add(new PersistenceItem
                    {
                        Source = "PowerShell-profil",
                        Name = Path.GetFileName(p),
                        Command = p + " (" + content.Length + " tecken)",
                        IsNewSinceBaseline = isNew,
                        Reason = (isNew ? "Ny sedan baslinjen" : "") + (suspicious ? (isNew ? " · " : "") + "Misstänkt innehåll i profilen" : ""),
                        IsAiRelated = AiKeywords.Any(k => low.Contains(k)),
                        RiskScore = score,
                        RiskLevel = score >= 75 ? "hög" : (score >= 45 ? "medel" : "låg"),
                        MitreAtlas = "AML.T0142",
                        OwaspTag = "ASI03"
                    });
                }
                catch (Exception ex) { AddErr(errors, "PowerShell-profil " + p, ex); }
            }
        }

        private static void ScanWmiSubscriptionsSafe(List<PersistenceItem> items, HashSet<string> baselineKeys, List<string> errors)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher(@"root\subscription", "SELECT Name, CommandLineTemplate FROM CommandLineEventConsumer"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        string name = (obj["Name"] ?? "WMI-Consumer").ToString();
                        string cmd = (obj["CommandLineTemplate"] ?? "").ToString();
                        AddPersistenceItem(items, "WMI-prenumeration", name, cmd, baselineKeys);
                    }
                }
            }
            catch (Exception ex) { AddErr(errors, "WMI-prenumerationer", ex); }
        }

        private static void AddPersistenceItem(List<PersistenceItem> items, string source, string name, string cmd, HashSet<string> baselineKeys)
        {
            items.Add(Evaluate(source, name, cmd, baselineKeys, CatalogVerifier.CachedSigner));
        }

        /// <summary>Bedömer en enskild autostartpost. signer returnerar utgivaren eller null.</summary>
        public static PersistenceItem Evaluate(string source, string name, string cmd, HashSet<string> baselineKeys, Func<string, string> signer)
        {
            string key = BaselineKey(source, name);
            string low = (name + " " + cmd).ToLowerInvariant();
            bool isAi = AiKeywords.Any(k => low.Contains(k));
            bool isSuspicious = low.Contains("-enc") || low.Contains("encodedcommand") ||
                                low.Contains("invoke-expression") || low.Contains("mshta") ||
                                source == "WMI-prenumeration";
            bool isNew = IsNewKey(baselineKeys, key);
            string reason;
            int risk = AutostartScoring.Score(source, name, cmd, isNew, ref isAi, isSuspicious, signer, out reason);
            return new PersistenceItem
            {
                Source = source,
                Name = name,
                Command = cmd,
                IsNewSinceBaseline = isNew,
                IsAiRelated = isAi,
                RiskScore = risk,
                RiskLevel = risk >= 75 ? "hög" : (risk >= 45 ? "medel" : "låg"),
                MitreAtlas = "AML.T0142",
                OwaspTag = "ASI03",
                Reason = reason
            };
        }

        public List<ExtensionAuditFinding> ScanAllBrowserExtensions()
        {
            var results = new List<ExtensionAuditFinding>();
            // Behåll fel från persistensskanningen i samma varv; lägg till tilläggsfel.
            var errors = new List<string>(LastScanErrors ?? new List<string>());
            LastScanErrors = errors;
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            var browsers = new[]
            {
                new[] { "Chrome", Path.Combine(localApp, @"Google\Chrome\User Data") },
                new[] { "Edge", Path.Combine(localApp, @"Microsoft\Edge\User Data") },
                new[] { "Brave", Path.Combine(localApp, @"BraveSoftware\Brave-Browser\User Data") }
            };

            foreach (var b in browsers)
            {
                string browserName = b[0];
                string userDataDir = b[1];
                if (!Directory.Exists(userDataDir)) continue;

                var profileDirs = new List<string>();
                try
                {
                    foreach (var d in Directory.GetDirectories(userDataDir))
                    {
                        string dn = Path.GetFileName(d);
                        if (dn.Equals("Default", StringComparison.OrdinalIgnoreCase) || dn.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))
                            profileDirs.Add(d);
                    }
                }
                catch (Exception ex) { AddErr(errors, "Webbläsartillägg " + browserName, ex); }

                foreach (var profDir in profileDirs)
                {
                    string profName = Path.GetFileName(profDir);
                    string extRoot = Path.Combine(profDir, "Extensions");
                    if (!Directory.Exists(extRoot)) continue;

                    try
                    {
                        foreach (var extIdDir in Directory.GetDirectories(extRoot))
                        {
                            string extId = Path.GetFileName(extIdDir);
                            string[] verDirs;
                            try { verDirs = Directory.GetDirectories(extIdDir); } catch (Exception ex) { AddErr(errors, "Tillägsmapp " + extIdDir, ex); continue; }
                            if (verDirs.Length == 0) continue;
                            Array.Sort(verDirs, (x, y) => CompareVersions(Path.GetFileName(x), Path.GetFileName(y)));
                            string manifestPath = Path.Combine(verDirs[verDirs.Length - 1], "manifest.json");
                            if (!File.Exists(manifestPath)) continue;

                            var f = ParseExtensionManifest(browserName, profName, extId, manifestPath);
                            if (f != null) results.Add(f);
                        }
                    }
                    catch (Exception ex) { AddErr(errors, "Webbläsartillägg " + browserName, ex); }
                }
            }
            return results;
        }

        public ExtensionAuditFinding ParseExtensionManifest(string browser, string profile, string extId, string manifestPath)
        {
            try
            {
                string raw = File.ReadAllText(manifestPath, Encoding.UTF8);
                var obj = _json.Deserialize<Dictionary<string, object>>(raw);
                if (obj == null) return null;

                string name = obj.ContainsKey("name") && obj["name"] != null ? obj["name"].ToString() : extId;
                string desc = obj.ContainsKey("description") && obj["description"] != null ? obj["description"].ToString() : "";

                var allPerms = new List<string>();
                foreach (var permKey in new[] { "permissions", "host_permissions", "optional_permissions" })
                {
                    if (!obj.ContainsKey(permKey) || obj[permKey] == null) continue;
                    var arr = obj[permKey] as object[];
                    if (arr != null)
                        foreach (var x in arr) if (x != null) allPerms.Add(x.ToString());
                    var al = obj[permKey] as System.Collections.ArrayList;
                    if (al != null)
                        foreach (var x in al) if (x != null) allPerms.Add(x.ToString());
                }

                string lowMeta = (name + " " + desc + " " + raw).ToLowerInvariant();
                bool isAi = AiKeywords.Any(k => lowMeta.Contains(k));

                var riskyPerms = allPerms
                    .Where(p => HighRiskExtPermissions.Any(h => p.ToLowerInvariant().Contains(h)))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                if (!isAi && riskyPerms.Count < 2) return null;

                int risk = 20 + (isAi ? 25 : 0) + (riskyPerms.Count * 15);
                if (riskyPerms.Any(p => p.Equals("nativeMessaging", StringComparison.OrdinalIgnoreCase) || p.Contains("<all_urls>")))
                    risk += 15;
                risk = Math.Min(100, risk);

                return new ExtensionAuditFinding
                {
                    Browser = browser,
                    Profile = profile,
                    ExtensionId = extId,
                    Name = name.StartsWith("__MSG_") ? (extId + " (" + name + ")") : name,
                    IsAiRelated = isAi,
                    HighRiskPermissions = riskyPerms.Count > 0 ? string.Join(", ", riskyPerms) : "(inga högrisk)",
                    RiskScore = risk,
                    RiskLevel = risk >= 75 ? "hög" : (risk >= 45 ? "medel" : "låg"),
                    ManifestPath = manifestPath,
                    MitreAtlas = "AML.T0010",
                    OwaspTag = "ASI05"
                };
            }
            catch (Exception ex) { AddErr(LastScanErrors, "Tilläggsmanifest " + manifestPath, ex); return null; }
        }

        private static int CompareVersions(string x, string y)
        {
            Version a, b;
            if (Version.TryParse(x.Split('_')[0], out a) && Version.TryParse(y.Split('_')[0], out b)) return a.CompareTo(b);
            return string.CompareOrdinal(x, y);
        }

        private static List<string> SplitCsvLine(string line)
        {
            var list = new List<string>();
            bool inQuotes = false;
            var cur = new StringBuilder();
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (c == '"') { if (inQuotes && i + 1 < line.Length && line[i + 1] == '"') { cur.Append('"'); i++; } else inQuotes = !inQuotes; }
                else if (c == ',' && !inQuotes) { list.Add(cur.ToString()); cur.Clear(); }
                else cur.Append(c);
            }
            list.Add(cur.ToString());
            return list;
        }
    }
}
