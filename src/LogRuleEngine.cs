using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics.Eventing.Reader;
using System.Xml;

namespace HashaGoAiManager
{
    public static class LogChannels
    {
        public const string Security = "Security";
        public const string System = "System";
        public const string PowerShell = "Microsoft-Windows-PowerShell/Operational";
        public const string Defender = "Microsoft-Windows-Windows Defender/Operational";
        public const string Sysmon = "Microsoft-Windows-Sysmon/Operational";
        public static readonly string[] All = { Security, System, PowerShell, Defender, Sysmon };
    }

    /// <summary>Avkodad logghändelse, oberoende av källa.</summary>
    public class LogEvent
    {
        public string Channel = "", Provider = "", Computer = "";
        public int EventId;
        public long RecordId;
        public DateTime TimeUtc;
        public Dictionary<string, string> Data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public string Get(string field)
        {
            if (string.IsNullOrEmpty(field)) return string.Join(" ", Data.Values.ToArray());
            switch (field.ToLowerInvariant())
            {
                case "channel": return Channel;
                case "provider": return Provider;
                case "eventid": return EventId.ToString(CultureInfo.InvariantCulture);
                case "computer": return Computer;
            }
            string v; return Data.TryGetValue(field, out v) ? (v ?? "") : "";
        }
        public string First(params string[] f) { foreach (var n in f) { string v = Get(n); if (v.Length > 0 && v != "-") return v; } return ""; }
    }

    public interface ILogEventSource
    {
        /// <summary>Returnerar händelser nyare än afterRecordId, nyast först. Kastar vid fel.</summary>
        List<LogEvent> Read(string channel, long afterRecordId, ICollection<int> eventIds, int max, DateTime notBeforeUtc);
        /// <summary>Högsta postnummer i kanalen (0 om okänt). Används för att upptäcka rensad logg.</summary>
        long NewestRecordId(string channel);
    }

    /// <summary>Syntetisk källa för tester.</summary>
    public class MemoryLogSource : ILogEventSource
    {
        public List<LogEvent> Events = new List<LogEvent>();
        private long _id;
        public LogEvent Add(string ch, int id, DateTime t, params string[] kv)
        {
            var e = new LogEvent { Channel = ch, EventId = id, TimeUtc = t, RecordId = ++_id, Computer = "TEST" };
            for (int i = 0; i + 1 < kv.Length; i += 2) e.Data[kv[i]] = kv[i + 1];
            Events.Add(e);
            return e;
        }
        public List<LogEvent> Read(string channel, long after, ICollection<int> ids, int max, DateTime notBefore)
        {
            return Events.Where(e => e.Channel == channel && e.RecordId > after && e.TimeUtc >= notBefore && (ids == null || ids.Contains(e.EventId))).OrderByDescending(e => e.RecordId).Take(max).ToList();
        }
        public long NewestRecordId(string channel) { return Events.Where(e => e.Channel == channel).Select(e => e.RecordId).DefaultIfEmpty(0).Max(); }
    }

    /// <summary>Läser Windows händelseloggar.</summary>
    public class WindowsLogSource : ILogEventSource
    {
        public long NewestRecordId(string channel)
        {
            using (var r = new EventLogReader(new EventLogQuery(channel, PathType.LogName) { ReverseDirection = true }))
            using (var e = r.ReadEvent(TimeSpan.FromSeconds(5)))
                return e == null ? 0 : (e.RecordId ?? 0);
        }

        public List<LogEvent> Read(string channel, long after, ICollection<int> ids, int max, DateTime notBefore)
        {
            var cond = new List<string>();
            if (after > 0) cond.Add("EventRecordID > " + after.ToString(CultureInfo.InvariantCulture));
            else cond.Add("timediff(@SystemTime) <= " + (long)Math.Max(1000, (DateTime.UtcNow - notBefore).TotalMilliseconds));
            // XPath i händelseloggen tål bara ett begränsat antal uttryck; filtrera i koden vid många id.
            if (ids != null && ids.Count > 0 && ids.Count <= 15) cond.Add("(" + string.Join(" or ", ids.Select(i => "EventID=" + i).ToArray()) + ")");
            var q = new EventLogQuery(channel, PathType.LogName, "*[System[" + string.Join(" and ", cond.ToArray()) + "]]") { ReverseDirection = true };
            var res = new List<LogEvent>();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            using (var r = new EventLogReader(q))
            {
                while (res.Count < max && sw.ElapsedMilliseconds < 15000)
                {
                    using (var e = r.ReadEvent(TimeSpan.FromSeconds(5)))
                    {
                        if (e == null) break;
                        if (ids != null && !ids.Contains(e.Id)) continue;
                        var le = LogRuleEngine.ParseEventXml(e.ToXml());
                        if (le != null) { le.Channel = channel; res.Add(le); }
                    }
                }
            }
            return res;
        }
    }

    public class LogCondition { public string field = "", pattern = ""; public bool negate; }

    /// <summary>Regeldefinition. Samma format används i rules.local.json.</summary>
    public class LogRule
    {
        public string id = "";
        public int level;
        public string description = "";
        public string channel = "";
        public List<int> eventIds = new List<int>();
        public List<LogCondition> conditions = new List<LogCondition>();
        public List<string> mitre = new List<string>();
        public List<string> groups = new List<string>();
        /// <summary>Korrelation: regeln utlöses när ifMatchedRule träffat frequency gånger inom timeframeSeconds.</summary>
        public string ifMatchedRule = "";
        public int frequency;
        public int timeframeSeconds;
        public string groupBy = "";
        /// <summary>Minsta tid mellan två larm för samma regel och grupp.</summary>
        public int ignoreSeconds;
        public bool disabled;
    }

    public class LogRuleFile { public int schema = 1; public List<LogRule> rules = new List<LogRule>(); }

    public class RuleAlert
    {
        public string Id = "", TimeUtc = "", RuleId = "", Description = "", Severity = "", Channel = "", Computer = "", Details = "";
        public int Level, EventId, Count = 1;
        public long RecordId;
        public List<string> Mitre = new List<string>();
        public List<string> Groups = new List<string>();
        public string SourceIp = "", User = "", ProcessName = "", ProcessPath = "", FilePath = "";
        public int Pid;
        /// <summary>Tid då händelsen inträffade, används för att inte agera på en återanvänd PID.</summary>
        public long EventTicks;
    }

    public class LogBookmarks { public Dictionary<string, long> Channels = new Dictionary<string, long>(); }

    /// <summary>Regelsystem för händelseloggar med nivåer 0–15 och frekvenskorrelation.</summary>
    public class LogRuleEngine
    {
        private readonly ILogEventSource _src;
        private readonly string _bookmarkPath;
        private readonly AuditLog _audit;
        private readonly object _lock = new object();
        private readonly List<LogRule> _rules = new List<LogRule>();
        private readonly Dictionary<LogCondition, Regex> _rx = new Dictionary<LogCondition, Regex>();
        private readonly Dictionary<string, List<DateTime>> _windows = new Dictionary<string, List<DateTime>>();
        private readonly Dictionary<string, DateTime> _lastFired = new Dictionary<string, DateTime>();
        private LogBookmarks _marks;

        public int MinAlertLevel = 3;
        public int MaxEventsPerChannel = 500;
        public int FirstRunLookbackMinutes = 60;
        public List<string> Errors = new List<string>();
        /// <summary>Kanalstatus för gränssnittet, t.ex. "OK" eller "Kräver administratör".</summary>
        public Dictionary<string, string> ChannelStatus = new Dictionary<string, string>();

        public LogRuleEngine(ILogEventSource source, string bookmarkPath, AuditLog audit, IEnumerable<string> aiDomains)
        {
            _src = source; _bookmarkPath = bookmarkPath; _audit = audit;
            _marks = SiemUtil.Load<LogBookmarks>(bookmarkPath) ?? new LogBookmarks();
            if (_marks.Channels == null) _marks.Channels = new Dictionary<string, long>();
            foreach (var r in BuiltInRules(aiDomains)) AddRule(r);
        }

        public List<LogRule> GetRules() { lock (_lock) return _rules.ToList(); }

        // ---------- Avkodning ----------

        public static LogEvent ParseEventXml(string xml)
        {
            if (string.IsNullOrEmpty(xml)) return null;
            try
            {
                var doc = new XmlDocument { XmlResolver = null };
                using (var sr = new StringReader(xml))
                using (var xr = XmlReader.Create(sr, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
                    doc.Load(xr);
                var ev = new LogEvent();
                int unnamed = 0;
                foreach (XmlNode sec in doc.DocumentElement.ChildNodes)
                {
                    if (sec.LocalName == "System")
                        foreach (XmlNode n in sec.ChildNodes)
                        {
                            var el = n as XmlElement; if (el == null) continue;
                            switch (el.LocalName)
                            {
                                case "EventID": int.TryParse(el.InnerText, out ev.EventId); break;
                                case "EventRecordID": long.TryParse(el.InnerText, out ev.RecordId); break;
                                case "Channel": ev.Channel = el.InnerText; break;
                                case "Computer": ev.Computer = el.InnerText; break;
                                case "Provider": ev.Provider = el.GetAttribute("Name"); break;
                                case "TimeCreated": ev.TimeUtc = SiemUtil.ParseIso(el.GetAttribute("SystemTime")); break;
                                case "Execution": ev.Data["ExecutionProcessId"] = el.GetAttribute("ProcessID"); break;
                            }
                        }
                    else if (sec.LocalName == "EventData")
                        foreach (XmlNode n in sec.ChildNodes)
                        {
                            var el = n as XmlElement; if (el == null) continue;
                            string name = el.GetAttribute("Name");
                            ev.Data[name.Length > 0 ? name : "Data" + (unnamed++)] = el.InnerText;
                        }
                    else if (sec.LocalName == "UserData")
                        foreach (XmlNode inner in sec.ChildNodes)
                            foreach (XmlNode n in inner.ChildNodes) if (n is XmlElement) ev.Data[n.LocalName] = n.InnerText;
                }
                return ev;
            }
            catch (XmlException) { return null; }
        }

        // ---------- Regler ----------

        public bool AddRule(LogRule r)
        {
            if (r == null || string.IsNullOrWhiteSpace(r.id)) { Errors.Add("Regel saknar id"); return false; }
            if (r.level < 0 || r.level > 15) { Errors.Add(r.id + ": nivån måste vara 0–15"); return false; }
            if (r.eventIds == null) r.eventIds = new List<int>();
            if (r.conditions == null) r.conditions = new List<LogCondition>();
            if (r.mitre == null) r.mitre = new List<string>();
            if (r.groups == null) r.groups = new List<string>();
            bool corr = !string.IsNullOrEmpty(r.ifMatchedRule);
            if (corr && (r.frequency < 2 || r.timeframeSeconds <= 0)) { Errors.Add(r.id + ": korrelation kräver frequency >= 2 och timeframeSeconds > 0"); return false; }
            if (!corr && (string.IsNullOrEmpty(r.channel) || (r.eventIds.Count == 0 && r.conditions.Count == 0))) { Errors.Add(r.id + ": kanal och minst ett villkor krävs"); return false; }
            var compiled = new List<KeyValuePair<LogCondition, Regex>>();
            foreach (var c in r.conditions)
            {
                if (c == null || string.IsNullOrEmpty(c.pattern)) { Errors.Add(r.id + ": tomt villkor"); return false; }
                try { compiled.Add(new KeyValuePair<LogCondition, Regex>(c, SiemUtil.SafeRegex(c.pattern))); }
                catch (ArgumentException ex) { Errors.Add(r.id + ": ogiltigt mönster (" + ex.Message + ")"); return false; }
            }
            lock (_lock)
            {
                _rules.RemoveAll(x => string.Equals(x.id, r.id, StringComparison.OrdinalIgnoreCase));
                _rules.Add(r);
                foreach (var kv in compiled) _rx[kv.Key] = kv.Value;
            }
            return true;
        }

        public int LoadCustomRules(string path)
        {
            try { return File.Exists(path) ? LoadCustomRulesJson(File.ReadAllText(path, Encoding.UTF8)) : 0; }
            catch (Exception ex) { Errors.Add("rules.local.json: " + ex.Message); return 0; }
        }

        /// <summary>Läser egna regler. Samma id som en inbyggd regel ersätter den.</summary>
        public int LoadCustomRulesJson(string json)
        {
            try
            {
                string t = (json ?? "").Trim();
                if (t.StartsWith("[")) t = "{\"rules\":" + t + "}";
                var f = SiemUtil.FromJson<LogRuleFile>(t);
                if (f == null || f.rules == null) return 0;
                return f.rules.Count(r => AddRule(r));
            }
            catch (Exception ex) { Errors.Add("rules.local.json: " + ex.Message); return 0; }
        }

        // ---------- Inläsning ----------

        /// <summary>Läser nya händelser sedan bokmärket och returnerar larm.</summary>
        public List<RuleAlert> Poll()
        {
            var all = new List<LogEvent>();
            var rules = GetRules().Where(r => !r.disabled && string.IsNullOrEmpty(r.ifMatchedRule)).ToList();
            bool changed = false;
            foreach (var g in rules.GroupBy(r => r.channel, StringComparer.OrdinalIgnoreCase))
            {
                string ch = g.Key;
                try
                {
                    long mark; _marks.Channels.TryGetValue(ch, out mark);
                    long newest = _src.NewestRecordId(ch);
                    if (newest > 0 && newest < mark) mark = 0; // loggen har rensats och numreringen börjat om
                    if (mark > 0 && newest == mark) { ChannelStatus[ch] = "OK"; continue; }
                    ICollection<int> ids = g.Any(r => r.eventIds.Count == 0) ? null : new HashSet<int>(g.SelectMany(r => r.eventIds));
                    var since = mark > 0 ? DateTime.MinValue : DateTime.UtcNow.AddMinutes(-FirstRunLookbackMinutes);
                    var got = _src.Read(ch, mark, ids, MaxEventsPerChannel, since);
                    all.AddRange(got);
                    long next = Math.Max(newest, got.Select(e => e.RecordId).DefaultIfEmpty(0).Max());
                    if (next > 0 && next != mark) { _marks.Channels[ch] = next; changed = true; }
                    ChannelStatus[ch] = "OK";
                }
                catch (UnauthorizedAccessException) { ChannelStatus[ch] = "Kräver administratör"; }
                catch (Exception ex) { ChannelStatus[ch] = ex.GetType().Name == "EventLogNotFoundException" ? "Finns inte" : "Fel: " + ex.Message; }
            }
            if (changed) { try { SiemUtil.Save(_bookmarkPath, _marks); } catch (Exception ex) { Errors.Add("Bokmärken: " + ex.Message); } }
            var alerts = Evaluate(all);
            foreach (var a in alerts.Take(100))
                SiemUtil.Log(_audit, "siem", "RULE_" + a.RuleId, a.SourceIp.Length > 0 ? a.SourceIp : (a.User.Length > 0 ? a.User : a.Channel),
                    "[Nivå " + a.Level + "] " + a.Description + " | " + a.Details + " [" + string.Join(",", a.Mitre.ToArray()) + "]");
            return alerts;
        }

        /// <summary>Utvärderar händelser i tidsordning.</summary>
        public List<RuleAlert> Evaluate(IEnumerable<LogEvent> events)
        {
            var res = new List<RuleAlert>();
            lock (_lock)
            {
                var active = _rules.Where(r => !r.disabled).ToList();
                var basic = active.Where(r => string.IsNullOrEmpty(r.ifMatchedRule)).ToList();
                var corr = active.Where(r => !string.IsNullOrEmpty(r.ifMatchedRule)).ToLookup(r => r.ifMatchedRule, StringComparer.OrdinalIgnoreCase);
                foreach (var e in events.Where(x => x != null).OrderBy(x => x.TimeUtc).ThenBy(x => x.RecordId))
                    foreach (var r in basic)
                    {
                        if (!string.Equals(r.channel, e.Channel, StringComparison.OrdinalIgnoreCase)) continue;
                        if (r.eventIds.Count > 0 && !r.eventIds.Contains(e.EventId)) continue;
                        if (!Matches(r, e)) continue;
                        Fire(r, e, 1, corr, res, 0);
                    }
                if (_windows.Count > 5000) _windows.Clear();
                if (_lastFired.Count > 5000) _lastFired.Clear();
            }
            return res;
        }

        // Ofarlig återställning av miljövariabler som vissa utvecklarverktyg använder. Bara exakt detta uttryck tas bort;
        // all annan avkodning i samma skript bedöms som vanligt.
        private static readonly Regex EnvRestore = new Regex(@"Set-Item -LiteralPath 'Env:[A-Za-z0-9_().\- ]{1,128}' -Value \(\[System\.Text\.Encoding\]::UTF8\.GetString\(\[System\.Convert\]::FromBase64String\('[A-Za-z0-9+/=]*'\)\)\)(?=\s|$)", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));
        private static readonly Regex EnvTemplate = new Regex(@"'Set-Item -LiteralPath ''Env:\{0\}'' -Value \(\[System\.Text\.Encoding\]::UTF8\.GetString\(\[System\.Convert\]::FromBase64String\(''\{1\}''\)\)\)'", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

        public static string StripBenignDecoding(string text)
        {
            if (string.IsNullOrEmpty(text) || text.IndexOf("FromBase64String", StringComparison.Ordinal) < 0) return text ?? "";
            try { return EnvTemplate.Replace(EnvRestore.Replace(text, " "), " "); }
            catch (RegexMatchTimeoutException) { return text; }
        }

        private bool Matches(LogRule r, LogEvent e)
        {
            bool strip = r.id == "HG-3001";
            foreach (var c in r.conditions)
            {
                string v = e.Get(c.field);
                if (v.Length > 32768) v = v.Substring(0, 32768);
                if (strip) v = StripBenignDecoding(v);
                if (SiemUtil.IsMatch(_rx[c], v) == c.negate) return false;
            }
            return true;
        }

        private void Fire(LogRule r, LogEvent e, int count, ILookup<string, LogRule> corr, List<RuleAlert> res, int depth)
        {
            if (r.level > 0 && r.level >= MinAlertLevel)
            {
                bool emit = true;
                if (r.ignoreSeconds > 0)
                {
                    string k = r.id + "|" + (string.IsNullOrEmpty(r.groupBy) ? "" : e.Get(r.groupBy));
                    DateTime last;
                    if (_lastFired.TryGetValue(k, out last) && (e.TimeUtc - last).TotalSeconds < r.ignoreSeconds) emit = false;
                    else _lastFired[k] = e.TimeUtc;
                }
                if (emit) res.Add(Build(r, e, count));
            }
            if (depth > 3) return;
            foreach (var c in corr[r.id])
            {
                if (!Matches(c, e)) continue;
                string k = c.id + "|" + (string.IsNullOrEmpty(c.groupBy) ? "" : e.Get(c.groupBy).ToLowerInvariant());
                List<DateTime> w;
                if (!_windows.TryGetValue(k, out w)) _windows[k] = w = new List<DateTime>();
                w.RemoveAll(t => (e.TimeUtc - t).TotalSeconds > c.timeframeSeconds);
                w.Add(e.TimeUtc);
                if (w.Count >= c.frequency) { int n = w.Count; w.Clear(); Fire(c, e, n, corr, res, depth + 1); }
            }
        }

        private static int ParsePid(string s)
        {
            int v;
            if (string.IsNullOrEmpty(s)) return 0;
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return int.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out v) ? v : 0;
            return int.TryParse(s, out v) ? v : 0;
        }

        private static RuleAlert Build(LogRule r, LogEvent e, int count)
        {
            var a = new RuleAlert
            {
                Id = SiemUtil.NewId(), TimeUtc = SiemUtil.Iso(e.TimeUtc), EventTicks = e.TimeUtc.Ticks, RuleId = r.id, Level = r.level, Severity = SiemUtil.Severity(r.level),
                Description = r.description ?? "", Channel = e.Channel, EventId = e.EventId, RecordId = e.RecordId, Computer = e.Computer, Count = count,
                Mitre = r.mitre.ToList(), Groups = r.groups.ToList()
            };
            a.SourceIp = string.Equals(e.Get("Initiated"), "false", StringComparison.OrdinalIgnoreCase) ? e.First("SourceIp") : e.First("IpAddress", "DestinationIp", "SourceIp", "ClientAddress");
            a.User = e.First("TargetUserName", "MemberName", "User", "SubjectUserName", "Detection User");
            a.ProcessPath = e.First("Image", "NewProcessName", "SourceImage");
            a.Pid = ParsePid(e.First("NewProcessId", "ProcessId"));
            if (a.ProcessPath.Length > 0) a.ProcessName = a.ProcessPath.Substring(a.ProcessPath.LastIndexOfAny(new[] { '\\', '/' }) + 1);
            a.FilePath = e.First("TargetFilename");
            if (a.FilePath.Length == 0)
            {
                var m = Regex.Match(e.Get("Path"), @"file:_([^;]+)");
                if (m.Success) a.FilePath = m.Groups[1].Value.Trim();
            }
            var parts = new List<string>();
            if (count > 1) parts.Add(count + " träffar");
            if (a.User.Length > 0) parts.Add("användare=" + a.User);
            if (a.SourceIp.Length > 0) parts.Add("ip=" + a.SourceIp);
            foreach (var f in new[] { "ServiceName", "ImagePath", "TaskName", "Threat Name", "Path", "QueryName", "DestinationHostname", "CommandLine", "ScriptBlockText" })
            {
                string v = e.Get(f);
                if (v.Length > 0 && v != "-") parts.Add(f + "=" + SiemUtil.Cut(v.Replace("\r", " ").Replace("\n", " "), 300));
            }
            a.Details = string.Join("; ", parts.ToArray());
            return a;
        }

        // ---------- Inbyggda regler (egna formuleringar) ----------

        private static LogRule R(string id, int lvl, string ch, string ids, string desc, string mitre, string groups, params string[] conds)
        {
            var r = new LogRule { id = id, level = lvl, channel = ch, description = desc, mitre = SiemUtil.Split(mitre), groups = SiemUtil.Split(groups) };
            r.eventIds = SiemUtil.Split(ids).Select(x => int.Parse(x, CultureInfo.InvariantCulture)).ToList();
            for (int i = 0; i + 1 < conds.Length; i += 2)
            {
                bool neg = conds[i].StartsWith("!");
                r.conditions.Add(new LogCondition { field = neg ? conds[i].Substring(1) : conds[i], pattern = conds[i + 1], negate = neg });
            }
            return r;
        }

        private static LogRule C(string id, int lvl, string of, int freq, int secs, string by, string desc, string mitre, string groups)
        {
            return new LogRule { id = id, level = lvl, ifMatchedRule = of, frequency = freq, timeframeSeconds = secs, groupBy = by, description = desc, mitre = SiemUtil.Split(mitre), groups = SiemUtil.Split(groups) };
        }

        private static LogRule Quiet(LogRule r, string by, int secs) { r.groupBy = by; r.ignoreSeconds = secs; return r; }

        public static readonly string[] DefaultAiDomains = { "api.openai.com", "chatgpt.com", "api.anthropic.com", "claude.ai", "generativelanguage.googleapis.com", "api.mistral.ai", "api.deepseek.com", "api.x.ai", "openrouter.ai", "api.groq.com", "api.together.xyz", "api.perplexity.ai", "ollama.com" };

        public static List<LogRule> BuiltInRules(IEnumerable<string> aiDomains)
        {
            const string S = LogChannels.Security, Y = LogChannels.System, P = LogChannels.PowerShell, D = LogChannels.Defender, M = LogChannels.Sysmon;
            var doms = (aiDomains ?? new string[0]).Concat(DefaultAiDomains).Where(d => !string.IsNullOrWhiteSpace(d) && d.Contains(".")).Select(d => Regex.Escape(d.Trim().TrimStart('*', '.').ToLowerInvariant())).Distinct().Take(300).ToArray();
            string ai = @"(?:^|\.)(?:" + string.Join("|", doms) + @")\.?$";
            const string shell = @"(?:^|\\)(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msbuild|certutil)\.exe$";
            const string enc = @"(?:^|\s)[-/]e(?:c|n|nc|nco\w*)?\s+[A-Za-z0-9+/=]{20,}";
            const string tunBin = @"(?:^|[\\/\s""'])(?:ngrok|cloudflared|frpc|frps|chisel|rathole|ligolo(?:-ng)?(?:-agent|-proxy)?|zrok2?|pagekite|localtunnel|pinggy|iodined?|dnscat2?|inlets(?:-pro)?)(?:[-_][\w.-]{0,40})?\.exe";
            const string tunCmd = @"(?:^|[\\/\s""'&;(])(?:cloudflared(?:\.exe)?[""']?\s+(?:[^\r\n;|]{0,200}\s)?(?:tunnel|--url)\b|ngrok(?:\.exe)?[""']?\s+(?:http|tcp|tls|start|service|tunnel)\b|frp[cs](?:\.exe)?[""']?\s+(?:-c|--config|tcp|http|stcp|xtcp)\b|chisel(?:\.exe)?[""']?\s+(?:client|server)\b|rathole(?:\.exe)?[""']?\s+(?:-c|--client|-s|--server)\b|bore(?:\.exe)?[""']?\s+(?:local|server)\b|zrok2?(?:\.exe)?[""']?\s+share\b|ligolo\S*\s+-connect\b|devtunnel(?:\.exe)?[""']?\s+host\b|tailscale(?:\.exe)?[""']?\s+funnel\s+\d|localtunnel\s)|pyngrok|@ngrok/ngrok";
            const string revCmd = @"(?:^|[\\/\s""'])(?:ssh|autossh|plink)(?:\.exe)?[""']?\s+(?:[^\r\n;|]{0,200}?\s)?(?:(?-i:-[46AaCfGgKkMNnqsTtVvXxYy]{0,10}R)(?:\s|\d|\[|localhost)|-o\s*RemoteForward)|netsh(?:\.exe)?[""']?\s+int\w*\s+portproxy\s+(?:add|set)\b";
            const string ownFw = @"NetFirewallRule -DisplayName 'HashaGO-AI-Lockdown-";
            var l = new List<LogRule>
            {
                R("HG-1000", 2, S, "4625", "Misslyckad inloggning", "T1110", "autentisering"),
                C("HG-1001", 10, "HG-1000", 5, 120, "IpAddress", "Misstänkt lösenordsgissning: 5 misslyckade inloggningar inom 2 minuter", "T1110", "autentisering,brute_force"),
                C("HG-1002", 12, "HG-1000", 20, 300, "", "Omfattande lösenordsattack: 20 misslyckade inloggningar inom 5 minuter", "T1110.003", "autentisering,brute_force"),
                R("HG-1003", 8, S, "4740", "Användarkonto utelåst", "T1110", "autentisering"),
                R("HG-1004", 3, S, "4624", "Inloggning via fjärrskrivbord", "T1021.001", "autentisering,fjärr", "LogonType", "^10$"),
                R("HG-1010", 12, S, "1102", "Säkerhetsloggen har rensats", "T1685.005", "loggmanipulation"),
                R("HG-1011", 12, Y, "104", "En händelselogg har rensats", "T1685.005", "loggmanipulation"),
                R("HG-1012", 6, S, "4719", "Granskningsprincipen har ändrats", "T1685.001", "loggmanipulation", "!SubjectUserName", @"\$$"),
                R("HG-1020", 8, S, "4720", "Nytt användarkonto skapat", "T1136.001", "konton"),
                R("HG-1021", 12, S, "4732,4728,4756", "Konto tillagt i administratörsgrupp", "T1098.007", "konton,behörighet", "TargetSid", @"^S-1-5-32-544$|-512$|-519$"),
                R("HG-1022", 5, S, "4732", "Konto tillagt i lokal grupp", "T1098.007", "konton", "!TargetSid", @"^S-1-5-32-544$"),
                R("HG-1023", 6, S, "4722", "Användarkonto aktiverat", "T1098", "konton"),
                R("HG-1030", 5, Y, "7045", "Ny tjänst installerad", "T1543.003", "persistens"),
                R("HG-1031", 12, Y, "7045", "Ny tjänst startar från misstänkt plats eller via skal", "T1543.003,T1569.002", "persistens", "ImagePath", @"\\(?:Temp|Users\\Public|AppData)\\|(?:powershell|cmd)(?:\.exe)?[""]?\s|%COMSPEC%"),
                R("HG-1035", 12, Y, "7045", "Tunnelverktyg installerat som tjänst", "T1572,T1090,T1543.003", "persistens,tunnel", "ImagePath", tunBin + "|" + tunCmd),
                R("HG-1032", 7, S, "4697", "Ny tjänst installerad (säkerhetsloggen)", "T1543.003", "persistens"),
                R("HG-1033", 5, S, "4698", "Ny schemalagd aktivitet skapad", "T1053.005", "persistens"),
                R("HG-1034", 10, S, "4698", "Schemalagd aktivitet kör misstänkt kommando", "T1053.005,T1059.001", "persistens", "TaskContent", @"(?:powershell|mshta|wscript|cscript)[^<]*</Command>|-enc\w*\s|\\Users\\Public\\|\\Temp\\"),

                R("HG-2000", 12, D, "1006,1116", "Defender har upptäckt skadlig kod", "T1204.002", "skadlig_kod"),
                R("HG-2001", 10, D, "1007,1117", "Defender har åtgärdat skadlig kod", "T1204.002", "skadlig_kod"),
                R("HG-2002", 14, D, "1008,1118,1119", "Defender kunde inte åtgärda skadlig kod", "T1204.002", "skadlig_kod"),
                R("HG-2003", 12, D, "5001", "Defenders realtidsskydd har stängts av", "T1685", "skydd_avstängt"),
                R("HG-2004", 12, D, "5010,5012", "Defenders genomsökning har stängts av", "T1685", "skydd_avstängt"),
                R("HG-2005", 10, D, "5007", "Undantag tillagt i Defender", "T1685", "skydd_avstängt", "New Value", @"\\Exclusions\\"),
                R("HG-2006", 10, D, "5013", "Manipulationsskyddet blockerade en ändring i Defender", "T1685", "skydd_avstängt"),

                R("HG-3000", 8, P, "4104", "PowerShell hämtar och kör kod från nätet", "T1059.001,T1105", "powershell", "ScriptBlockText", @"DownloadString|DownloadFile|DownloadData|Net\.WebClient|Start-BitsTransfer", "ScriptBlockText", @"\bIEX\b|Invoke-Expression|Invoke-Item|Start-Process|\.Invoke\("),
                R("HG-3001", 8, P, "4104", "PowerShell avkodar och kör dold kod", "T1059.001,T1027.010", "powershell", "ScriptBlockText", @"FromBase64String", "ScriptBlockText", @"\bIEX\b|Invoke-Expression|\[Reflection\.Assembly\]::Load"),
                R("HG-3002", 8, P, "4104", "PowerShell startar ett kodat kommando", "T1059.001,T1027.010", "powershell", "ScriptBlockText", @"(?:powershell|pwsh)[^\r\n]{0,80}\s-e(?:c|nc\w*)\s+[A-Za-z0-9+/=]{20,}"),
                R("HG-3003", 13, P, "4104", "Kända angreppsverktyg i PowerShell-skript", "T1059.001,T1003.001", "powershell", "ScriptBlockText", @"Invoke-Mimikatz|Invoke-Shellcode|Invoke-ReflectivePEInjection|sekurlsa::|Invoke-Kerberoast|AmsiUtils"),
                R("HG-3004", 12, P, "4104", "PowerShell försöker stänga av eller kringgå Defender", "T1685", "powershell,skydd_avstängt", "ScriptBlockText", @"(?:Set|Add)-MpPreference[^\r\n]*(?:-Disable\w+\s+\$?(?:true|1)|-Exclusion(?:Path|Process|Extension))"),
                R("HG-3005", 7, P, "4104", "PowerShell hämtar innehåll från nätet", "T1105", "powershell", "ScriptBlockText", @"\.DownloadString\(", "!ScriptBlockText", ownFw),

                R("HG-3006", 10, P, "4104", "PowerShell startar ett tunnelverktyg", "T1572,T1090", "powershell,tunnel", "ScriptBlockText", tunCmd),
                R("HG-4000", 8, M, "1", "Kodat PowerShell-kommando startat", "T1059.001,T1027.010", "process", "Image", @"(?:powershell|pwsh)\.exe$", "CommandLine", enc),
                R("HG-4001", 8, S, "4688", "Kodat PowerShell-kommando startat", "T1059.001,T1027.010", "process", "NewProcessName", @"(?:powershell|pwsh)\.exe$", "CommandLine", enc),
                R("HG-4002", 14, M, "1", "Försök att radera skuggkopior eller säkerhetskopior", "T1490", "process,utpressning", "CommandLine", @"vssadmin(?:\.exe)?[""]?\s+delete\s+shadows|wmic(?:\.exe)?[""]?\s+shadowcopy\s+delete|wbadmin(?:\.exe)?[""]?\s+delete\s+(?:catalog|systemstatebackup)"),
                R("HG-4003", 14, S, "4688", "Försök att radera skuggkopior eller säkerhetskopior", "T1490", "process,utpressning", "CommandLine", @"vssadmin(?:\.exe)?[""]?\s+delete\s+shadows|wmic(?:\.exe)?[""]?\s+shadowcopy\s+delete|wbadmin(?:\.exe)?[""]?\s+delete\s+(?:catalog|systemstatebackup)"),
                R("HG-4004", 10, M, "1", "Office-program startade ett kommandoskal", "T1204.002,T1059", "process", "ParentImage", @"(?:winword|excel|powerpnt|outlook)\.exe$", "Image", shell),
                R("HG-4005", 10, M, "1", "AI-motor startade ett kommandoskal", "T1059,AML.T0050", "process,ai", "ParentImage", @"(?:ollama|llama-server|koboldcpp|llamafile)[^\\]*\.exe$", "Image", @"(?:powershell|pwsh|wscript|cscript|mshta)\.exe$"),
                R("HG-4006", 10, M, "1", "Tunnelverktyg startat", "T1572,T1090", "process,tunnel", "CommandLine", tunCmd + "|" + tunBin),
                R("HG-4008", 10, S, "4688", "Tunnelverktyg startat", "T1572,T1090", "process,tunnel", "CommandLine", tunCmd + "|" + tunBin),
                R("HG-4009", 10, M, "1", "Omvänd SSH-tunnel eller portvidarebefordran", "T1090,T1572", "process,tunnel", "CommandLine", revCmd),
                R("HG-4013", 10, S, "4688", "Omvänd SSH-tunnel eller portvidarebefordran", "T1090,T1572", "process,tunnel", "CommandLine", revCmd),
                R("HG-4014", 10, M, "1", "Omdöpt tunnelverktyg startat", "T1572,T1090,T1036", "process,tunnel", "OriginalFileName", @"^(?:ngrok|cloudflared|frpc|frps|chisel|rathole)(?:\.exe)?$", "!Image", tunBin + "$"),
                R("HG-4007", 12, M, "1", "Händelselogg rensas från kommandoraden", "T1685.005", "process,loggmanipulation", "CommandLine", @"wevtutil(?:\.exe)?[""]?\s+(?:cl|clear-log)\s"),
                R("HG-4010", 3, M, "3", "Anslutning till AI-tjänst", "T1102", "nätverk,ai", "DestinationHostname", ai),
                R("HG-4011", 10, M, "3", "Skriptvärd eller systemverktyg ansluter till AI-tjänst", "T1102,T1567,AML.T0096", "nätverk,ai", "DestinationHostname", ai, "Image", shell),
                R("HG-4012", 8, M, "3", "Inkommande anslutning till lokal AI-server från annan dator", "AML.T0040", "nätverk,ai", "Initiated", "^false$", "DestinationPort", "^(?:11434|8188|7860|4891)$", "!SourceIp", @"^(?:127\.|::1$|0:0:0:0:0:0:0:1$)"),
                R("HG-4020", 3, M, "22", "DNS-uppslag mot AI-tjänst", "T1102", "dns,ai", "QueryName", ai),
                R("HG-4021", 9, M, "22", "Skriptvärd eller systemverktyg slår upp AI-tjänst", "T1102,AML.T0096", "dns,ai", "QueryName", ai, "Image", shell),
                R("HG-4022", 10, M, "22", "DNS-uppslag mot tunneltjänst", "T1572,T1090", "dns,tunnel", "QueryName", @"(?:^|\.)(?:trycloudflare\.com|ngrok(?:-free)?\.(?:app|io|dev)|serveo\.net|localhost\.run|pinggy\.(?:io|link)|loca\.lt|pagekite\.me|zrok\.io)\.?$"),
                R("HG-4030", 12, M, "10", "Misstänkt åtkomst till LSASS-minnet", "T1003.001", "inloggningsuppgifter", "TargetImage", @"\\lsass\.exe$", "GrantedAccess", "^0x(?:1010|1410|1438|143a|1fffff)$", "!SourceImage", @"\\(?:MsMpEng|svchost|csrss|wininit|wmiprvse|lsm|services)\.exe$"),
                R("HG-4040", 8, M, "11", "Körbar fil skapad i autostartmappen", "T1547.001", "persistens,fil", "TargetFilename", @"\\Start Menu\\Programs\\Startup\\.+\.(?:exe|bat|cmd|ps1|vbs|js|lnk|hta|scr)$")
            };
            foreach (var r in l)
            {
                if (r.id == "HG-4010" || r.id == "HG-4011") Quiet(r, "Image", 600);
                if (r.id == "HG-4012") Quiet(r, "SourceIp", 600);
                if (r.id == "HG-4020" || r.id == "HG-4021" || r.id == "HG-4022") Quiet(r, "QueryName", 600);
                if (r.id == "HG-4006" || r.id == "HG-4008") Quiet(r, "CommandLine", 300);
                if (r.id.StartsWith("HG-300")) Quiet(r, "ScriptBlockId", 60);
            }
            return l;
        }
    }
}
