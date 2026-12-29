using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Net;

namespace HashaGoAiManager
{
    /// <summary>Enhetligt fynd från valfri modul.</summary>
    public class ComplianceFinding
    {
        public string Source = "", Title = "", Target = "", Details = "", TimeUtc = "";
        public int Level;
        public string Severity = "";
        public List<string> Mitre = new List<string>();
        public ComplianceMapping Compliance = new ComplianceMapping();
    }

    public class MitreTacticRow { public string Framework = "", TacticId = "", Name = ""; public int Count, MaxLevel; }
    public class MitreTechniqueRow { public string Framework = "", TechniqueId = "", Name = "", Tactics = ""; public int Count, MaxLevel; }
    public class FrameworkRow { public string Framework = ""; public int Findings, HighFindings, ControlsAffected, ChecksPassed, ChecksFailed, ScorePercent; }
    public class ControlRow { public string Framework = "", Control = "", Title = ""; public int Findings, MaxLevel, ChecksPassed, ChecksFailed; public string Status = ""; }
    public class SourceRow { public string Source = ""; public int Count, High, MaxLevel; }

    public class ComplianceReport
    {
        public string TimeUtc = "", HostName = "";
        public string Disclaimer = "Kopplingarna till regelverk är vägledande och utgör inget intyg om efterlevnad eller certifiering.";
        public int TotalFindings, HighFindings, ScaScorePercent;
        public List<ComplianceFinding> Findings = new List<ComplianceFinding>();
        public List<SourceRow> Sources = new List<SourceRow>();
        public List<MitreTacticRow> Tactics = new List<MitreTacticRow>();
        public List<MitreTechniqueRow> Techniques = new List<MitreTechniqueRow>();
        public List<FrameworkRow> Frameworks = new List<FrameworkRow>();
        public List<ControlRow> Controls = new List<ControlRow>();
    }

    public class ComplianceInput
    {
        public ScanReport Scan;
        public IEnumerable<FimEvent> Fim;
        public ScaReport Sca;
        public IEnumerable<VulnFinding> Vulnerabilities;
        public IEnumerable<RuleAlert> Alerts;
        public IEnumerable<InventoryEvent> Inventory;
        public int MinLevel = 4;
    }

    /// <summary>Sammanställer fynd per MITRE ATT&amp;CK/ATLAS och per regelverk.</summary>
    public static class ComplianceDashboard
    {
        private static readonly Dictionary<string, string> TacticNames = new Dictionary<string, string>();
        private static readonly Dictionary<string, string[]> Techs = new Dictionary<string, string[]>();
        // Äldre ATT&CK-id som ersatts i senare versioner.
        private static readonly Dictionary<string, string> Alias = new Dictionary<string, string> { { "T1070.001", "T1685.005" }, { "T1562", "T1685" }, { "T1562.001", "T1685" }, { "T1562.002", "T1685.001" }, { "T1562.004", "T1686" }, { "T1562.006", "T1685" }, { "T1562.010", "T1689" } };
        private static readonly Regex MitreRx = new Regex(@"(?<![\w.])(AML\.T\d{4}|T1\d{3})(\.\d{3})?(?![\d])");

        private static readonly Dictionary<string, string> ControlTitles = new Dictionary<string, string>
        {
            {"Art. 21.2 a","Riskanalys och säkerhetspolicy"},{"Art. 21.2 b","Incidenthantering"},{"Art. 21.2 c","Driftskontinuitet"},{"Art. 21.2 d","Säkerhet i leveranskedjan"},
            {"Art. 21.2 e","Säkerhet vid förvärv, utveckling och underhåll"},{"Art. 21.2 f","Utvärdering av åtgärdernas effektivitet"},{"Art. 21.2 g","Grundläggande cyberhygien"},
            {"Art. 21.2 h","Kryptografi och kryptering"},{"Art. 21.2 i","Personalsäkerhet, åtkomstkontroll och tillgångshantering"},{"Art. 21.2 j","Flerfaktorsautentisering"},
            {"Art. 32.1 a","Pseudonymisering och kryptering"},{"Art. 32.1 b","Konfidentialitet, integritet, tillgänglighet och motståndskraft"},{"Art. 32.1 c","Återställning"},{"Art. 32.1 d","Regelbunden testning och utvärdering"},
            {"A.5.17","Autentiseringsinformation"},{"A.5.18","Åtkomsträttigheter"},{"A.5.21","Säkerhet i IKT-leveranskedjan"},{"A.8.1","Användarnas klientutrustning"},{"A.8.2","Privilegierade åtkomsträttigheter"},
            {"A.8.5","Säker autentisering"},{"A.8.7","Skydd mot skadlig kod"},{"A.8.8","Hantering av tekniska sårbarheter"},{"A.8.9","Konfigurationshantering"},{"A.8.12","Förebyggande av dataläckage"},
            {"A.8.15","Loggning"},{"A.8.16","Övervakningsaktiviteter"},{"A.8.19","Installation av programvara"},{"A.8.20","Nätverkssäkerhet"},{"A.8.24","Användning av kryptografi"}
        };

        static ComplianceDashboard()
        {
            foreach (var l in TacticTable.Split('\n')) { var c = l.Trim().Split('|'); if (c.Length == 2) TacticNames[c[0]] = c[1]; }
            foreach (var l in TechTable.Split('\n')) { var c = l.Trim().Split('|'); if (c.Length == 3) Techs[c[0]] = new[] { c[1], c[2] }; }
        }

        public static List<string> ExtractMitre(string text)
        {
            var l = new List<string>();
            foreach (Match m in MitreRx.Matches(text ?? ""))
            {
                string id = m.Value, a;
                if (Alias.TryGetValue(id, out a)) id = a;
                if (!l.Contains(id)) l.Add(id);
            }
            return l;
        }

        private static string[] Lookup(string id)
        {
            string[] t;
            if (Techs.TryGetValue(id, out t)) return t;
            int cut = id.LastIndexOf('.');
            if (cut > 3 && Techs.TryGetValue(id.Substring(0, cut), out t)) return t;
            return null;
        }

        public static string TechniqueName(string id) { var t = Lookup(id); return t == null ? "Okänd teknik" : t[0]; }
        public static List<string> TacticsOf(string id) { var t = Lookup(id); return t == null ? new List<string>() : SiemUtil.Split(t[1]); }
        public static string TacticName(string id) { string n; return TacticNames.TryGetValue(id, out n) ? n : id; }
        private static string Fw(string id) { return id.StartsWith("AML.") ? "MITRE ATLAS" : "MITRE ATT&CK"; }

        // Standardkopplingar per källa.
        private static ComplianceMapping MapFor(string src)
        {
            switch (src)
            {
                case "Process": case "Beteende": return ComplianceMapping.Of("10.1,13.2", "SI-3,SI-4", "A.8.7,A.8.16", "Art. 21.2 b", "Art. 32.1 b");
                case "Nätverk": return ComplianceMapping.Of("13.3,13.6", "SC-7,SI-4", "A.8.20,A.8.16", "Art. 21.2 b", "Art. 32.1 b");
                case "Modell": return ComplianceMapping.Of("2.3,16.4", "SR-3,SI-3", "A.5.21,A.8.7", "Art. 21.2 d", "Art. 32.1 b");
                case "MCP": case "Tillägg": case "Skugg-AI": return ComplianceMapping.Of("2.3,2.5", "CM-7,CM-11", "A.8.19,A.8.12", "Art. 21.2 d,Art. 21.2 i", "Art. 32.1 b");
                case "Persistens": return ComplianceMapping.Of("13.2", "SI-4", "A.8.16", "Art. 21.2 b", "Art. 32.1 b");
                case "Filintegritet": return ComplianceMapping.Of("3.14,13.1", "SI-7", "A.8.16", "Art. 21.2 b", "Art. 32.1 b");
                case "Sårbarhet": return ComplianceMapping.Of("7.1,7.4", "RA-5,SI-2", "A.8.8", "Art. 21.2 e", "Art. 32.1 d");
                case "Inventering": return ComplianceMapping.Of("1.1,2.1", "CM-8", "A.8.9", "Art. 21.2 i", "Art. 32.1 b");
                default: return ComplianceMapping.Of("8.11,13.1", "AU-6,SI-4", "A.8.15,A.8.16", "Art. 21.2 b", "Art. 32.1 b");
            }
        }

        private static IEnumerable<T> L<T>(IEnumerable<T> x) where T : class { return x == null ? Enumerable.Empty<T>() : x.Where(i => i != null); }
        private static bool Allowed(PolicyDecision d) { return d != null && d.Status == EffectiveStatus.Allowlisted; }

        private static string PersistMitre(string src)
        {
            src = (src ?? "").ToLowerInvariant();
            if (src.Contains("schemalagd")) return "T1053.005";
            if (src.Contains("tjänst")) return "T1543.003";
            if (src.Contains("wmi")) return "T1546.003";
            if (src.Contains("powershell")) return "T1546.013";
            return "T1547.001";
        }

        public static ComplianceReport Build(ComplianceInput inp)
        {
            inp = inp ?? new ComplianceInput();
            var rep = new ComplianceReport { TimeUtc = SiemUtil.Iso(DateTime.UtcNow), HostName = Environment.MachineName };
            Action<string, int, string, string, string, string, string, ComplianceMapping> add = (src, lvl, title, target, det, mitre, time, map) =>
            {
                if (lvl < inp.MinLevel) return;
                rep.Findings.Add(new ComplianceFinding { Source = src, Level = lvl, Severity = SiemUtil.Severity(lvl), Title = title ?? "", Target = target ?? "", Details = SiemUtil.Cut(det, 500), TimeUtc = time ?? "", Mitre = ExtractMitre(mitre), Compliance = map ?? MapFor(src) });
            };
            var s = inp.Scan;
            if (s != null)
            {
                string t = s.ScannedAt == DateTime.MinValue ? "" : SiemUtil.Iso(s.ScannedAt);
                foreach (var p in L(s.Processes))
                {
                    if (p.IsSelfProtected || Allowed(p.Decision)) continue;
                    if (!(p.IsTunnel || p.IsRemoteAccess || ThreatLogger.IsHigh(p.RiskLevel) || p.Category == "spoofing")) continue;
                    string m = p.Category == "spoofing" ? "T1036.005" : p.IsTunnel ? "T1572,AML.T0072" : p.IsRemoteAccess ? "T1219" : p.Category == "ai_script" ? "T1059,AML.T0050" : "T1059";
                    add("Process", Math.Max(5, SiemUtil.LevelFromScore(p.RiskScore)), "Riskprocess: " + p.Name, "PID " + p.Pid, p.Reason, m, t, null);
                }
                foreach (var n in L(s.Network))
                    if ((n.IsTunnel || n.IsLanExposed || ThreatLogger.IsHigh(n.RiskLevel)) && !Allowed(n.Decision))
                        add("Nätverk", Math.Max(5, SiemUtil.LevelFromScore(n.RiskScore)), n.IsTunnel ? "Nätverkstunnel" : n.IsLanExposed ? "Exponerad tjänst" : "Riskanslutning", n.ProcessName + " :" + n.LocalPort, n.EndpointLabel, (n.IsTunnel ? "T1572," : n.IsLanExposed ? "T1133," : "T1071,") + n.MitreAtlas, t, null);
                foreach (var b in L(s.BehaviorAlerts)) add("Beteende", Math.Max(7, SiemUtil.LevelFromScore(b.RiskScore)), b.RuleName, b.ProcessName, b.Details, b.MitreAtlas, t, null);
                foreach (var m in L(s.Models)) if (m.RiskScore >= 35 && !m.IsQuarantined) add("Modell", SiemUtil.LevelFromScore(m.RiskScore), "Riskabel modellfil", m.FilePath ?? m.FileName, m.Details, "T1195.001," + (m.MitreAtlas ?? "AML.T0010"), t, null);
                foreach (var m in L(s.McpConfigs)) if (m.IsRugPull || m.RiskScore >= 35) add("MCP", Math.Max(m.IsRugPull ? 10 : 0, SiemUtil.LevelFromScore(m.RiskScore)), m.IsRugPull ? "MCP-konfiguration ändrad" : "Riskabel MCP-server", m.ServerName, m.Details, m.MitreAtlas ?? "AML.T0110", t, null);
                foreach (var p in L(s.Persistence)) if (p.IsNewSinceBaseline || p.IsAiRelated || p.RiskScore >= 45) add("Persistens", Math.Max(5, SiemUtil.LevelFromScore(p.RiskScore)), "Persistens: " + p.Source, p.Name, p.Command, PersistMitre(p.Source) + "," + p.MitreAtlas, t, null);
                foreach (var x in L(s.Extensions)) if (x.RiskScore >= 55) add("Tillägg", SiemUtil.LevelFromScore(x.RiskScore), "Riskabelt webbläsartillägg", x.Browser + ": " + x.Name, x.HighRiskPermissions, "T1176," + x.MitreAtlas, t, null);
                foreach (var x in L(s.ShadowAi)) if (x.RiskScore >= 45) add("Skugg-AI", SiemUtil.LevelFromScore(x.RiskScore), x.Title, x.Location, x.Details, x.MitreAtlas, t, null);
            }
            foreach (var f in L(inp.Fim)) add("Filintegritet", f.Level, "Fil " + (f.ChangeText ?? "").ToLowerInvariant() + " (" + f.Category + ")", f.Path, string.Join(", ", (f.ChangedFields ?? new List<string>()).ToArray()), f.Mitre, f.TimeUtc, null);
            foreach (var v in L(inp.Vulnerabilities)) add("Sårbarhet", v.Level, v.Cve + (v.Kev ? " (aktivt utnyttjad)" : ""), v.InstalledName + " " + v.InstalledVersion, v.Title + ". " + v.Remediation, v.Mitre, "", null);
            foreach (var a in L(inp.Alerts)) add("Logglarm", a.Level, a.Description, !string.IsNullOrEmpty(a.SourceIp) ? a.SourceIp : a.User, a.Details, string.Join(",", (a.Mitre ?? new List<string>()).ToArray()), a.TimeUtc, null);
            foreach (var e in L(inp.Inventory)) add("Inventering", e.Level, e.Title, e.Target, e.Details, e.Mitre, e.TimeUtc, null);
            var checks = inp.Sca == null ? new List<ScaCheck>() : L(inp.Sca.Checks).ToList();
            if (inp.Sca != null) rep.ScaScorePercent = inp.Sca.ScorePercent;
            foreach (var c in checks) if (c.Result == ScaResult.Fail) add("Konfiguration", c.Level, "Underkänd: " + c.Title, c.Id, c.Evidence + ". " + c.Remediation, c.Mitre, inp.Sca.TimeUtc, c.Compliance);

            rep.Findings = rep.Findings.OrderByDescending(f => f.Level).ToList();
            rep.TotalFindings = rep.Findings.Count;
            rep.HighFindings = rep.Findings.Count(f => f.Level >= 10);
            rep.Sources = rep.Findings.GroupBy(f => f.Source).Select(g => new SourceRow { Source = g.Key, Count = g.Count(), High = g.Count(f => f.Level >= 10), MaxLevel = g.Max(f => f.Level) }).OrderByDescending(r => r.Count).ToList();

            var tac = new Dictionary<string, MitreTacticRow>();
            var tec = new Dictionary<string, MitreTechniqueRow>();
            foreach (var f in rep.Findings)
            {
                var seenTac = new HashSet<string>();
                foreach (var id in f.Mitre)
                {
                    var ts = TacticsOf(id);
                    MitreTechniqueRow r;
                    if (!tec.TryGetValue(id, out r)) tec[id] = r = new MitreTechniqueRow { Framework = Fw(id), TechniqueId = id, Name = TechniqueName(id), Tactics = string.Join(", ", ts.Select(TacticName).ToArray()) };
                    r.Count++; r.MaxLevel = Math.Max(r.MaxLevel, f.Level);
                    foreach (var x in ts) seenTac.Add(x);
                }
                foreach (var x in seenTac)
                {
                    MitreTacticRow r;
                    if (!tac.TryGetValue(x, out r)) tac[x] = r = new MitreTacticRow { Framework = Fw(x), TacticId = x, Name = TacticName(x) };
                    r.Count++; r.MaxLevel = Math.Max(r.MaxLevel, f.Level);
                }
            }
            rep.Tactics = tac.Values.OrderByDescending(r => r.Count).ThenBy(r => r.TacticId).ToList();
            rep.Techniques = tec.Values.OrderByDescending(r => r.Count).ThenBy(r => r.TechniqueId).ToList();

            var ctl = new Dictionary<string, ControlRow>();
            Func<string, string, ControlRow> row = (fw, c) =>
            {
                ControlRow r; string k = fw + "|" + c;
                if (!ctl.TryGetValue(k, out r)) { string ti; ctl[k] = r = new ControlRow { Framework = fw, Control = c, Title = ControlTitles.TryGetValue(c, out ti) ? ti : "" }; }
                return r;
            };
            var fws = new Dictionary<string, FrameworkRow>();
            foreach (var kv in new ComplianceMapping().All()) fws[kv.Key] = new FrameworkRow { Framework = kv.Key };
            foreach (var c in checks)
            {
                if (c.Result == ScaResult.NotApplicable || c.Compliance == null) continue;
                foreach (var kv in c.Compliance.All())
                {
                    if (kv.Value == null || kv.Value.Count == 0) continue;
                    if (c.Result == ScaResult.Pass) fws[kv.Key].ChecksPassed++; else fws[kv.Key].ChecksFailed++;
                    foreach (var id in kv.Value) { var r = row(kv.Key, id); if (c.Result == ScaResult.Pass) r.ChecksPassed++; else r.ChecksFailed++; }
                }
            }
            foreach (var f in rep.Findings)
                foreach (var kv in f.Compliance.All())
                {
                    if (kv.Value == null || kv.Value.Count == 0) continue;
                    fws[kv.Key].Findings++; if (f.Level >= 10) fws[kv.Key].HighFindings++;
                    foreach (var id in kv.Value.Distinct()) { var r = row(kv.Key, id); r.Findings++; r.MaxLevel = Math.Max(r.MaxLevel, f.Level); }
                }
            foreach (var r in ctl.Values)
            {
                r.Status = r.MaxLevel >= 10 ? "Åtgärd krävs" : (r.Findings > 0 || r.ChecksFailed > 0) ? "Bör ses över" : "Inga anmärkningar";
                if (r.Findings > 0) fws[r.Framework].ControlsAffected++;
            }
            foreach (var f in fws.Values) { int n = f.ChecksPassed + f.ChecksFailed; f.ScorePercent = n == 0 ? 0 : (int)Math.Round(100.0 * f.ChecksPassed / n); }
            rep.Frameworks = fws.Values.ToList();
            rep.Controls = ctl.Values.OrderBy(r => r.Framework).ThenByDescending(r => r.MaxLevel).ThenBy(r => r.Control).ToList();
            return rep;
        }

        // ---------- Export ----------

        private static string Row(params object[] c) { return string.Join(";", c.Select(x => AuditLog.CsvEsc(SiemUtil.Str(x))).ToArray()) + "\r\n"; }

        public static string ToCsv(ComplianceReport r)
        {
            var sb = new StringBuilder(Row("Avsnitt", "Källa/Ramverk", "Id", "Namn", "Mål", "Antal", "Nivå", "Status/Detaljer", "MITRE", "Tid (UTC)"));
            foreach (var f in r.Findings) sb.Append(Row("Fynd", f.Source, "", f.Title, f.Target, 1, f.Level, f.Details, string.Join(" ", f.Mitre.ToArray()), f.TimeUtc));
            foreach (var t in r.Tactics) sb.Append(Row("Taktik", t.Framework, t.TacticId, t.Name, "", t.Count, t.MaxLevel, "", t.TacticId, ""));
            foreach (var t in r.Techniques) sb.Append(Row("Teknik", t.Framework, t.TechniqueId, t.Name, t.Tactics, t.Count, t.MaxLevel, "", t.TechniqueId, ""));
            foreach (var c in r.Controls) sb.Append(Row("Kontroll", c.Framework, c.Control, c.Title, "", c.Findings, c.MaxLevel, c.Status + " (godkända " + c.ChecksPassed + ", underkända " + c.ChecksFailed + ")", "", ""));
            return sb.ToString();
        }

        private static string H(object o) { return WebUtility.HtmlEncode(SiemUtil.Str(o)); }

        private static void Table(StringBuilder sb, string title, string[] head, IEnumerable<object[]> rows)
        {
            sb.Append("<h2>").Append(H(title)).Append("</h2>");
            var list = rows.ToList();
            if (list.Count == 0) { sb.Append("<p>Inga poster.</p>"); return; }
            sb.Append("<table><tr>");
            foreach (var h in head) sb.Append("<th>").Append(H(h)).Append("</th>");
            sb.Append("</tr>");
            foreach (var r in list) { sb.Append("<tr>"); foreach (var c in r) sb.Append("<td>").Append(H(c)).Append("</td>"); sb.Append("</tr>\n"); }
            sb.Append("</table>");
        }

        public static string ToHtml(ComplianceReport r)
        {
            var sb = new StringBuilder("<!DOCTYPE html><html lang=\"sv\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>HashaGO säkerhetsrapport</title>");
            sb.Append("<style>body{font-family:Segoe UI,Arial,sans-serif;margin:2em;color:#222}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#eee}.note{color:#666}</style></head><body>");
            sb.Append("<h1>HashaGO säkerhets- och efterlevnadsrapport</h1><p>Dator: ").Append(H(r.HostName)).Append(" &middot; Skapad (UTC): ").Append(H(r.TimeUtc)).Append("</p>");
            sb.Append("<p><b>Fynd:</b> ").Append(r.TotalFindings).Append(" &middot; <b>Hög/kritisk:</b> ").Append(r.HighFindings).Append(" &middot; <b>Konfigurationspoäng:</b> ").Append(r.ScaScorePercent).Append(" %</p>");
            sb.Append("<p class=\"note\">").Append(H(r.Disclaimer)).Append("</p>");
            Table(sb, "Fynd per källa", new[] { "Källa", "Antal", "Hög/kritisk", "Högsta nivå" }, r.Sources.Select(x => new object[] { x.Source, x.Count, x.High, x.MaxLevel }));
            Table(sb, "Regelverk", new[] { "Ramverk", "Fynd", "Hög/kritisk", "Berörda kontroller", "Godkända", "Underkända", "Andel godkända" }, r.Frameworks.Select(x => new object[] { x.Framework, x.Findings, x.HighFindings, x.ControlsAffected, x.ChecksPassed, x.ChecksFailed, x.ScorePercent + " %" }));
            Table(sb, "MITRE-taktiker", new[] { "Ramverk", "Id", "Taktik", "Antal", "Högsta nivå" }, r.Tactics.Select(x => new object[] { x.Framework, x.TacticId, x.Name, x.Count, x.MaxLevel }));
            Table(sb, "MITRE-tekniker", new[] { "Ramverk", "Id", "Teknik", "Taktik", "Antal", "Högsta nivå" }, r.Techniques.Select(x => new object[] { x.Framework, x.TechniqueId, x.Name, x.Tactics, x.Count, x.MaxLevel }));
            Table(sb, "Kontroller", new[] { "Ramverk", "Kontroll", "Beskrivning", "Fynd", "Godkända", "Underkända", "Status" }, r.Controls.Select(x => new object[] { x.Framework, x.Control, x.Title, x.Findings, x.ChecksPassed, x.ChecksFailed, x.Status }));
            Table(sb, "Fynd", new[] { "Nivå", "Allvarlighet", "Källa", "Fynd", "Mål", "Detaljer", "MITRE" }, r.Findings.Select(x => new object[] { x.Level, x.Severity, x.Source, x.Title, x.Target, x.Details, string.Join(", ", x.Mitre.ToArray()) }));
            return sb.Append("</body></html>").ToString();
        }

        public static void ExportCsv(ComplianceReport r, string path) { File.WriteAllText(path, ToCsv(r), new UTF8Encoding(true)); }
        public static void ExportHtml(ComplianceReport r, string path) { File.WriteAllText(path, ToHtml(r), new UTF8Encoding(false)); }

        private const string TacticTable = @"TA0043|Kartläggning
TA0042|Resursuppbyggnad
TA0001|Initial åtkomst
TA0002|Exekvering
TA0003|Persistens
TA0004|Rättighetshöjning
TA0005|Döljande
TA0112|Försvagning av skydd
TA0006|Åtkomst till inloggningsuppgifter
TA0007|Utforskning
TA0008|Lateral förflyttning
TA0009|Insamling
TA0011|Ledning och styrning
TA0010|Datautförsel
TA0040|Påverkan
AML.TA0000|Åtkomst till AI-modell
AML.TA0001|Anpassning av AI-angrepp
AML.TA0002|Kartläggning
AML.TA0003|Resursuppbyggnad
AML.TA0004|Initial åtkomst
AML.TA0005|Exekvering
AML.TA0006|Persistens
AML.TA0007|Döljande
AML.TA0008|Utforskning
AML.TA0009|Insamling
AML.TA0010|Datautförsel
AML.TA0011|Påverkan
AML.TA0012|Rättighetshöjning
AML.TA0013|Åtkomst till inloggningsuppgifter
AML.TA0014|Ledning och styrning
AML.TA0015|Lateral förflyttning
AML.TA0016|Försvagning av skydd";
        private const string TechTable = @"T1003|OS Credential Dumping|TA0006
T1003.001|LSASS Memory|TA0006
T1005|Data from Local System|TA0009
T1021|Remote Services|TA0008
T1021.001|Remote Desktop Protocol|TA0008
T1021.006|Windows Remote Management|TA0008
T1027|Obfuscated Files or Information|TA0005
T1027.010|Command Obfuscation|TA0005
T1036|Masquerading|TA0005
T1036.005|Match Legitimate Resource Name or Location|TA0005
T1046|Network Service Discovery|TA0007
T1047|Windows Management Instrumentation|TA0002
T1048|Exfiltration Over Alternative Protocol|TA0010
T1053|Scheduled Task/Job|TA0002,TA0003,TA0004
T1053.005|Scheduled Task|TA0002,TA0003,TA0004
T1055|Process Injection|TA0005,TA0004
T1059|Command and Scripting Interpreter|TA0002
T1059.001|PowerShell|TA0002
T1059.003|Windows Command Shell|TA0002
T1068|Exploitation for Privilege Escalation|TA0004
T1070|Indicator Removal|TA0005
T1071|Application Layer Protocol|TA0011
T1071.001|Web Protocols|TA0011
T1071.004|DNS|TA0011
T1072|Software Deployment Tools|TA0002,TA0008
T1078|Valid Accounts|TA0005,TA0003,TA0004,TA0001
T1078.001|Default Accounts|TA0005,TA0003,TA0004,TA0001
T1087|Account Discovery|TA0007
T1090|Proxy|TA0011
T1091|Replication Through Removable Media|TA0008,TA0001
T1098|Account Manipulation|TA0003,TA0004
T1098.007|Additional Local or Domain Groups|TA0003,TA0004
T1102|Web Service|TA0011
T1105|Ingress Tool Transfer|TA0011
T1106|Native API|TA0002
T1110|Brute Force|TA0006
T1110.003|Password Spraying|TA0006
T1112|Modify Registry|TA0112,TA0003
T1113|Screen Capture|TA0009
T1133|External Remote Services|TA0003,TA0001
T1136|Create Account|TA0003
T1136.001|Local Account|TA0003
T1176|Software Extensions|TA0003
T1176.001|Browser Extensions|TA0003
T1190|Exploit Public-Facing Application|TA0001
T1195|Supply Chain Compromise|TA0001
T1195.001|Compromise Software Dependencies and Development Tools|TA0001
T1195.002|Compromise Software Supply Chain|TA0001
T1203|Exploitation for Client Execution|TA0002
T1204|User Execution|TA0002
T1204.002|Malicious File|TA0002
T1210|Exploitation of Remote Services|TA0008
T1218|System Binary Proxy Execution|TA0005
T1218.005|Mshta|TA0005
T1218.011|Rundll32|TA0005
T1219|Remote Access Tools|TA0011
T1486|Data Encrypted for Impact|TA0040
T1489|Service Stop|TA0040
T1490|Inhibit System Recovery|TA0040
T1505|Server Software Component|TA0003
T1542|Pre-OS Boot|TA0005,TA0003
T1542.003|Bootkit|TA0005,TA0003
T1543|Create or Modify System Process|TA0003,TA0004
T1543.003|Windows Service|TA0003,TA0004
T1546|Event Triggered Execution|TA0004,TA0003
T1546.003|Windows Management Instrumentation Event Subscription|TA0004,TA0003
T1546.013|PowerShell Profile|TA0004,TA0003
T1547|Boot or Logon Autostart Execution|TA0003,TA0004
T1547.001|Registry Run Keys / Startup Folder|TA0003,TA0004
T1548|Abuse Elevation Control Mechanism|TA0004
T1548.002|Bypass User Account Control|TA0004
T1552|Unsecured Credentials|TA0006
T1552.002|Credentials in Registry|TA0006
T1552.004|Private Keys|TA0006
T1557|Adversary-in-the-Middle|TA0006,TA0009
T1557.001|Name Resolution Poisoning and SMB Relay|TA0006,TA0009
T1560|Archive Collected Data|TA0009
T1564|Hide Artifacts|TA0005
T1565|Data Manipulation|TA0040
T1565.001|Stored Data Manipulation|TA0040
T1566|Phishing|TA0001
T1567|Exfiltration Over Web Service|TA0010
T1569|System Services|TA0002
T1569.002|Service Execution|TA0002
T1571|Non-Standard Port|TA0011
T1572|Protocol Tunneling|TA0011
T1574|Hijack Execution Flow|TA0005,TA0002
T1685|Disable or Modify Tools|TA0112
T1685.001|Disable or Modify Windows Event Log|TA0112
T1685.005|Clear Windows Event Logs|TA0112
T1686|Disable or Modify System Firewall|TA0112
T1689|Downgrade Attack|TA0112
AML.T0000|Search Open Technical Databases|AML.TA0002
AML.T0001|Search Open AI Vulnerability Analysis|AML.TA0002
AML.T0002|Acquire Public AI Artifacts|AML.TA0003
AML.T0003|Search Victim-Owned Websites|AML.TA0002
AML.T0004|Search Application Repositories|AML.TA0002
AML.T0005|Replicate AI Model Behavior|AML.TA0001,AML.TA0003
AML.T0006|Active Scanning|AML.TA0002
AML.T0007|Discover AI Artifacts|AML.TA0008
AML.T0008|Acquire Infrastructure|AML.TA0003
AML.T0010|Supply Chain Compromise|AML.TA0004
AML.T0011|User Execution|AML.TA0005
AML.T0012|Valid Accounts|AML.TA0004,AML.TA0012,AML.TA0015
AML.T0013|Discover AI Model Ontology|AML.TA0008
AML.T0014|Discover AI Model Family|AML.TA0008
AML.T0015|Evade AI Model|AML.TA0004,AML.TA0007,AML.TA0011
AML.T0016|Obtain Capabilities|AML.TA0003
AML.T0017|Develop Capabilities|AML.TA0003
AML.T0018|Manipulate AI Model Artifact|AML.TA0001,AML.TA0006
AML.T0020|Training Data Poisoning|AML.TA0006
AML.T0021|Establish Accounts|AML.TA0003
AML.T0024|Exfiltration via AI Inference API|AML.TA0010
AML.T0025|Exfiltration via Cyber Means|AML.TA0010
AML.T0029|Denial of AI Service|AML.TA0011
AML.T0031|Erode AI Model Integrity|AML.TA0011
AML.T0034|Cost Harvesting|AML.TA0011
AML.T0035|AI Artifact Collection|AML.TA0009
AML.T0036|Data from Information Repositories|AML.TA0009
AML.T0037|Data from Local System|AML.TA0009
AML.T0040|AI Model Inference API Access|AML.TA0000
AML.T0041|Physical Environment Access|AML.TA0000
AML.T0042|Verify Attack|AML.TA0001
AML.T0043|Craft Adversarial Data|AML.TA0001
AML.T0044|Full AI Model Access|AML.TA0000
AML.T0046|Spamming AI System with Chaff Data|AML.TA0011
AML.T0047|AI-Enabled Product or Service|AML.TA0000
AML.T0048|External Harms|AML.TA0011
AML.T0049|Exploit Public-Facing Application|AML.TA0004
AML.T0050|Command and Scripting Interpreter|AML.TA0005
AML.T0051|LLM Prompt Injection|AML.TA0005
AML.T0052|Phishing|AML.TA0004,AML.TA0015
AML.T0053|AI Agent Tool Invocation|AML.TA0005,AML.TA0012,AML.TA0015
AML.T0054|LLM Jailbreak|AML.TA0016
AML.T0055|Unsecured Credentials|AML.TA0013
AML.T0059|Erode Dataset Integrity|AML.TA0011
AML.T0060|Publish Hallucinated Entities|AML.TA0003
AML.T0061|LLM Prompt Self-Replication|AML.TA0006
AML.T0062|Discover LLM Hallucinations|AML.TA0008
AML.T0063|Discover AI Model Outputs|AML.TA0008
AML.T0064|Gather RAG-Indexed Targets|AML.TA0002
AML.T0065|LLM Prompt Crafting|AML.TA0001
AML.T0066|Retrieval Content Crafting|AML.TA0001
AML.T0067|LLM Response Components Manipulation|AML.TA0007
AML.T0068|LLM Prompt Obfuscation|AML.TA0007
AML.T0069|Discover LLM System Information|AML.TA0008
AML.T0070|RAG Poisoning|AML.TA0006
AML.T0071|False RAG Entry Injection|AML.TA0007
AML.T0072|Cyber Communication Channel|AML.TA0014
AML.T0073|Impersonation|AML.TA0007
AML.T0074|Masquerading|AML.TA0007
AML.T0075|Enterprise Resource Discovery|AML.TA0008
AML.T0076|Corrupt AI Model Files to Impair Scanning|AML.TA0016
AML.T0077|LLM Response Rendering|AML.TA0010
AML.T0078|Drive-by Compromise|AML.TA0004
AML.T0079|Stage Capabilities|AML.TA0003
AML.T0080|AI Agent Context Poisoning|AML.TA0006
AML.T0081|Modify AI Agent Configuration|AML.TA0006,AML.TA0016
AML.T0082|RAG Credential Harvesting|AML.TA0013
AML.T0083|Credentials from AI Agent Configuration|AML.TA0013
AML.T0084|Discover AI Agent Configuration|AML.TA0008
AML.T0085|Data from AI Services|AML.TA0009
AML.T0086|Exfiltration via AI Agent Tool Invocation|AML.TA0010
AML.T0087|Gather Victim Identity Information|AML.TA0002
AML.T0088|Generate Deepfakes|AML.TA0001
AML.T0089|Enterprise Environment Discovery|AML.TA0008
AML.T0090|OS Credential Dumping|AML.TA0013
AML.T0091|Use Alternate Authentication Material|AML.TA0015
AML.T0092|Manipulate User LLM Chat History|AML.TA0007
AML.T0093|Prompt Infiltration via Public-Facing Application|AML.TA0004,AML.TA0006
AML.T0094|Delay Execution of LLM Instructions|AML.TA0016
AML.T0095|Search Open Websites/Domains|AML.TA0002
AML.T0096|AI Service API|AML.TA0014
AML.T0097|Virtualization/Sandbox Evasion|AML.TA0007
AML.T0098|AI Agent Tool Credential Harvesting|AML.TA0013
AML.T0099|AI Agent Tool Data Poisoning|AML.TA0006
AML.T0100|AI Agent Clickbait|AML.TA0005
AML.T0101|Data Destruction via AI Agent Tool Invocation|AML.TA0011
AML.T0102|Generate Malicious Commands|AML.TA0001
AML.T0103|Deploy AI Agent|AML.TA0005
AML.T0105|Escape to Host|AML.TA0012
AML.T0106|Exploitation for Credential Access|AML.TA0013
AML.T0107|Exploitation for Stealth|AML.TA0007
AML.T0108|AI Agent|AML.TA0014
AML.T0109|AI Supply Chain Rug Pull|AML.TA0007
AML.T0110|AI Agent Tool Poisoning|AML.TA0006
AML.T0111|AI Supply Chain Reputation Inflation|AML.TA0007
AML.T0112|Machine Compromise|AML.TA0011
AML.T0113|Steal Web Session Cookie|AML.TA0013
AML.T0114|AI Service Web Interface|AML.TA0014
AML.T0115|Publish Poisoned AI Artifacts|AML.TA0003
AML.T0116|Autonomous Reconnaissance|AML.TA0002
AML.T0117|Autonomous Attack-Path Adaptation|AML.TA0001
AML.T0118|Autonomous AI Agent Communication|AML.TA0001
AML.T0119|Exploit Automated Artifact Processing Pipeline|AML.TA0004
AML.T0120|AI Artifact Repository|AML.TA0014
AML.T0121|AI Agent Environment Reconstruction|AML.TA0006
AML.T0122|Exploitation of Remote Services|AML.TA0015
AML.T0123|Obfuscated Files or Information|AML.TA0007
AML.T0124|Autonomous Attack Orchestration|AML.TA0001
AML.T0125|Create Account|AML.TA0006
AML.T0126|Automated Collection|AML.TA0009
AML.T0127|Data Staged|AML.TA0009
AML.T0128|Compromise Infrastructure|AML.TA0003
AML.T0129|Triggers in Multimodal Inputs|AML.TA0007
AML.T0130|AI Agent Response Biasing|AML.TA0011
AML.T0131|Crafted AI Assistant Links|AML.TA0004
AML.T0132|Misconfigured or Publicly Exposed AI Services|AML.TA0004
AML.T0133|Discover AI Agent Runtime Capabilities|AML.TA0008
AML.T0134|AI Targeted Cloaking|AML.TA0007
AML.T0135|Outputs from AI Models|AML.TA0009
AML.T0136|Exfiltration via AI User Interface|AML.TA0010
AML.T0137|Training Data Information from AI Models|AML.TA0009
AML.T0138|Indicator Removal|AML.TA0007
AML.T0139|Compromise Accounts|AML.TA0003
AML.T0140|Centralized AI Service Request Routing|AML.TA0007
AML.T0141|AI Service Request Metadata Sanitization|AML.TA0007
AML.T0142|Event Triggered Execution|AML.TA0006
AML.T0143|LLM Prompt Propagation|AML.TA0015
AML.T0144|Recover AI Model Internals|AML.TA0008,AML.TA0009
AML.T0145|Poison AI Agent Learning Environment|AML.TA0006
AML.T0146|Transform AI Model for Attack Development|AML.TA0001
AML.T0147|Poison AI Model|AML.TA0001,AML.TA0006
AML.T0148|Embed Malicious Code in AI Artifacts|AML.TA0001,AML.TA0006
AML.T0149|Manipulate AI Model at Runtime|AML.TA0001,AML.TA0006
AML.T0150|Analyze AI Side Channels|AML.TA0008,AML.TA0009
AML.T0151|Induce Hardware Faults|AML.TA0011,AML.TA0012
AML.T0152|Activate Hardware Trojan|AML.TA0005
AML.T0153|Collect Data from Accelerator Memory|AML.TA0009
AML.T0154|Tamper with AI Agent Monitoring|AML.TA0016
AML.T0155|Exploitation for Defense Impairment|AML.TA0016
AML.T0156|AI-Driven UI Automation|AML.TA0001
AML.T0157|AI Agent Activation|AML.TA0005";
    }
}
