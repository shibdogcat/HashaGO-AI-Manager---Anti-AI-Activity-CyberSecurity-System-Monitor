using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Reflection;
using System.Runtime.InteropServices;

namespace HashaGoAiManager
{
    public enum ScaResult { Pass, Fail, NotApplicable }

    /// <summary>Koppling till regelverk. Vägledande, inte ett intyg om efterlevnad.</summary>
    public class ComplianceMapping
    {
        public List<string> Cis = new List<string>();
        public List<string> Nist80053 = new List<string>();
        public List<string> Iso27001 = new List<string>();
        public List<string> Nis2 = new List<string>();
        public List<string> Gdpr = new List<string>();

        public static ComplianceMapping Of(string cis, string nist, string iso, string nis2, string gdpr)
        {
            return new ComplianceMapping { Cis = SiemUtil.Split(cis), Nist80053 = SiemUtil.Split(nist), Iso27001 = SiemUtil.Split(iso), Nis2 = SiemUtil.Split(nis2), Gdpr = SiemUtil.Split(gdpr) };
        }

        public IEnumerable<KeyValuePair<string, List<string>>> All()
        {
            yield return new KeyValuePair<string, List<string>>("CIS Controls v8", Cis);
            yield return new KeyValuePair<string, List<string>>("NIST 800-53", Nist80053);
            yield return new KeyValuePair<string, List<string>>("ISO 27001:2022", Iso27001);
            yield return new KeyValuePair<string, List<string>>("NIS2", Nis2);
            yield return new KeyValuePair<string, List<string>>("GDPR", Gdpr);
        }
    }

    public class ScaCheck
    {
        public string Id = "";
        public string Category = "";
        public string Title = "";
        public string Rationale = "";
        public string Remediation = "";
        public ScaResult Result = ScaResult.NotApplicable;
        public string ResultText = "";
        public string Evidence = "";
        public int Level = 6;
        public string Mitre = "";
        public ComplianceMapping Compliance = new ComplianceMapping();
    }

    public class ScaReport
    {
        public string PolicyName = "HashaGO Windows 10/11-baslinje (inspirerad av CIS)";
        public string TimeUtc = "";
        public List<ScaCheck> Checks = new List<ScaCheck>();
        public int Passed, Failed, NotApplicable;
        /// <summary>Andel godkända av de kontroller som gick att bedöma (0–100).</summary>
        public int ScorePercent;
        public string Summary = "";
    }

    /// <summary>Läskälla för konfigurationsgranskningen. Utbytbar i tester.</summary>
    public interface IScaProbe
    {
        /// <summary>Registervärde som text, eller null om det saknas. Kastar vid nekad åtkomst.</summary>
        string Reg(string key, string name);
        bool KeyExists(string key);
        string[] SubKeys(string key);
        /// <summary>Övriga fakta (se ScaFacts). null = kunde inte avgöras.</summary>
        string Fact(string name);
    }

    public static class ScaFacts
    {
        public const string DefenderRealtime = "defender.realtime";   // "1", "0", "passiv"
        public const string DefenderTamper = "defender.tamper";       // "1", "0"
        public const string GuestDisabled = "guest.disabled";         // "1", "0"
        public const string BitLocker = "bitlocker.system";           // "1", "0"
        public const string CredentialGuard = "vbs.credguard";        // "1", "0"
        public const string Vbs = "vbs.running";                      // "1", "0"
        public const string AuditLogon = "audit.logon";               // bitmask: 1 lyckat, 2 misslyckat
        public const string AuditProcess = "audit.process";
        public const string MinPasswordLength = "pwd.minlength";
        public const string LockoutThreshold = "pwd.lockout";
    }

    /// <summary>Enkel minnesbaserad källa för tester.</summary>
    public class MemoryScaProbe : IScaProbe
    {
        public Dictionary<string, string> Values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> Facts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public bool DenyAll;
        public void Set(string key, string name, string v) { Values[key + "|" + name] = v; }
        public string Reg(string key, string name)
        {
            if (DenyAll) throw new UnauthorizedAccessException("Åtkomst nekad");
            string v; return Values.TryGetValue(key + "|" + name, out v) ? v : null;
        }
        public bool KeyExists(string key)
        {
            if (DenyAll) throw new UnauthorizedAccessException("Åtkomst nekad");
            return Values.Keys.Any(k => k.StartsWith(key + "|", StringComparison.OrdinalIgnoreCase) || k.StartsWith(key + "\\", StringComparison.OrdinalIgnoreCase));
        }
        public string[] SubKeys(string key)
        {
            if (DenyAll) throw new UnauthorizedAccessException("Åtkomst nekad");
            return Values.Keys.Where(k => k.StartsWith(key + "\\", StringComparison.OrdinalIgnoreCase)).Select(k => k.Substring(key.Length + 1).Split('|')[0].Split('\\')[0]).Distinct().ToArray();
        }
        public string Fact(string name) { string v; return !DenyAll && Facts.TryGetValue(name, out v) ? v : null; }
    }

    /// <summary>Läser verklig Windows-konfiguration utan att ändra något.</summary>
    public class WindowsScaProbe : IScaProbe
    {
        private readonly Dictionary<string, string> _cache = new Dictionary<string, string>();

        public string Reg(string key, string name)
        {
            using (var k = SiemUtil.OpenKey(key))
            {
                if (k == null) return null;
                object v = k.GetValue(name);
                if (v == null) return null;
                if (v is int) return ((uint)(int)v).ToString(CultureInfo.InvariantCulture);
                var ms = v as string[];
                return ms != null ? string.Join(",", ms) : SiemUtil.Str(v);
            }
        }
        public bool KeyExists(string key) { using (var k = SiemUtil.OpenKey(key)) return k != null; }
        public string[] SubKeys(string key) { using (var k = SiemUtil.OpenKey(key)) return k == null ? new string[0] : k.GetSubKeyNames(); }

        public string Fact(string name)
        {
            string v;
            if (_cache.TryGetValue(name, out v)) return v;
            v = null;
            try { v = Read(name); } catch { v = null; }
            _cache[name] = v;
            return v;
        }

        private static bool B(string s) { return string.Equals(s, "True", StringComparison.OrdinalIgnoreCase); }

        private string Read(string name)
        {
            switch (name)
            {
                case ScaFacts.DefenderRealtime:
                case ScaFacts.DefenderTamper:
                {
                    var r = SiemUtil.Wmi(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpComputerStatus", "RealTimeProtectionEnabled", "IsTamperProtected", "AMRunningMode").FirstOrDefault();
                    if (r == null) return null;
                    bool passive = r["AMRunningMode"].IndexOf("Passive", StringComparison.OrdinalIgnoreCase) >= 0 || r["AMRunningMode"].IndexOf("EDR", StringComparison.OrdinalIgnoreCase) >= 0;
                    string val = name == ScaFacts.DefenderRealtime ? r["RealTimeProtectionEnabled"] : r["IsTamperProtected"];
                    if (passive) return "passiv";
                    return val.Length == 0 ? null : (B(val) ? "1" : "0");
                }
                case ScaFacts.GuestDisabled:
                {
                    var g = SiemNative.LocalUsers().FirstOrDefault(u => u.Sid.EndsWith("-501"));
                    return g == null ? null : (g.Disabled ? "1" : "0");
                }
                case ScaFacts.BitLocker: return ReadBitLocker();
                case ScaFacts.CredentialGuard:
                case ScaFacts.Vbs:
                {
                    var r = SiemUtil.Wmi(@"root\Microsoft\Windows\DeviceGuard", "SELECT * FROM Win32_DeviceGuard", "VirtualizationBasedSecurityStatus", "SecurityServicesRunning").FirstOrDefault();
                    if (r == null) return null;
                    if (name == ScaFacts.Vbs) return r["VirtualizationBasedSecurityStatus"] == "2" ? "1" : "0";
                    return SiemUtil.Split(r["SecurityServicesRunning"]).Contains("1") ? "1" : "0";
                }
                case ScaFacts.AuditLogon: return ReadAudit("{0CCE9215-69AE-11D9-BED3-505054503030}");
                case ScaFacts.AuditProcess: return ReadAudit("{0CCE922B-69AE-11D9-BED3-505054503030}");
                case ScaFacts.MinPasswordLength: { int l, t; return SiemNative.PasswordPolicy(out l, out t) ? l.ToString(CultureInfo.InvariantCulture) : null; }
                case ScaFacts.LockoutThreshold: { int l, t; return SiemNative.PasswordPolicy(out l, out t) ? t.ToString(CultureInfo.InvariantCulture) : null; }
            }
            return null;
        }

        private static string ReadBitLocker()
        {
            string drive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\');
            if (!Regex.IsMatch(drive, "^[A-Za-z]:$")) return null;
            try
            {
                var r = SiemUtil.Wmi(@"root\CIMV2\Security\MicrosoftVolumeEncryption", "SELECT * FROM Win32_EncryptableVolume WHERE DriveLetter='" + drive + "'", "ProtectionStatus").FirstOrDefault();
                if (r != null && r["ProtectionStatus"] == "1") return "1";
                if (r != null && r["ProtectionStatus"] == "0") return "0";
            }
            catch { }
            // Utan adminrätt: läs samma egenskap som Utforskaren visar.
            try
            {
                Type t = Type.GetTypeFromProgID("Shell.Application");
                if (t == null) return null;
                object sh = Activator.CreateInstance(t);
                object ns = t.InvokeMember("NameSpace", BindingFlags.InvokeMethod, null, sh, new object[] { drive + "\\" });
                if (ns == null) return null;
                object self = ns.GetType().InvokeMember("Self", BindingFlags.GetProperty, null, ns, null);
                object v = self.GetType().InvokeMember("ExtendedProperty", BindingFlags.InvokeMethod, null, self, new object[] { "System.Volume.BitLockerProtection" });
                string s = SiemUtil.Str(v);
                if (s == "1" || s == "6") return "1";
                if (s == "2" || s == "4" || s == "5") return "0";
            }
            catch { }
            return null;
        }

        private static string ReadAudit(string guid)
        {
            var r = SafeProcess.Run("auditpol", "/get /subcategory:\"" + guid + "\" /r", 8000);
            if (r.ExitCode == 0 && !r.TimedOut)
            {
                int? m = ConfigAssessment.ParseAuditPolCsv(r.StdOut);
                if (m.HasValue) return m.Value.ToString(CultureInfo.InvariantCulture);
            }
            int? n = SiemNative.AuditPolicy(new Guid(guid));
            return n.HasValue ? n.Value.ToString(CultureInfo.InvariantCulture) : null;
        }
    }

    /// <summary>Konfigurationsgranskning (SCA) för Windows 10/11. Endast läsning.</summary>
    public class ConfigAssessment
    {
        private const string Sys = @"HKLM\SYSTEM\CurrentControlSet\";
        private const string Pol = @"HKLM\SOFTWARE\Policies\Microsoft\";
        private const string UacKey = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        private const string Lsa = Sys + @"Control\Lsa";

        private IScaProbe _p;
        private List<ScaCheck> _out;

        private delegate ScaResult Eval(ref string evidence);

        /// <summary>Tolkar auditpol /r (engelska/svenska). Returnerar bitmask 1=lyckat, 2=misslyckat.</summary>
        public static int? ParseAuditPolCsv(string csv)
        {
            foreach (var line in (csv ?? "").Split('\n'))
            {
                var c = line.Trim().Split(',');
                if (c.Length < 5 || !c[3].Trim().StartsWith("{")) continue;
                string v = c[4].Trim().ToLowerInvariant();
                if (v.Contains("no auditing") || v.Contains("ingen granskning")) return 0;
                int m = 0;
                if (v.Contains("success") || v.Replace("misslycka", "").Contains("lycka")) m |= 1;
                if (v.Contains("fail") || v.Contains("misslycka")) m |= 2;
                return m == 0 ? (int?)null : m;
            }
            return null;
        }

        public ScaReport Run() { return Run(SiemUtil.IsWindows ? (IScaProbe)new WindowsScaProbe() : new MemoryScaProbe { DenyAll = true }); }

        public ScaReport Run(IScaProbe probe)
        {
            lock (this)
            {
                _p = probe;
                _out = new List<ScaCheck>();
                Define();
                return Summarize(_out);
            }
        }

        public static ScaReport Summarize(List<ScaCheck> checks)
        {
            var r = new ScaReport { TimeUtc = SiemUtil.Iso(DateTime.UtcNow), Checks = checks };
            foreach (var c in checks) c.ResultText = c.Result == ScaResult.Pass ? "Godkänd" : c.Result == ScaResult.Fail ? "Underkänd" : "Ej tillämplig";
            r.Passed = checks.Count(c => c.Result == ScaResult.Pass);
            r.Failed = checks.Count(c => c.Result == ScaResult.Fail);
            r.NotApplicable = checks.Count(c => c.Result == ScaResult.NotApplicable);
            int n = r.Passed + r.Failed;
            r.ScorePercent = n == 0 ? 0 : (int)Math.Round(100.0 * r.Passed / n);
            r.Summary = n == 0 ? "Inga kontroller kunde bedömas" : r.ScorePercent + " % (" + r.Passed + " godkända, " + r.Failed + " underkända, " + r.NotApplicable + " ej tillämpliga)";
            return r;
        }

        private void Add(string id, string cat, int level, string mitre, string title, string why, string fix, ComplianceMapping m, Eval ev)
        {
            var c = new ScaCheck { Id = id, Category = cat, Level = level, Mitre = mitre, Title = title, Rationale = why, Remediation = fix, Compliance = m };
            string e = "";
            try { c.Result = ev(ref e); }
            catch (UnauthorizedAccessException) { c.Result = ScaResult.NotApplicable; e = "Åtkomst nekad (kräver administratör)"; }
            catch (System.Security.SecurityException) { c.Result = ScaResult.NotApplicable; e = "Åtkomst nekad (kräver administratör)"; }
            catch (Exception ex) { c.Result = ScaResult.NotApplicable; e = "Kunde inte läsas: " + ex.Message; }
            c.Evidence = e;
            _out.Add(c);
        }

        private static ScaResult R(bool ok) { return ok ? ScaResult.Pass : ScaResult.Fail; }
        private string G(string k, string n) { return _p.Reg(k, n); }
        private static long? N(string s) { long v; return long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? (long?)v : null; }
        private static string Show(string n, string v) { return n + "=" + (v ?? "(saknas)"); }

        private ScaResult Fact(string f, ref string e)
        {
            string v = _p.Fact(f);
            if (v == "passiv") { e = "Defender körs i passivt läge (annat skydd används)"; return ScaResult.NotApplicable; }
            if (v == null) { e = "Kunde inte avgöras (kan kräva administratör)"; return ScaResult.NotApplicable; }
            e = f + "=" + v;
            return R(v == "1");
        }

        private ScaResult Eq(string k, string n, long want, long? dflt, ref string e)
        {
            string v = G(k, n);
            e = Show(n, v);
            long? x = v == null ? dflt : N(v);
            if (!x.HasValue) return ScaResult.NotApplicable;
            return R(x.Value == want);
        }

        private ScaResult ServiceOff(string svc, ref string e)
        {
            string k = Sys + @"Services\" + svc;
            if (!_p.KeyExists(k)) { e = "Tjänsten " + svc + " finns inte"; return ScaResult.Pass; }
            string v = G(k, "Start");
            e = svc + " " + Show("Start", v);
            long? x = N(v);
            return x.HasValue ? R(x.Value == 4) : ScaResult.NotApplicable;
        }

        private ScaResult Firewall(string polName, string localName, ref string e)
        {
            string v = G(Pol + @"WindowsFirewall\" + polName, "EnableFirewall") ?? G(Sys + @"Services\SharedAccess\Parameters\FirewallPolicy\" + localName, "EnableFirewall");
            e = Show("EnableFirewall", v);
            return v == null ? ScaResult.NotApplicable : R(v == "1");
        }

        private ScaResult Audit(string f, int need, ref string e)
        {
            long? m = N(_p.Fact(f));
            if (!m.HasValue) { e = "Granskningsprincipen kunde inte läsas (kräver administratör)"; return ScaResult.NotApplicable; }
            e = "Granskning: " + (m.Value == 0 ? "av" : ((m.Value & 1) != 0 ? "lyckade " : "") + ((m.Value & 2) != 0 ? "misslyckade" : ""));
            return R((m.Value & need) == need);
        }

        private ScaResult AnyPolicy(string sub, string n, string want, ref string e)
        {
            string v = G(@"HKLM\SOFTWARE\Policies\Microsoft\Windows\" + sub, n) ?? G(@"HKCU\SOFTWARE\Policies\Microsoft\Windows\" + sub, n);
            e = Show(n, v);
            return R(v == want);
        }

        private void Define()
        {
            var fw = ComplianceMapping.Of("4.4,4.5", "SC-7", "A.8.20", "Art. 21.2 e", "Art. 32.1 b");
            var mal = ComplianceMapping.Of("10.1,10.7", "SI-3", "A.8.7", "Art. 21.2 g", "Art. 32.1 b");
            var cfg = ComplianceMapping.Of("4.1", "CM-6,CM-7", "A.8.9", "Art. 21.2 g", "Art. 32.1 b");
            var acc = ComplianceMapping.Of("5.4,6.8", "AC-6", "A.8.2", "Art. 21.2 i", "Art. 32.1 b");
            var acct = ComplianceMapping.Of("5.3", "AC-2", "A.5.18", "Art. 21.2 i", "Art. 32.1 b");
            var cred = ComplianceMapping.Of("4.1,10.5", "IA-5,SC-28", "A.5.17,A.8.5", "Art. 21.2 i", "Art. 32.1 b");
            var log = ComplianceMapping.Of("8.2,8.5,8.8", "AU-2,AU-12", "A.8.15", "Art. 21.2 b", "Art. 32.1 d");
            var rem = ComplianceMapping.Of("4.8,12.7", "AC-17,CM-7", "A.8.20,A.8.5", "Art. 21.2 i", "Art. 32.1 b");
            var enc = ComplianceMapping.Of("3.6", "SC-28", "A.8.24", "Art. 21.2 h", "Art. 32.1 a");
            var boot = ComplianceMapping.Of("4.1", "SI-7", "A.8.9", "Art. 21.2 e", "Art. 32.1 b");
            var patch = ComplianceMapping.Of("7.3", "SI-2", "A.8.8", "Art. 21.2 e", "Art. 32.1 b");
            var lockm = ComplianceMapping.Of("4.3", "AC-11", "A.8.1", "Art. 21.2 g", "Art. 32.1 b");
            var pwd = ComplianceMapping.Of("5.2", "IA-5", "A.5.17", "Art. 21.2 i", "Art. 32.1 b");
            var lockout = ComplianceMapping.Of("4.10", "AC-7", "A.8.5", "Art. 21.2 i", "Art. 32.1 b");
            var data = ComplianceMapping.Of("3.3,4.8", "AC-3,CM-7", "A.8.12", "Art. 21.2 i", "Art. 32.1 b");

            string fwFix = "Aktivera profilen i Windows-säkerhet > Brandvägg och nätverksskydd, eller via grupprincip.";
            Add("HG-SCA-01", "Brandvägg", 10, "T1686", "Brandvägg påslagen (domänprofil)", "En avstängd brandvägg exponerar tjänster i nätverket.", fwFix, fw, (ref string e) => Firewall("DomainProfile", "DomainProfile", ref e));
            Add("HG-SCA-02", "Brandvägg", 10, "T1686", "Brandvägg påslagen (privat profil)", "En avstängd brandvägg exponerar tjänster i nätverket.", fwFix, fw, (ref string e) => Firewall("PrivateProfile", "StandardProfile", ref e));
            Add("HG-SCA-03", "Brandvägg", 10, "T1686", "Brandvägg påslagen (offentlig profil)", "Offentliga nätverk är särskilt utsatta.", fwFix, fw, (ref string e) => Firewall("PublicProfile", "PublicProfile", ref e));
            Add("HG-SCA-04", "Skydd mot skadlig kod", 12, "T1685", "Defender realtidsskydd påslaget", "Realtidsskydd stoppar skadlig kod när den körs.", "Slå på Realtidsskydd i Windows-säkerhet.", mal, (ref string e) => Fact(ScaFacts.DefenderRealtime, ref e));
            Add("HG-SCA-05", "Skydd mot skadlig kod", 9, "T1685", "Defender manipulationsskydd påslaget", "Hindrar angripare från att stänga av skyddet.", "Slå på Manipulationsskydd i Windows-säkerhet.", mal, (ref string e) => Fact(ScaFacts.DefenderTamper, ref e));
            Add("HG-SCA-06", "Skydd mot skadlig kod", 8, "T1204.002", "SmartScreen påslaget", "SmartScreen varnar för okända och skadliga program.", "Aktivera ryktesbaserat skydd i Windows-säkerhet.", mal, (ref string e) =>
            {
                string v = G(Pol + @"Windows\System", "EnableSmartScreen");
                if (v != null) { e = Show("EnableSmartScreen", v); return R(v != "0"); }
                v = G(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
                e = Show("SmartScreenEnabled", v);
                return R(!string.Equals(v, "Off", StringComparison.OrdinalIgnoreCase));
            });
            Add("HG-SCA-07", "Behörighet", 11, "T1548.002", "UAC aktiverat", "Utan UAC körs allt med fulla rättigheter.", "Sätt EnableLUA=1 och starta om.", acc, (ref string e) => Eq(UacKey, "EnableLUA", 1, null, ref e));
            Add("HG-SCA-08", "Behörighet", 8, "T1548.002", "UAC frågar vid höjning på säkert skrivbord", "Höjning utan fråga gör det lätt att ta över datorn.", "Välj minst standardnivån för UAC och behåll frågan på säkert skrivbord.", acc, (ref string e) =>
            {
                string c = G(UacKey, "ConsentPromptBehaviorAdmin"), s = G(UacKey, "PromptOnSecureDesktop");
                e = Show("ConsentPromptBehaviorAdmin", c) + ", " + Show("PromptOnSecureDesktop", s);
                if (c == null) return ScaResult.NotApplicable;
                return R(c != "0" && s != "0");
            });
            Add("HG-SCA-09", "Nätverk", 11, "T1210", "SMBv1 avstängt", "SMBv1 är föråldrat och har utnyttjats av maskar.", "Inaktivera Windows-funktionen 'Stöd för SMB 1.0/CIFS-fildelning'.", cfg, (ref string e) =>
            {
                string v = G(Sys + @"Services\LanmanServer\Parameters", "SMB1");
                string d = G(Sys + @"Services\mrxsmb10", "Start");
                e = Show("SMB1", v) + ", mrxsmb10 " + Show("Start", d);
                return R(v != "1" && (d == null || d == "4"));
            });
            Add("HG-SCA-10", "Fjärråtkomst", 10, "T1021.001", "Fjärrskrivbord avstängt eller kräver NLA", "RDP utan NLA är utsatt för angrepp före inloggning.", "Stäng av Fjärrskrivbord eller kräv autentisering på nätverksnivå.", rem, (ref string e) =>
            {
                string tp = Pol + @"Windows NT\Terminal Services";
                string deny = G(tp, "fDenyTSConnections") ?? G(Sys + @"Control\Terminal Server", "fDenyTSConnections");
                string nla = G(tp, "UserAuthentication") ?? G(Sys + @"Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication");
                e = Show("fDenyTSConnections", deny) + ", " + Show("UserAuthentication", nla);
                if (deny == null) return ScaResult.NotApplicable;
                return R(deny == "1" || nla == "1");
            });
            Add("HG-SCA-11", "Konton", 10, "T1078.001", "Gästkontot inaktiverat", "Gästkontot ger anonym åtkomst.", "Inaktivera gästkontot.", acct, (ref string e) => Fact(ScaFacts.GuestDisabled, ref e));
            Add("HG-SCA-12", "Kryptering", 9, "T1005", "BitLocker påslaget på systemdisken", "Kryptering skyddar data om datorn stjäls.", "Aktivera BitLocker eller enhetskryptering.", enc, (ref string e) => Fact(ScaFacts.BitLocker, ref e));
            Add("HG-SCA-13", "Plattform", 8, "T1542.003", "Säker start (Secure Boot) påslagen", "Hindrar osignerad kod från att starta före Windows.", "Aktivera Secure Boot i datorns UEFI-inställningar.", boot, (ref string e) => Eq(Sys + @"Control\SecureBoot\State", "UEFISecureBootEnabled", 1, null, ref e));
            Add("HG-SCA-14", "Inloggningsuppgifter", 8, "T1003.001", "LSA-skydd (RunAsPPL) aktiverat", "Försvårar stöld av inloggningsuppgifter ur minnet.", "Aktivera Skydd för lokal säkerhetsutfärdare (RunAsPPL=1 eller 2).", cred, (ref string e) =>
            {
                string v = G(Lsa, "RunAsPPL"); e = Show("RunAsPPL", v); return R(v == "1" || v == "2");
            });
            Add("HG-SCA-15", "Inloggningsuppgifter", 6, "T1003.001", "Credential Guard körs", "Isolerar hemligheter med virtualisering.", "Aktivera Credential Guard via grupprincip (kräver Enterprise/Education).", cred, (ref string e) =>
            {
                string ed = G(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID") ?? "";
                if (ed.StartsWith("Core", StringComparison.OrdinalIgnoreCase) || ed.StartsWith("Professional", StringComparison.OrdinalIgnoreCase)) { e = "Stöds inte i utgåvan " + ed; return ScaResult.NotApplicable; }
                return Fact(ScaFacts.CredentialGuard, ref e);
            });
            Add("HG-SCA-16", "Plattform", 6, "T1068", "Virtualiseringsbaserad säkerhet (VBS) körs", "VBS skyddar kärnan mot manipulation.", "Aktivera Kärnisolering/Minnesintegritet i Windows-säkerhet.", boot, (ref string e) => Fact(ScaFacts.Vbs, ref e));
            Add("HG-SCA-17", "Loggning", 6, "T1059.001", "Loggning av PowerShell-skriptblock påslagen", "Gör det möjligt att upptäcka skadliga skript.", "Aktivera grupprincipen 'Aktivera loggning av PowerShell-skriptblock'.", log, (ref string e) => Eq(Pol + @"Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 1, 0, ref e));
            Add("HG-SCA-18", "Loggning", 7, "T1110", "Inloggningar granskas (lyckade och misslyckade)", "Krävs för att upptäcka lösenordsgissning.", "auditpol /set /subcategory:\"{0CCE9215-69AE-11D9-BED3-505054503030}\" /success:enable /failure:enable", log, (ref string e) => Audit(ScaFacts.AuditLogon, 3, ref e));
            Add("HG-SCA-19", "Loggning", 5, "T1059", "Processkapande granskas", "Ger spårbarhet över vilka program som startats.", "auditpol /set /subcategory:\"{0CCE922B-69AE-11D9-BED3-505054503030}\" /success:enable", log, (ref string e) => Audit(ScaFacts.AuditProcess, 1, ref e));
            Add("HG-SCA-20", "Konfiguration", 5, "T1091", "AutoRun avstängt för alla enheter", "Automatisk körning från flyttbara medier kan sprida skadlig kod.", "Aktivera grupprincipen 'Inaktivera Spela upp automatiskt' för alla enheter.", cfg, (ref string e) =>
            {
                string v = G(Pol + @"Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun") ?? G(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun") ?? G(@"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun");
                e = Show("NoDriveTypeAutoRun", v);
                return R(v == "255");
            });
            Add("HG-SCA-21", "Uppdatering", 10, "T1190", "Windows Update-tjänsten är inte inaktiverad", "Utan uppdateringar lämnas kända sårbarheter öppna.", "Sätt starttypen för Windows Update till Manuell.", patch, (ref string e) =>
            {
                string v = G(Sys + @"Services\wuauserv", "Start"); e = "wuauserv " + Show("Start", v);
                return v == null ? ScaResult.NotApplicable : R(v != "4");
            });
            Add("HG-SCA-22", "Fjärråtkomst", 6, "T1112", "Fjärrregistret inaktiverat", "Fjärråtkomst till registret underlättar kartläggning.", "Inaktivera tjänsten RemoteRegistry.", rem, (ref string e) => ServiceOff("RemoteRegistry", ref e));
            Add("HG-SCA-23", "Fjärråtkomst", 5, "T1021.006", "WinRM inaktiverat", "Fjärrhantering som inte används ökar angreppsytan.", "Inaktivera tjänsten WinRM om den inte behövs.", rem, (ref string e) => ServiceOff("WinRM", ref e));
            Add("HG-SCA-24", "Nätverk", 6, "T1557.001", "LLMNR avstängt", "LLMNR kan missbrukas för att fånga inloggningsuppgifter.", "Aktivera grupprincipen 'Inaktivera namnmatchning med multicast'.", cfg, (ref string e) => Eq(Pol + @"Windows NT\DNSClient", "EnableMulticast", 0, 1, ref e));
            Add("HG-SCA-25", "Nätverk", 5, "T1557.001", "NetBIOS över TCP/IP avstängt", "NetBIOS-namnuppslag kan förfalskas.", "Inaktivera NetBIOS över TCP/IP på nätverkskorten.", cfg, (ref string e) =>
            {
                string k = Sys + @"Services\NetBT\Parameters\Interfaces";
                var subs = _p.SubKeys(k);
                if (subs.Length == 0) { e = "Inga NetBT-gränssnitt"; return ScaResult.NotApplicable; }
                int on = subs.Count(s => G(k + "\\" + s, "NetbiosOptions") != "2");
                e = on + " av " + subs.Length + " gränssnitt har NetBIOS på";
                return R(on == 0);
            });
            Add("HG-SCA-26", "Konton", 5, "T1078", "Automatiskt skärmlås inom 15 minuter", "En olåst dator kan användas av obehöriga.", "Ställ in 'Interaktiv inloggning: gräns för inaktivitet' till högst 900 sekunder.", lockm, (ref string e) =>
            {
                long? t = N(G(UacKey, "InactivityTimeoutSecs"));
                if (t.HasValue && t.Value > 0) { e = "InactivityTimeoutSecs=" + t.Value; return R(t.Value <= 900); }
                foreach (var k in new[] { @"HKCU\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop", @"HKCU\Control Panel\Desktop" })
                {
                    string a = G(k, "ScreenSaveActive"), s = G(k, "ScreenSaverIsSecure");
                    long? to = N(G(k, "ScreenSaveTimeOut"));
                    if (to.HasValue) { e = "Skärmsläckare " + to.Value + " s, lösenord=" + (s ?? "0"); return R(a == "1" && s == "1" && to.Value > 0 && to.Value <= 900); }
                }
                e = "Ingen tidsgräns för skärmlås hittades";
                return ScaResult.Fail;
            });
            Add("HG-SCA-27", "Konton", 6, "T1110", "Minsta lösenordslängd är minst 12 tecken", "Korta lösenord är lätta att gissa.", "Höj minsta lösenordslängd i den lokala säkerhetsprincipen.", pwd, (ref string e) =>
            {
                long? v = N(_p.Fact(ScaFacts.MinPasswordLength));
                if (!v.HasValue) { e = "Kunde inte läsas"; return ScaResult.NotApplicable; }
                e = "Minsta längd=" + v.Value; return R(v.Value >= 12);
            });
            Add("HG-SCA-28", "Konton", 7, "T1110", "Kontolåsning efter högst 10 misslyckade försök", "Kontolåsning bromsar lösenordsgissning.", "Ställ in tröskelvärde för kontoutelåsning till 1–10.", lockout, (ref string e) =>
            {
                long? v = N(_p.Fact(ScaFacts.LockoutThreshold));
                if (!v.HasValue) { e = "Kunde inte läsas"; return ScaResult.NotApplicable; }
                e = "Tröskel=" + v.Value; return R(v.Value > 0 && v.Value <= 10);
            });
            Add("HG-SCA-29", "AI-funktioner", 5, "T1113", "Windows Recall avstängt via princip", "Recall sparar skärmbilder som kan innehålla känsliga uppgifter.", "Aktivera principen 'Inaktivera sparande av ögonblicksbilder för Recall'.", data, (ref string e) =>
            {
                long? b = N(G(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild"));
                if (b.HasValue && b.Value < 26100) { e = "Recall finns inte i denna Windows-version"; return ScaResult.NotApplicable; }
                if (G(Pol + @"Windows\WindowsAI", "AllowRecallEnablement") == "0") { e = "AllowRecallEnablement=0"; return ScaResult.Pass; }
                return AnyPolicy("WindowsAI", "DisableAIDataAnalysis", "1", ref e);
            });
            Add("HG-SCA-30", "AI-funktioner", 4, "AML.T0136", "Windows Copilot avstängt via princip", "Inbyggda AI-assistenter kan föra ut verksamhetsdata.", "Aktivera principen 'Inaktivera Windows Copilot' eller blockera appen med AppLocker.", data, (ref string e) => AnyPolicy("WindowsCopilot", "TurnOffWindowsCopilot", "1", ref e));
            Add("HG-SCA-31", "Loggning", 4, "T1059", "Sysmon installerat", "Sysmon ger detaljerad loggning av processer och nätverk.", "Installera Sysmon med en granskad konfiguration.", log, (ref string e) =>
            {
                bool ok = _p.KeyExists(Sys + @"Services\SysmonDrv") || _p.KeyExists(Sys + @"Services\Sysmon64") || _p.KeyExists(Sys + @"Services\Sysmon");
                e = ok ? "Sysmon-tjänst hittad" : "Ingen Sysmon-tjänst"; return R(ok);
            });
            Add("HG-SCA-32", "Inloggningsuppgifter", 11, "T1003.001", "WDigest lagrar inte lösenord i klartext", "UseLogonCredential=1 gör lösenord läsbara i minnet.", "Sätt WDigest\\UseLogonCredential=0.", cred, (ref string e) => Eq(Sys + @"Control\SecurityProviders\WDigest", "UseLogonCredential", 0, 0, ref e));
            Add("HG-SCA-33", "Behörighet", 11, "T1548", "AlwaysInstallElevated är avstängt", "Låter annars alla användare installera paket som SYSTEM.", "Inaktivera principen 'Installera alltid med förhöjd behörighet'.", acc, (ref string e) => Eq(Pol + @"Windows\Installer", "AlwaysInstallElevated", 0, 0, ref e));
            Add("HG-SCA-34", "Konton", 9, "T1552.002", "Automatisk inloggning avstängd", "Automatisk inloggning kringgår inloggningsskyddet.", "Stäng av AutoAdminLogon.", acct, (ref string e) => Eq(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon", 0, 0, ref e));
        }
    }
}
