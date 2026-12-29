using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace HashaGoAiManager
{
    /// <summary>Gemensamma hjälpfunktioner för HashaGO:s SIEM-moduler (v3.1.0). Egen implementation.</summary>
    public static class SiemUtil
    {
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);

        public static bool IsWindows { get { return Environment.OSVersion.Platform == PlatformID.Win32NT; } }

        public static JavaScriptSerializer Json()
        {
            return new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024, RecursionLimit = 64 };
        }

        public static string ToJson(object o) { return Json().Serialize(o); }
        public static T FromJson<T>(string s) { return Json().Deserialize<T>(s); }

        public static string Iso(DateTime t) { return t.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture); }

        public static DateTime ParseIso(string s)
        {
            DateTime t;
            if (!string.IsNullOrEmpty(s) && DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out t)) return t;
            return DateTime.MinValue;
        }

        public static void WriteText(string path, string text)
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            SafeFile.WriteAtomic(path, Utf8.GetBytes(text), null);
        }

        /// <summary>Läser en JSON-fil. Returnerar default om filen saknas eller är trasig (error fylls i vid fel).</summary>
        public static T Load<T>(string path, out string error) where T : class
        {
            error = null;
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
                if (new FileInfo(path).Length > 64L * 1024 * 1024) { error = "The file is too large: " + path; return null; }
                return FromJson<T>(File.ReadAllText(path, Encoding.UTF8));
            }
            catch (Exception ex) { error = Path.GetFileName(path) + ": " + ex.Message; return null; }
        }

        public static T Load<T>(string path) where T : class { string e; return Load<T>(path, out e); }

        public static void Save(string path, object o) { if (!string.IsNullOrEmpty(path)) WriteText(path, ToJson(o)); }

        public static string Hex(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            foreach (byte x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        public static string Sha256(byte[] b) { using (var h = SHA256.Create()) return Hex(h.ComputeHash(b)); }
        public static string Sha256File(string path)
        {
            using (var fs = SafeFile.OpenShared(path))
            using (var h = SHA256.Create()) return Hex(h.ComputeHash(fs));
        }

        public static string Cut(string s, int max)
        {
            s = s ?? "";
            return s.Length > max ? s.Substring(0, max) + "..." : s;
        }

        public static void Log(AuditLog audit, string kind, string action, string target, string details)
        {
            if (audit == null) return;
            try { audit.Append(kind, action, Cut(target, 500), Cut(details, 2000)); } catch { }
        }

        /// <summary>Regex med tidsgräns som skydd mot skadliga mönster.</summary>
        public static Regex SafeRegex(string pattern)
        {
            return new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));
        }

        public static bool IsMatch(Regex r, string s)
        {
            if (r == null) return false;
            try { return r.IsMatch(s ?? ""); } catch (RegexMatchTimeoutException) { return false; }
        }

        /// <summary>Översätter nivå 0–15 till svensk allvarlighetsgrad.</summary>
        public static string Severity(int level)
        {
            if (level >= 12) return "critical";
            if (level >= 10) return "high";
            if (level >= 7) return "medium";
            if (level >= 4) return "low";
            return "info";
        }

        public static int LevelFromScore(int score)
        {
            if (score >= 90) return 12;
            if (score >= 70) return 10;
            if (score >= 50) return 8;
            if (score >= 30) return 5;
            return 3;
        }

        public static List<string> Split(string s)
        {
            return (s ?? "").Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
        }

        public static string NewId() { return Guid.NewGuid().ToString("N").Substring(0, 12); }

        // ---------- Register (endast läsning) ----------

        /// <summary>Öppnar en nyckel på formen HKLM\..., HKCU\... eller HKU\... i 64-bitarsvyn.</summary>
        public static RegistryKey OpenKey(string path) { return OpenKey(path, RegistryView.Registry64); }

        public static RegistryKey OpenKey(string path, RegistryView view)
        {
            int i = path.IndexOf('\\');
            string hive = i < 0 ? path : path.Substring(0, i);
            string sub = i < 0 ? "" : path.Substring(i + 1);
            RegistryHive h;
            switch (hive.ToUpperInvariant())
            {
                case "HKLM": h = RegistryHive.LocalMachine; break;
                case "HKCU": h = RegistryHive.CurrentUser; break;
                case "HKU": h = RegistryHive.Users; break;
                default: throw new ArgumentException("Unknown registry root: " + hive);
            }
            using (var b = RegistryKey.OpenBaseKey(h, view)) return b.OpenSubKey(sub, false);
        }

        public static string Str(object o) { return o == null ? "" : Convert.ToString(o, CultureInfo.InvariantCulture); }

        // ---------- WMI (endast läsning) ----------

        /// <summary>Kör en WMI-fråga och returnerar raderna som text. Kastar undantag vid fel.</summary>
        public static List<Dictionary<string, string>> Wmi(string scope, string query, params string[] props)
        {
            var rows = new List<Dictionary<string, string>>();
            var opt = new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(20), ReturnImmediately = true, Rewindable = false };
            var ms = new System.Management.ManagementScope(scope);
            ms.Options.Timeout = TimeSpan.FromSeconds(20);
            using (var s = new System.Management.ManagementObjectSearcher(ms, new System.Management.ObjectQuery(query), opt))
            using (var res = s.Get())
            {
                foreach (System.Management.ManagementBaseObject o in res)
                {
                    using (o)
                    {
                        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        foreach (var p in props)
                        {
                            object v = null;
                            try { v = o[p]; } catch { }
                            var arr = v as Array;
                            d[p] = arr != null ? string.Join(",", arr.Cast<object>().Select(x => Str(x)).ToArray()) : Str(v);
                        }
                        rows.Add(d);
                    }
                }
            }
            return rows;
        }
    }
}
