using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;

namespace HashaGoAiManager
{
    /// <summary>v3.1.1: tolkning och kontroll av listorna som redigeras i gränssnittet.</summary>
    public static class SiemLists
    {
        public const int MaxEntries = 200;

        public static List<string> Parse(string text)
        {
            return (text ?? "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => s.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        private static string Common(params List<string>[] lists)
        {
            foreach (var l in lists)
            {
                if (l.Count > MaxEntries) return "Högst " + MaxEntries + " poster per lista.";
                if (l.Any(s => s.Length > 500)) return "En post får vara högst 500 tecken.";
            }
            return null;
        }

        public static string ValidateIgnore(List<string> patterns, List<string> extensions)
        {
            string err = Common(patterns, extensions);
            if (err != null) return err;
            foreach (var p in patterns)
            {
                Regex rx;
                try { rx = SiemUtil.SafeRegex(p); }
                catch (ArgumentException ex) { return "Ogiltigt mönster '" + p + "': " + ex.Message; }
                try
                {
                    if (rx.IsMatch(@"C:\Users\x\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.exe") && rx.IsMatch(@"C:\Windows\System32\drivers\etc\hosts"))
                        return "Mönstret '" + p + "' är för brett och skulle stänga av bevakningen.";
                }
                catch (RegexMatchTimeoutException) { return "Mönstret '" + p + "' är för tungt."; }
            }
            foreach (var e in extensions)
            {
                if (!Regex.IsMatch(e, @"^\.?[A-Za-z0-9_\-]{1,20}$")) return "Ogiltig filändelse: " + e;
                string n = e.StartsWith(".") ? e : "." + e;
                if (FimBridge.IsRunnable("a" + n) || new[] { ".dll", ".sha256", ".json", ".config", ".toml" }.Contains(n.ToLowerInvariant()))
                    return "Filändelsen " + n + " kan inte ignoreras helt. Använd ett sökvägsmönster för en enskild fil.";
            }
            return null;
        }

        public static string ValidateAllow(List<string> ips, List<string> processes, List<string> paths)
        {
            string err = Common(ips, processes, paths);
            if (err != null) return err;
            foreach (var e in ips)
            {
                var parts = e.Split('/');
                IPAddress a; int bits;
                if (parts.Length > 2 || !LockdownEnforcer.IsValidIp(parts[0]) || !IPAddress.TryParse(parts[0], out a)) return "Ogiltig IP-adress: " + e;
                if (parts.Length == 2 && (!int.TryParse(parts[1], out bits) || bits < 0 || bits > a.GetAddressBytes().Length * 8)) return "Ogiltig nätmask: " + e;
            }
            foreach (var p in processes)
                if (p.IndexOfAny(new[] { '\\', '/', '*', '?', '"', ':' }) >= 0) return "Ange bara processens namn, inte sökväg eller jokertecken: " + p;
            foreach (var p in paths)
                if (!LockdownEnforcer.IsSafeProgramPath(p)) return "Ange en fullständig sökväg: " + p;
            return null;
        }
    }
}
