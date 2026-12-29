using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;

namespace HashaGoAiManager
{
    /// <summary>v3.1.1: interpretation and control of the lists edited in the interface.</summary>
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
                if (l.Count > MaxEntries) return "At most " + MaxEntries + " entries per list.";
                if (l.Any(s => s.Length > 500)) return "An entry may be a maximum of 500 characters.";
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
                catch (ArgumentException ex) { return "Invalid pattern '" + p + "': " + ex.Message; }
                try
                {
                    if (rx.IsMatch(@"C:\Users\x\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.exe") && rx.IsMatch(@"C:\Windows\System32\drivers\etc\hosts"))
                        return "The pattern '" + p + "' is too wide and would turn off coverage.";
                }
                catch (RegexMatchTimeoutException) { return "The pattern '" + p + "' is too heavy."; }
            }
            foreach (var e in extensions)
            {
                if (!Regex.IsMatch(e, @"^\.?[A-Za-z0-9_\-]{1,20}$")) return "Invalid file extension: " + e;
                string n = e.StartsWith(".") ? e : "." + e;
                if (FimBridge.IsRunnable("a" + n) || new[] { ".dll", ".sha256", ".json", ".config", ".toml" }.Contains(n.ToLowerInvariant()))
                    return "The file extension " + n + " cannot be completely ignored. Use a path pattern for a single file.";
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
                if (parts.Length > 2 || !LockdownEnforcer.IsValidIp(parts[0]) || !IPAddress.TryParse(parts[0], out a)) return "Invalid IP address: " + e;
                if (parts.Length == 2 && (!int.TryParse(parts[1], out bits) || bits < 0 || bits > a.GetAddressBytes().Length * 8)) return "Invalid netmask: " + e;
            }
            foreach (var p in processes)
                if (p.IndexOfAny(new[] { '\\', '/', '*', '?', '"', ':' }) >= 0) return "Enter only the name of the process, not the path or wildcards: " + p;
            foreach (var p in paths)
                if (!LockdownEnforcer.IsSafeProgramPath(p)) return "Enter a full path: " + p;
            return null;
        }
    }
}
