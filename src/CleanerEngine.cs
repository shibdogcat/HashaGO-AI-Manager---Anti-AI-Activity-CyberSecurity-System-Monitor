using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;

namespace HashaGoAiManager
{
    public class CleanerTarget
    {
        public string Root = "";
        /// <summary>Trusted base directory. No folder between Base and Root may be a link.</summary>
        public string Base = "";
        public string[] Prefixes;   // null = every file
        public string Suffix;
        public bool Recursive = true;
        public int MinAgeHours;
    }

    public class CleanerCategory
    {
        public string Id = "", Name = "", Description = "";
        public bool DefaultOn = true, NeedsAdmin, IsDns, IsWindowsUpdate;
        public List<CleanerTarget> Targets = new List<CleanerTarget>();
    }

    public class CleanerFile { public string Path; public long Size; public CleanerTarget Target; }

    public class CleanerItem
    {
        public CleanerCategory Category;
        public List<CleanerFile> Files = new List<CleanerFile>();
        public long Bytes;
        public int Count, Skipped;
        public bool Available = true, Done;
        public string Note = "";
    }

    public class CleanerReport
    {
        public bool DryRun;
        public List<CleanerItem> Items = new List<CleanerItem>();
        public long Bytes { get { return Items.Sum(i => i.Bytes); } }
        public int Count { get { return Items.Sum(i => i.Count); } }
        public int Skipped { get { return Items.Sum(i => i.Skipped); } }
        public string Summary
        {
            get
            {
                string s = (DryRun ? "Preview: " + Count + " files can be removed (" + CleanerEngine.FormatSize(Bytes) + ")"
                                   : "Cleaned " + Count + " files, freed " + CleanerEngine.FormatSize(Bytes));
                s += ". " + Skipped + " locked or in-use files skipped.";
                var dns = Items.FirstOrDefault(i => i.Category.IsDns);
                if (dns != null && !DryRun) s += dns.Done ? " DNS cache flushed." : " DNS cache was not flushed.";
                return s;
            }
        }
    }

    /// <summary>Native port of hashagocleaner. Only fixed temp and cache locations are touched.</summary>
    public class CleanerEngine
    {
        [DllImport("dnsapi.dll")] private static extern bool DnsFlushResolverCache();

        private readonly AuditLog _audit;
        private readonly string _local, _windows;
        private readonly bool _admin;
        public Func<bool> FlushDns = () => { try { return DnsFlushResolverCache(); } catch { return false; } };
        public Func<bool> UpdateBusy = DefaultUpdateBusy;
        public List<string> ProtectedFolders = new List<string>();

        public CleanerEngine(AuditLog audit)
            : this(audit, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                   Environment.GetFolderPath(Environment.SpecialFolder.Windows), LockdownEnforcer.IsElevated())
        {
            foreach (var f in new[] { Environment.SpecialFolder.MyDocuments, Environment.SpecialFolder.DesktopDirectory,
                Environment.SpecialFolder.MyPictures, Environment.SpecialFolder.MyMusic, Environment.SpecialFolder.MyVideos,
                Environment.SpecialFolder.Startup })
            {
                string p = Environment.GetFolderPath(f);
                if (!string.IsNullOrEmpty(p)) ProtectedFolders.Add(p);
            }
        }

        public CleanerEngine(AuditLog audit, string localAppData, string windowsDir, bool admin)
        {
            _audit = audit; _local = localAppData ?? ""; _windows = windowsDir ?? ""; _admin = admin;
        }

        public static string FormatSize(long b)
        {
            var c = CultureInfo.InvariantCulture;
            if (b >= 1L << 30) return (b / (double)(1L << 30)).ToString("0.00", c) + " GB";
            if (b >= 1L << 20) return (b / (double)(1L << 20)).ToString("0.0", c) + " MB";
            if (b >= 1024) return (b / 1024.0).ToString("0.0", c) + " KB";
            return b + " B";
        }

        private static bool DefaultUpdateBusy()
        {
            try
            {
                foreach (var n in new[] { "TiWorker", "wuauclt", "MoUsoCoreWorker" })
                {
                    var ps = Process.GetProcessesByName(n);
                    bool any = ps.Length > 0;
                    foreach (var p in ps) p.Dispose();
                    if (any) return true;
                }
                return false;
            }
            catch { return true; }
        }

        private static CleanerTarget T(string b, string rel, int age = 0)
        {
            return new CleanerTarget { Base = b, Root = Path.Combine(b, rel), MinAgeHours = age };
        }

        private static string[] SubDirs(string d)
        {
            try { return Directory.Exists(d) && !IsLink(d) ? Directory.GetDirectories(d) : new string[0]; }
            catch { return new string[0]; }
        }

        public List<CleanerCategory> Categories()
        {
            var l = new List<CleanerCategory>();
            var c = new CleanerCategory { Id = "user-temp", Name = "User temporary files", Description = "Files older than 24 hours in your Temp folder" };
            c.Targets.Add(T(_local, "Temp", 24)); l.Add(c);

            c = new CleanerCategory { Id = "win-temp", Name = "Windows temporary files", Description = "Files older than 24 hours in Windows\\Temp", NeedsAdmin = true };
            c.Targets.Add(T(_windows, "Temp", 24)); l.Add(c);

            c = new CleanerCategory { Id = "browser-cache", Name = "Browser cache", Description = "Cache only. Cookies, passwords and history are never touched" };
            foreach (var rel in new[] { @"Google\Chrome\User Data", @"Microsoft\Edge\User Data", @"BraveSoftware\Brave-Browser\User Data", @"Vivaldi\User Data" })
            {
                string root = Path.Combine(_local, rel);
                if (!SafeChain(_local, root)) continue;
                foreach (var pr in SubDirs(root))
                {
                    string n = Path.GetFileName(pr);
                    if (!(n == "Default" || n == "Guest Profile" || n.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))) continue;
                    foreach (var cn in new[] { "Cache", "Code Cache", "GPUCache" }) c.Targets.Add(T(_local, Path.Combine(rel, n, cn)));
                }
                c.Targets.Add(T(_local, Path.Combine(rel, "ShaderCache")));
            }
            string ff = @"Mozilla\Firefox\Profiles";
            if (SafeChain(_local, Path.Combine(_local, ff)))
                foreach (var pr in SubDirs(Path.Combine(_local, ff))) c.Targets.Add(T(_local, Path.Combine(ff, Path.GetFileName(pr), "cache2")));
            l.Add(c);

            c = new CleanerCategory { Id = "thumb-cache", Name = "Thumbnail and icon cache", Description = "Explorer thumbcache and iconcache files" };
            var t = T(_local, @"Microsoft\Windows\Explorer");
            t.Prefixes = new[] { "thumbcache_", "iconcache_" }; t.Suffix = ".db"; t.Recursive = false;
            c.Targets.Add(t); l.Add(c);

            c = new CleanerCategory { Id = "shader-cache", Name = "Shader cache", Description = "DirectX and NVIDIA shader caches" };
            c.Targets.Add(T(_local, "D3DSCache")); c.Targets.Add(T(_local, @"NVIDIA\DXCache")); l.Add(c);

            c = new CleanerCategory { Id = "do-cache", Name = "Delivery Optimization cache", Description = "Cached Windows update delivery files", NeedsAdmin = true, DefaultOn = false };
            c.Targets.Add(T(_windows, @"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache")); l.Add(c);

            c = new CleanerCategory { Id = "wu-cache", Name = "Windows Update download cache", Description = "Skipped while an update is running. No services are stopped", NeedsAdmin = true, DefaultOn = false, IsWindowsUpdate = true };
            c.Targets.Add(T(_windows, @"SoftwareDistribution\Download", 24)); l.Add(c);

            l.Add(new CleanerCategory { Id = "dns-cache", Name = "DNS cache", Description = "Flush the DNS resolver cache", IsDns = true });
            return l;
        }

        private static string Norm(string p) { return Path.GetFullPath(p).TrimEnd('\\', '/') + "\\"; }
        public static bool IsInside(string root, string path)
        {
            try { return Norm(path).StartsWith(Norm(root), StringComparison.OrdinalIgnoreCase) && !string.Equals(Norm(path), Norm(root), StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }
        private static bool IsLink(string p)
        {
            try { return (File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0; } catch { return true; }
        }

        /// <summary>True when path exists below baseDir and no component on the way is a link.</summary>
        public static bool SafeChain(string baseDir, string path)
        {
            try
            {
                if (string.IsNullOrEmpty(baseDir) || !Directory.Exists(baseDir) || !IsInside(baseDir, path)) return false;
                string b = Norm(baseDir);
                string cur = Path.GetFullPath(path).TrimEnd('\\');
                while (cur != null && (cur + "\\").Length > b.Length)
                {
                    if (IsLink(cur)) return false;
                    cur = Path.GetDirectoryName(cur);
                }
                return true;
            }
            catch { return false; }
        }

        private bool TargetOk(CleanerTarget t)
        {
            if (string.IsNullOrEmpty(t.Base) || !Directory.Exists(t.Root) || !SafeChain(t.Base, t.Root)) return false;
            foreach (var p in ProtectedFolders)
                if (string.Equals(Norm(p), Norm(t.Root), StringComparison.OrdinalIgnoreCase) || IsInside(p, t.Root) || IsInside(t.Root, p)) return false;
            return true;
        }

        private static bool Matches(CleanerTarget t, string name)
        {
            if (t.Prefixes != null && !t.Prefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase))) return false;
            if (t.Suffix != null && !name.EndsWith(t.Suffix, StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        private static bool Eligible(CleanerTarget t, FileInfo f, DateTime now)
        {
            if (!Matches(t, f.Name)) return false;
            if ((f.Attributes & (FileAttributes.ReparsePoint | FileAttributes.ReadOnly | FileAttributes.System)) != 0) return false;
            if (t.MinAgeHours > 0)
            {
                var cut = now.AddHours(-t.MinAgeHours);
                if (f.LastWriteTimeUtc > cut || f.CreationTimeUtc > cut) return false;
            }
            return true;
        }

        public static bool IsLocked(string path)
        {
            try { using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None)) { } return false; }
            catch { return true; }
        }

        private bool Gate(CleanerItem it)
        {
            if (it.Category.NeedsAdmin && !_admin) { it.Available = false; it.Note = "Requires administrator"; return false; }
            if (it.Category.IsWindowsUpdate && UpdateBusy()) { it.Available = false; it.Note = "Skipped: an update is in progress"; return false; }
            return true;
        }

        /// <summary>Dry run. Nothing is deleted.</summary>
        public CleanerReport Preview()
        {
            var r = new CleanerReport { DryRun = true };
            var now = DateTime.UtcNow;
            foreach (var c in Categories())
            {
                var it = new CleanerItem { Category = c, Note = c.Description };
                r.Items.Add(it);
                if (!Gate(it)) continue;
                foreach (var t in c.Targets) if (TargetOk(t)) Walk(t, new DirectoryInfo(t.Root), it, now, 0);
            }
            SiemUtil.Log(_audit, "cleaner", "CLEANER_PREVIEW", "cleaner", r.Summary);
            return r;
        }

        private static void Walk(CleanerTarget t, DirectoryInfo d, CleanerItem it, DateTime now, int depth)
        {
            if (depth > 32) return;
            FileSystemInfo[] entries;
            try { entries = d.GetFileSystemInfos(); } catch { return; }
            foreach (var e in entries)
            {
                try
                {
                    if ((e.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    if (e.Name.StartsWith("hashago", StringComparison.OrdinalIgnoreCase)) continue;
                    var sub = e as DirectoryInfo;
                    if (sub != null) { if (t.Recursive) Walk(t, sub, it, now, depth + 1); continue; }
                    var f = (FileInfo)e;
                    if (!Eligible(t, f, now)) continue;
                    if (IsLocked(f.FullName)) { it.Skipped++; continue; }
                    it.Files.Add(new CleanerFile { Path = f.FullName, Size = f.Length, Target = t });
                    it.Bytes += f.Length; it.Count++;
                }
                catch { }
            }
        }

        /// <summary>Deletes only files listed in the preview, in the chosen categories, after checking them again.</summary>
        public CleanerReport Clean(CleanerReport preview, IEnumerable<string> ids)
        {
            var want = new HashSet<string>(ids ?? new string[0]);
            var r = new CleanerReport { DryRun = false };
            if (preview == null) return r;
            var known = Categories().ToDictionary(c => c.Id);
            var now = DateTime.UtcNow;
            foreach (var p in preview.Items)
            {
                CleanerCategory c;
                if (!want.Contains(p.Category.Id) || !known.TryGetValue(p.Category.Id, out c)) continue;
                var it = new CleanerItem { Category = c, Skipped = p.Skipped };
                r.Items.Add(it);
                if (!Gate(it)) continue;
                if (c.IsDns) { it.Done = FlushDns(); it.Note = it.Done ? "Flushed" : "Could not flush"; }
                else
                {
                    var allowed = c.Targets.Where(TargetOk).ToDictionary(t => Norm(t.Root), StringComparer.OrdinalIgnoreCase);
                    var dirs = new Dictionary<string, CleanerTarget>(StringComparer.OrdinalIgnoreCase);
                    var okDirs = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                    foreach (var cf in p.Files)
                    {
                        try
                        {
                            CleanerTarget t;
                            if (cf.Target == null || !allowed.TryGetValue(Norm(cf.Target.Root), out t) || !IsInside(t.Root, cf.Path)) { it.Skipped++; continue; }
                            string dir = Path.GetDirectoryName(Path.GetFullPath(cf.Path));
                            bool ok;
                            if (!okDirs.TryGetValue(dir, out ok))
                            {
                                ok = string.Equals(Norm(dir), Norm(t.Root), StringComparison.OrdinalIgnoreCase) || (t.Recursive && SafeChain(t.Root, dir));
                                okDirs[dir] = ok;
                            }
                            var f = new FileInfo(cf.Path);
                            if (!ok || !f.Exists || !Eligible(t, f, now) || IsLocked(f.FullName)) { it.Skipped++; continue; }
                            long len = f.Length;
                            f.Delete();
                            it.Bytes += len; it.Count++;
                            dirs[dir] = t;
                        }
                        catch { it.Skipped++; }
                    }
                    foreach (var kv in dirs.OrderByDescending(k => k.Key.Length))
                    {
                        string d = kv.Key;
                        try
                        {
                            while (d != null && IsInside(kv.Value.Root, d) && !IsLink(d) && !Directory.EnumerateFileSystemEntries(d).Any())
                            { Directory.Delete(d, false); d = Path.GetDirectoryName(d); }
                        }
                        catch { }
                    }
                    it.Done = true;
                    it.Note = "Removed " + it.Count + " files";
                }
                SiemUtil.Log(_audit, "cleaner", "CLEANER_CATEGORY", c.Id, it.Note + " (" + FormatSize(it.Bytes) + "), skipped " + it.Skipped);
            }
            SiemUtil.Log(_audit, "cleaner", "CLEANER_RUN", "cleaner", r.Summary);
            return r;
        }
    }
}
