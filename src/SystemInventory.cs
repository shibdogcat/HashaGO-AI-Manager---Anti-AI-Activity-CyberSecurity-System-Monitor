using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace HashaGoAiManager
{
    public class InvProgram
    {
        public string Name = "", Vendor = "", Version = "", InstallDate = "", Location = "", Scope = "";
        /// <summary>"windows", "python", "comfyui" eller "os".</summary>
        public string Kind = "windows";
    }
    public class InvPort { public string Protocol = "TCP", Address = "", ProcessName = ""; public int Port, Pid; }
    public class InvInterface { public string Name = "", Description = "", Mac = "", Status = "", Type = ""; public List<string> Addresses = new List<string>(); public List<string> Gateways = new List<string>(); public List<string> Dns = new List<string>(); }
    public class InvService { public string Name = "", DisplayName = "", StartMode = "", Account = "", Path = ""; }
    public class InvUser { public string Name = "", Sid = ""; public bool Disabled, IsAdmin; }
    public class InvDisk { public string Name = "", FileSystem = ""; public long SizeBytes, FreeBytes; }

    public class InventorySnapshot
    {
        public string TimeUtc = "", HostName = "";
        public string OsName = "", OsVersion = "", OsBuild = "", OsDisplayVersion = "", Architecture = "";
        public string Cpu = "";
        public int CpuCores, CpuLogical;
        public long RamBytes;
        public List<string> Hotfixes = new List<string>();
        public List<InvDisk> Disks = new List<InvDisk>();
        public List<InvProgram> Programs = new List<InvProgram>();
        public List<InvPort> Ports = new List<InvPort>();
        public List<InvInterface> Interfaces = new List<InvInterface>();
        public List<InvService> Services = new List<InvService>();
        public List<InvUser> Users = new List<InvUser>();
        /// <summary>Avsnitt som inte gick att samla in. De jämförs inte.</summary>
        public List<string> FailedSections = new List<string>();
        public List<string> Errors = new List<string>();
    }

    public class InventoryEvent
    {
        public string Id = "", TimeUtc = "", Type = "", Title = "", Target = "", Details = "", Mitre = "";
        public int Level;
    }

    /// <summary>Inbyggda Windows-anrop för konton, lösenordsprincip och granskningsprincip (endast läsning).</summary>
    public static class SiemNative
    {
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetUserEnum(string server, int level, int filter, out IntPtr buf, int prefMax, out int read, out int total, ref int resume);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetLocalGroupGetMembers(string server, string group, int level, out IntPtr buf, int prefMax, out int read, out int total, ref IntPtr resume);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetUserModalsGet(string server, int level, out IntPtr buf);
        [DllImport("netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buf);
        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditQuerySystemPolicy([In] Guid[] sub, int count, out IntPtr policy);
        [DllImport("advapi32.dll")]
        private static extern void AuditFree(IntPtr buf);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct UserInfo20 { public string Name, FullName, Comment; public int Flags; public uint Rid; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct GroupMember2 { public IntPtr Sid; public int Usage; public string Name; }

        public static List<InvUser> LocalUsers()
        {
            try { return LocalUsersNative(); }
            catch (InvalidOperationException)
            {
                string host = Environment.MachineName.Replace("'", "");
                return SiemUtil.Wmi(@"root\cimv2", "SELECT Name, SID, Disabled FROM Win32_UserAccount WHERE LocalAccount=True AND Domain='" + host + "'", "Name", "SID", "Disabled")
                    .Select(r => new InvUser { Name = r["Name"], Sid = r["SID"], Disabled = string.Equals(r["Disabled"], "True", StringComparison.OrdinalIgnoreCase) }).ToList();
            }
        }

        private static List<InvUser> LocalUsersNative()
        {
            var list = new List<InvUser>();
            IntPtr buf; int read, total, resume = 0;
            int rc = NetUserEnum(null, 20, 2, out buf, -1, out read, out total, ref resume);
            try
            {
                if (rc != 0) throw new InvalidOperationException("NetUserEnum fel " + rc);
                int size = Marshal.SizeOf(typeof(UserInfo20));
                for (int i = 0; i < read; i++)
                {
                    var u = (UserInfo20)Marshal.PtrToStructure(new IntPtr(buf.ToInt64() + (long)i * size), typeof(UserInfo20));
                    string sid;
                    try { sid = new System.Security.Principal.NTAccount(Environment.MachineName, u.Name).Translate(typeof(System.Security.Principal.SecurityIdentifier)).Value; }
                    catch { sid = "RID-" + u.Rid; }
                    list.Add(new InvUser { Name = u.Name ?? "", Sid = sid, Disabled = (u.Flags & 2) != 0 });
                }
            }
            finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
            return list;
        }

        /// <summary>Medlemmar i den lokala administratörsgruppen, uppslagen via SID (språkoberoende).</summary>
        public static List<InvUser> LocalAdmins()
        {
            var acct = (System.Security.Principal.NTAccount)new System.Security.Principal.SecurityIdentifier("S-1-5-32-544").Translate(typeof(System.Security.Principal.NTAccount));
            string group = acct.Value.Substring(acct.Value.IndexOf('\\') + 1);
            var list = new List<InvUser>();
            IntPtr buf, resume = IntPtr.Zero; int read, total;
            int rc = NetLocalGroupGetMembers(null, group, 2, out buf, -1, out read, out total, ref resume);
            try
            {
                if (rc != 0) throw new InvalidOperationException("NetLocalGroupGetMembers fel " + rc);
                int size = Marshal.SizeOf(typeof(GroupMember2));
                for (int i = 0; i < read; i++)
                {
                    var m = (GroupMember2)Marshal.PtrToStructure(new IntPtr(buf.ToInt64() + (long)i * size), typeof(GroupMember2));
                    list.Add(new InvUser { Name = m.Name ?? "", Sid = new System.Security.Principal.SecurityIdentifier(m.Sid).Value, IsAdmin = true });
                }
            }
            finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
            return list;
        }

        public static bool PasswordPolicy(out int minLength, out int lockout)
        {
            minLength = 0; lockout = 0;
            IntPtr b;
            if (NetUserModalsGet(null, 0, out b) != 0) return false;
            minLength = Marshal.ReadInt32(b, 0); NetApiBufferFree(b);
            if (NetUserModalsGet(null, 3, out b) != 0) return false;
            lockout = Marshal.ReadInt32(b, 8); NetApiBufferFree(b);
            return true;
        }

        public static int? AuditPolicy(Guid sub)
        {
            IntPtr p;
            if (!AuditQuerySystemPolicy(new[] { sub }, 1, out p) || p == IntPtr.Zero) return null;
            try { return Marshal.ReadInt32(p, 16) & 3; }
            finally { AuditFree(p); }
        }
    }

    /// <summary>Systeminventering med ögonblicksbild och jämförelse mot föregående.</summary>
    public class SystemInventory
    {
        private readonly string _path;
        private readonly AuditLog _audit;
        public Func<InventorySnapshot> Collector;
        public List<string> ExtraPythonRoots = new List<string>();
        public List<string> ExtraComfyRoots = new List<string>();
        public InventorySnapshot Current { get; private set; }

        public SystemInventory(string snapshotPath, AuditLog audit)
        {
            _path = snapshotPath; _audit = audit;
            Collector = Collect;
            Current = SiemUtil.Load<InventorySnapshot>(snapshotPath);
        }

        /// <summary>Samlar in, jämför med förra bilden, loggar och sparar.</summary>
        public List<InventoryEvent> Refresh()
        {
            var now = Collector();
            var events = Diff(Current, now);
            CarryOver(Current, now);
            Current = now;
            try { SiemUtil.Save(_path, now); } catch (Exception ex) { now.Errors.Add("Kunde inte spara: " + ex.Message); }
            foreach (var e in events.Take(100)) SiemUtil.Log(_audit, "inventory", "INV_" + e.Type, e.Target, "[" + e.Level + "] " + e.Title + " " + e.Details);
            return events;
        }

        private static void CarryOver(InventorySnapshot a, InventorySnapshot b)
        {
            if (a == null) return;
            // Behåll gamla data för avsnitt som misslyckades, så att nästa jämförelse inte ger falsklarm.
            foreach (var s in b.FailedSections.ToList())
            {
                if (a.FailedSections != null && a.FailedSections.Contains(s)) continue;
                switch (s)
                {
                    case "programs": b.Programs = a.Programs; break;
                    case "ports": b.Ports = a.Ports; break;
                    case "services": b.Services = a.Services; break;
                    case "users": b.Users = a.Users; break;
                    case "hotfixes": b.Hotfixes = a.Hotfixes; break;
                    default: continue;
                }
                b.FailedSections.Remove(s);
            }
        }

        private static InventoryEvent E(string type, int level, string title, string target, string details, string mitre)
        {
            return new InventoryEvent { Id = SiemUtil.NewId(), TimeUtc = SiemUtil.Iso(DateTime.UtcNow), Type = type, Level = level, Title = title, Target = target, Details = details, Mitre = mitre };
        }

        /// <summary>Tar bort versionsnummer ur programnamn så att en uppdatering inte räknas som ny installation.</summary>
        public static string ProgramKey(InvProgram p)
        {
            string n = Regex.Replace(p.Name ?? "", @"(?i)\s*(version|v)?\s*\d+(\.\d+)+[\w.-]*", "").Trim();
            return (p.Kind + "|" + n).ToLowerInvariant();
        }

        private static Dictionary<string, T> Index<T>(IEnumerable<T> l, Func<T, string> key)
        {
            var d = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
            if (l != null) foreach (var x in l) if (x != null) d[key(x)] = x;
            return d;
        }

        private static bool Ok(InventorySnapshot a, InventorySnapshot b, string s)
        {
            return (a.FailedSections == null || !a.FailedSections.Contains(s)) && (b.FailedSections == null || !b.FailedSections.Contains(s));
        }

        private static string PortKey(InvPort p)
        {
            // Dynamiska portar för systemtjänster byts vid omstart.
            string proc = (p.ProcessName ?? "").ToLowerInvariant();
            bool dyn = p.Port >= 49152 && (proc == "svchost" || proc == "lsass" || proc == "wininit" || proc == "services" || proc == "spoolsv");
            return p.Protocol + "|" + (dyn ? "dyn" : p.Port.ToString(CultureInfo.InvariantCulture)) + "|" + proc;
        }

        public static List<InventoryEvent> Diff(InventorySnapshot a, InventorySnapshot b)
        {
            var ev = new List<InventoryEvent>();
            if (a == null || b == null) return ev;
            if (Ok(a, b, "programs"))
            {
                var o = Index(a.Programs, ProgramKey); var n = Index(b.Programs, ProgramKey);
                foreach (var kv in n)
                {
                    InvProgram prev;
                    if (!o.TryGetValue(kv.Key, out prev)) ev.Add(E("PROGRAM_ADDED", 5, "Nytt program installerat", kv.Value.Name, (kv.Value.Vendor + " " + kv.Value.Version).Trim(), "T1072"));
                    else if (prev.Version != kv.Value.Version) ev.Add(E("PROGRAM_UPDATED", 3, "Programversion ändrad", kv.Value.Name, prev.Version + " -> " + kv.Value.Version, ""));
                }
                foreach (var kv in o) if (!n.ContainsKey(kv.Key)) ev.Add(E("PROGRAM_REMOVED", 3, "Program borttaget", kv.Value.Name, kv.Value.Version, ""));
            }
            if (Ok(a, b, "ports"))
            {
                var o = Index(a.Ports, PortKey); var n = Index(b.Ports, PortKey);
                foreach (var kv in n)
                    if (!o.ContainsKey(kv.Key))
                    {
                        bool local = kv.Value.Address == "127.0.0.1" || kv.Value.Address == "::1";
                        ev.Add(E("PORT_OPENED", local ? 4 : 7, "Ny lyssnande port", kv.Value.Protocol + " " + kv.Value.Port, kv.Value.ProcessName + " (PID " + kv.Value.Pid + ") på " + kv.Value.Address, "T1571"));
                    }
            }
            if (Ok(a, b, "users"))
            {
                Func<InvUser, string> k = u => string.IsNullOrEmpty(u.Sid) ? u.Name : u.Sid;
                var o = Index(a.Users, k); var n = Index(b.Users, k);
                foreach (var kv in n)
                {
                    InvUser prev; o.TryGetValue(kv.Key, out prev);
                    if (prev == null && !kv.Value.IsAdmin) ev.Add(E("USER_ADDED", 8, "Nytt lokalt konto", kv.Value.Name, kv.Value.Sid, "T1136.001"));
                    if (kv.Value.IsAdmin && (prev == null || !prev.IsAdmin)) ev.Add(E("ADMIN_ADDED", 12, "Ny lokal administratör", kv.Value.Name, kv.Value.Sid, "T1098.007"));
                    if (prev != null && prev.Disabled && !kv.Value.Disabled) ev.Add(E("USER_ENABLED", 8, "Konto aktiverat", kv.Value.Name, kv.Value.Sid, "T1098"));
                    if (prev != null && prev.IsAdmin && !kv.Value.IsAdmin) ev.Add(E("ADMIN_REMOVED", 5, "Administratörsbehörighet borttagen", kv.Value.Name, kv.Value.Sid, ""));
                }
                foreach (var kv in o) if (!n.ContainsKey(kv.Key)) ev.Add(E("USER_REMOVED", 5, "Konto borttaget", kv.Value.Name, kv.Value.Sid, ""));
            }
            if (Ok(a, b, "services"))
            {
                // Per-användartjänster får nytt suffix vid varje inloggning.
                Func<InvService, string> k = s => Regex.Replace(s.Name ?? "", "_[0-9a-fA-F]{4,8}$", "");
                var o = Index(a.Services, k); var n = Index(b.Services, k);
                foreach (var kv in n)
                {
                    InvService prev;
                    if (!o.TryGetValue(kv.Key, out prev)) ev.Add(E("SERVICE_STARTED", 5, "Ny körande tjänst", kv.Value.Name, kv.Value.Path, "T1543.003"));
                    else if (prev.Path != kv.Value.Path) ev.Add(E("SERVICE_CHANGED", 10, "Tjänstens sökväg ändrad", kv.Value.Name, prev.Path + " -> " + kv.Value.Path, "T1543.003"));
                }
            }
            if (Ok(a, b, "hotfixes") && a.Hotfixes != null && b.Hotfixes != null)
                foreach (var h in a.Hotfixes.Except(b.Hotfixes)) ev.Add(E("HOTFIX_REMOVED", 5, "Uppdatering borttagen", h, "", "T1689"));
            if (!string.IsNullOrEmpty(a.OsVersion) && !string.IsNullOrEmpty(b.OsVersion) && a.OsVersion != b.OsVersion)
                ev.Add(E("OS_CHANGED", 3, "Windows-version ändrad", b.OsName, a.OsVersion + " -> " + b.OsVersion, ""));
            return ev;
        }

        // ---------- Insamling ----------

        private static void Section(InventorySnapshot s, string name, Action a)
        {
            try { a(); }
            catch (Exception ex) { s.FailedSections.Add(name); s.Errors.Add(name + ": " + ex.Message); }
        }

        private static long L(string v) { long x; long.TryParse(v, out x); return x; }

        public InventorySnapshot Collect()
        {
            var s = new InventorySnapshot { TimeUtc = SiemUtil.Iso(DateTime.UtcNow), HostName = Environment.MachineName, Architecture = Environment.Is64BitOperatingSystem ? "64-bit" : "32-bit", CpuLogical = Environment.ProcessorCount };
            const string cim = @"root\cimv2";
            Section(s, "os", () =>
            {
                var o = SiemUtil.Wmi(cim, "SELECT Caption, Version, BuildNumber, TotalVisibleMemorySize FROM Win32_OperatingSystem", "Caption", "Version", "BuildNumber", "TotalVisibleMemorySize").First();
                s.OsName = o["Caption"]; s.OsVersion = o["Version"]; s.OsBuild = o["BuildNumber"]; s.RamBytes = L(o["TotalVisibleMemorySize"]) * 1024;
                using (var k = SiemUtil.OpenKey(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                    if (k != null)
                    {
                        s.OsDisplayVersion = SiemUtil.Str(k.GetValue("DisplayVersion"));
                        object ubr = k.GetValue("UBR");
                        if (ubr != null) s.OsVersion = s.OsVersion + "." + SiemUtil.Str(ubr);
                    }
            });
            Section(s, "hotfixes", () => s.Hotfixes = SiemUtil.Wmi(cim, "SELECT HotFixID FROM Win32_QuickFixEngineering", "HotFixID").Select(r => r["HotFixID"]).Distinct().OrderBy(x => x).ToList());
            Section(s, "cpu", () =>
            {
                foreach (var c in SiemUtil.Wmi(cim, "SELECT Name, NumberOfCores FROM Win32_Processor", "Name", "NumberOfCores")) { s.Cpu = c["Name"].Trim(); s.CpuCores += (int)L(c["NumberOfCores"]); }
            });
            Section(s, "disks", () =>
            {
                foreach (var d in DriveInfo.GetDrives())
                    try { if (d.DriveType == DriveType.Fixed && d.IsReady) s.Disks.Add(new InvDisk { Name = d.Name, FileSystem = d.DriveFormat, SizeBytes = d.TotalSize, FreeBytes = d.AvailableFreeSpace }); } catch (IOException) { }
            });
            Section(s, "programs", () => CollectPrograms(s.Programs));
            Section(s, "ports", () => s.Ports = CollectPorts());
            Section(s, "interfaces", () =>
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    var ip = ni.GetIPProperties();
                    s.Interfaces.Add(new InvInterface
                    {
                        Name = ni.Name, Description = ni.Description, Mac = ni.GetPhysicalAddress().ToString(), Status = ni.OperationalStatus.ToString(), Type = ni.NetworkInterfaceType.ToString(),
                        Addresses = ip.UnicastAddresses.Select(a => a.Address.ToString()).ToList(),
                        Gateways = ip.GatewayAddresses.Select(a => a.Address.ToString()).ToList(),
                        Dns = ip.DnsAddresses.Select(a => a.ToString()).ToList()
                    });
                }
            });
            Section(s, "services", () =>
            {
                foreach (var r in SiemUtil.Wmi(cim, "SELECT Name, DisplayName, StartMode, StartName, PathName FROM Win32_Service WHERE State='Running'", "Name", "DisplayName", "StartMode", "StartName", "PathName"))
                    s.Services.Add(new InvService { Name = r["Name"], DisplayName = r["DisplayName"], StartMode = r["StartMode"], Account = r["StartName"], Path = r["PathName"] });
            });
            Section(s, "users", () =>
            {
                var users = SiemNative.LocalUsers();
                foreach (var a in SiemNative.LocalAdmins())
                {
                    var u = users.FirstOrDefault(x => x.Sid == a.Sid);
                    if (u != null) u.IsAdmin = true; else users.Add(a);
                }
                s.Users = users;
            });
            return s;
        }

        private const string Uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

        private void CollectPrograms(List<InvProgram> list)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            ReadUninstall(@"HKLM\" + Uninstall, RegistryView.Registry64, "Dator (64-bit)", list, seen);
            if (Environment.Is64BitOperatingSystem) ReadUninstall(@"HKLM\" + Uninstall, RegistryView.Registry32, "Dator (32-bit)", list, seen);
            ReadUninstall(@"HKCU\" + Uninstall, RegistryView.Registry64, "Användare", list, seen);
            try
            {
                string me;
                using (var id = System.Security.Principal.WindowsIdentity.GetCurrent()) me = id.User.Value;
                using (var hku = SiemUtil.OpenKey("HKU"))
                    foreach (var sid in hku.GetSubKeyNames())
                        if (sid.StartsWith("S-1-5-21-") && !sid.EndsWith("_Classes") && sid != me)
                            try { ReadUninstall("HKU\\" + sid + "\\" + Uninstall, RegistryView.Registry64, "Annan användare", list, seen); } catch { }
            }
            catch { }
            try { CollectAiPackages(list); } catch { }
        }

        private static void ReadUninstall(string path, RegistryView view, string scope, List<InvProgram> list, HashSet<string> seen)
        {
            using (var root = SiemUtil.OpenKey(path, view))
            {
                if (root == null) return;
                foreach (var sub in root.GetSubKeyNames())
                {
                    try
                    {
                        using (var k = root.OpenSubKey(sub, false))
                        {
                            if (k == null) continue;
                            string name = SiemUtil.Str(k.GetValue("DisplayName")).Trim();
                            if (name.Length == 0 || SiemUtil.Str(k.GetValue("SystemComponent")) == "1" || k.GetValue("ParentKeyName") != null) continue;
                            string ver = SiemUtil.Str(k.GetValue("DisplayVersion")).Trim();
                            if (!seen.Add(name + "|" + ver)) continue;
                            list.Add(new InvProgram { Name = name, Version = ver, Vendor = SiemUtil.Str(k.GetValue("Publisher")).Trim(), InstallDate = SiemUtil.Str(k.GetValue("InstallDate")), Location = SiemUtil.Str(k.GetValue("InstallLocation")), Scope = scope });
                        }
                    }
                    catch (System.Security.SecurityException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }

        private static IEnumerable<string> Dirs(string d, string pat)
        {
            try { return Directory.Exists(d) ? Directory.GetDirectories(d, pat) : new string[0]; } catch { return new string[0]; }
        }

        /// <summary>Tolkar namnet på en dist-info-mapp, t.ex. llama_cpp_python-0.2.70.dist-info.</summary>
        public static InvProgram ParseDistInfo(string dirName)
        {
            var m = Regex.Match(dirName ?? "", @"^([A-Za-z0-9_.]+)-(\d[^-]*)(-py[\d.]+)?\.(dist|egg)-info$", RegexOptions.IgnoreCase);
            if (!m.Success) return null;
            return new InvProgram { Name = m.Groups[1].Value.Replace('_', '-').ToLowerInvariant(), Version = m.Groups[2].Value, Vendor = "PyPI", Kind = "python", Scope = "Python" };
        }

        private void CollectAiPackages(List<InvProgram> list)
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var sites = new List<string>(ExtraPythonRoots);
            var pyRoots = new List<string>();
            pyRoots.AddRange(Dirs(Path.Combine(local, "Programs", "Python"), "Python*"));
            pyRoots.AddRange(Dirs(Path.Combine(roaming, "Python"), "Python*"));
            pyRoots.AddRange(Dirs(pf, "Python*"));
            foreach (var c in new[] { "anaconda3", "miniconda3" })
            {
                pyRoots.Add(Path.Combine(home, c));
                pyRoots.AddRange(Dirs(Path.Combine(home, c, "envs"), "*"));
            }
            var comfy = new List<string>(ExtraComfyRoots);
            foreach (var b in new[] { home, Path.Combine(home, "Documents"), Path.Combine(home, "Desktop"), "C:\\" })
                foreach (var d in Dirs(b, "ComfyUI*"))
                {
                    comfy.Add(d); comfy.Add(Path.Combine(d, "ComfyUI"));
                    pyRoots.Add(Path.Combine(d, "python_embeded")); pyRoots.Add(Path.Combine(d, "venv")); pyRoots.Add(Path.Combine(d, ".venv"));
                }
            foreach (var r in pyRoots) { sites.Add(Path.Combine(r, "Lib", "site-packages")); sites.Add(Path.Combine(r, "site-packages")); }
            var seen = new HashSet<string>();
            foreach (var site in sites.Distinct(StringComparer.OrdinalIgnoreCase))
                foreach (var d in Dirs(site, "*-info"))
                {
                    var p = ParseDistInfo(Path.GetFileName(d));
                    if (p != null && seen.Add(p.Name + "|" + p.Version)) { p.Location = site; list.Add(p); }
                }
            foreach (var c in comfy.Distinct(StringComparer.OrdinalIgnoreCase))
                foreach (var d in Dirs(Path.Combine(c, "custom_nodes"), "*"))
                {
                    string toml = Path.Combine(d, "pyproject.toml");
                    try
                    {
                        if (!File.Exists(toml) || new FileInfo(toml).Length > 262144) continue;
                        string t = File.ReadAllText(toml);
                        var n = Regex.Match(t, "(?m)^name\\s*=\\s*[\"']([^\"']+)[\"']");
                        var v = Regex.Match(t, "(?m)^version\\s*=\\s*[\"']([^\"']+)[\"']");
                        if (n.Success && v.Success && seen.Add("c|" + n.Groups[1].Value + v.Groups[1].Value))
                            list.Add(new InvProgram { Name = n.Groups[1].Value, Version = v.Groups[1].Value, Kind = "comfyui", Scope = "ComfyUI", Location = d });
                    }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
        }

        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int cls, uint reserved);

        private static List<InvPort> CollectPorts()
        {
            var res = new List<InvPort>();
            var names = new Dictionary<int, string>();
            foreach (var p in Process.GetProcesses()) { try { names[p.Id] = p.ProcessName; } catch { } finally { p.Dispose(); } }
            foreach (int af in new[] { 2, 23 })
            {
                int size = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, 3, 0); // 3 = endast lyssnande
                size += 4096;
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint rc = GetExtendedTcpTable(buf, ref size, false, af, 3, 0);
                    if (rc != 0) throw new InvalidOperationException("GetExtendedTcpTable fel " + rc);
                    int count = Marshal.ReadInt32(buf);
                    for (int i = 0; i < count; i++)
                    {
                        string addr; int raw, pid;
                        if (af == 2)
                        {
                            int o = 4 + i * 24;
                            addr = new IPAddress((uint)Marshal.ReadInt32(buf, o + 4)).ToString();
                            raw = Marshal.ReadInt32(buf, o + 8); pid = Marshal.ReadInt32(buf, o + 20);
                        }
                        else
                        {
                            int o = 4 + i * 56;
                            var b = new byte[16]; Marshal.Copy(new IntPtr(buf.ToInt64() + o), b, 0, 16);
                            addr = new IPAddress(b).ToString();
                            raw = Marshal.ReadInt32(buf, o + 20); pid = Marshal.ReadInt32(buf, o + 52);
                        }
                        string n;
                        res.Add(new InvPort { Address = addr, Port = ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF), Pid = pid, ProcessName = names.TryGetValue(pid, out n) ? n : "" });
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return res;
        }
    }
}
