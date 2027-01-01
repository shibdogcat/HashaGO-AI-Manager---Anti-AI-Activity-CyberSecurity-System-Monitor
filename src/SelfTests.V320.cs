using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace HashaGoAiManager
{
    public static partial class SelfTests
    {
        private static string MkFile(string root, string rel, int size, int ageHours)
        {
            string p = Path.Combine(root, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(p));
            File.WriteAllBytes(p, new byte[size]);
            var t = DateTime.UtcNow.AddHours(-ageHours);
            File.SetCreationTimeUtc(p, t); File.SetLastWriteTimeUtc(p, t);
            return p;
        }

        private static void RunV320Tests(string tmpDir, Action<bool, string> A)
        {
            int n = 0;
            Func<bool, CleanerEngine> make = null;
            string loc = null, win = null;
            make = admin =>
            {
                string b = Path.Combine(tmpDir, "cl" + (++n));
                loc = Path.Combine(b, "L"); win = Path.Combine(b, "W");
                Directory.CreateDirectory(loc); Directory.CreateDirectory(win);
                return new CleanerEngine(null, loc, win, admin) { FlushDns = () => true, UpdateBusy = () => false };
            };
            Func<CleanerReport, string, CleanerItem> get = (r, id) => r.Items.First(i => i.Category.Id == id);

            Check(A, "132. Cleaner preview reports sizes and deletes nothing", () =>
            {
                var e = make(false);
                string f = MkFile(loc, @"Temp\a.tmp", 1000, 48); MkFile(loc, @"Temp\sub\b.tmp", 500, 48);
                var it = get(e.Preview(), "user-temp");
                return it.Count == 2 && it.Bytes == 1500 && File.Exists(f);
            });
            Check(A, "133. Cleaner removes only selected categories and keeps the root folder", () =>
            {
                var e = make(false);
                string f = MkFile(loc, @"Temp\sub\a.tmp", 100, 48), g = MkFile(loc, @"D3DSCache\s.bin", 100, 48);
                var r = e.Clean(e.Preview(), new[] { "user-temp" });
                return r.Count == 1 && !File.Exists(f) && !Directory.Exists(Path.GetDirectoryName(f)) && Directory.Exists(Path.Combine(loc, "Temp")) && File.Exists(g);
            });
            Check(A, "134. Cleaner skips recent temp files and files created after the preview", () =>
            {
                var e = make(false);
                string f = MkFile(loc, @"Temp\new.tmp", 10, 1);
                var p = e.Preview();
                string g = MkFile(loc, @"Temp\later.tmp", 10, 48);
                e.Clean(p, new[] { "user-temp" });
                return File.Exists(f) && File.Exists(g);
            });
            Check(A, "135. Cleaner respects locked files", () =>
            {
                var e = make(false);
                string f = MkFile(loc, @"Temp\lock.tmp", 10, 48);
                var p = e.Preview();
                using (new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    var it = get(e.Preview(), "user-temp");
                    var r = e.Clean(p, new[] { "user-temp" });
                    if (it.Skipped != 1 || r.Count != 0) return false;
                }
                return File.Exists(f);
            });
            Check(A, "136. Cleaner touches browser cache only", () =>
            {
                var e = make(false);
                string c = MkFile(loc, @"Google\Chrome\User Data\Default\Cache\data_1", 10, 1);
                string k = MkFile(loc, @"Google\Chrome\User Data\Default\Login Data", 10, 1);
                string ff = MkFile(loc, @"Mozilla\Firefox\Profiles\x.default\cache2\e1", 10, 1);
                e.Clean(e.Preview(), new[] { "browser-cache" });
                return !File.Exists(c) && !File.Exists(ff) && File.Exists(k);
            });
            Check(A, "137. Cleaner thumbnail category only matches cache databases", () =>
            {
                var e = make(false);
                string a = MkFile(loc, @"Microsoft\Windows\Explorer\thumbcache_256.db", 10, 1), b = MkFile(loc, @"Microsoft\Windows\Explorer\other.db", 10, 1);
                e.Clean(e.Preview(), new[] { "thumb-cache" });
                return !File.Exists(a) && File.Exists(b);
            });
            Check(A, "138. Cleaner admin categories need elevation and wait for Windows Update", () =>
            {
                var e = make(false);
                string f = MkFile(win, @"Temp\w.tmp", 10, 48);
                var p = e.Preview();
                e.Clean(p, new[] { "win-temp" });
                if (get(p, "win-temp").Available || !File.Exists(f)) return false;
                var e2 = make(true); e2.UpdateBusy = () => true;
                MkFile(win, @"SoftwareDistribution\Download\u.cab", 10, 48);
                return !get(e2.Preview(), "wu-cache").Available;
            });
            Check(A, "139. Cleaner refuses paths outside its targets and protected folders", () =>
            {
                var e = make(false);
                MkFile(loc, @"Temp\a.tmp", 10, 48);
                string doc = MkFile(loc, @"Docs\report.docx", 10, 48);
                var p = e.Preview();
                var it = get(p, "user-temp");
                it.Files.Add(new CleanerFile { Path = doc, Size = 10, Target = it.Files[0].Target });
                it.Files.Add(new CleanerFile { Path = doc, Size = 10, Target = new CleanerTarget { Base = loc, Root = Path.GetDirectoryName(doc) } });
                e.Clean(p, new[] { "user-temp" });
                MkFile(loc, @"Temp\b.tmp", 10, 48);
                e.ProtectedFolders.Add(Path.Combine(loc, "Temp"));
                return File.Exists(doc) && get(e.Preview(), "user-temp").Count == 0;
            });
            Check(A, "140. Cleaner writes audit entries", () =>
            {
                string b = Path.Combine(tmpDir, "claudit"); Directory.CreateDirectory(b);
                var log = new AuditLog(b);
                make(false);
                bool flushed = false;
                var e = new CleanerEngine(log, loc, win, false) { FlushDns = () => flushed = true };
                e.Clean(e.Preview(), new[] { "dns-cache" });
                var acts = log.ReadAll().Select(x => x.action).ToList();
                return flushed && acts.Contains("CLEANER_PREVIEW") && acts.Contains("CLEANER_RUN");
            });
            Check(A, "141. Legacy Swedish baseline keys still match", () =>
            {
                string b = Path.Combine(tmpDir, "legacybl"); Directory.CreateDirectory(b);
                var snap = new BaselineSnapshot { CreatedAt = "2026-12-29 10:00:00", Format = ThreatEngine.BaselineFormat, Origin = "Sparad manuellt",
                    ProcessIds = new List<string>(), ShadowAiIds = new List<string>(),
                    PersistenceIds = new List<string> { "windows-tj\u00e4nst::foo", "schemalagd aktivitet::\\bar" },
                    PendingSources = new List<string> { "Schemalagd aktivitet" } };
                SiemUtil.Save(Path.Combine(b, "baseline-v2.json"), snap);
                var te = new ThreatEngine(b);
                var set = te.GetBaselinePersistenceSet();
                return set.Contains(PersistenceAuditor.BaselineKey(PersistenceAuditor.ServiceSource, "foo"))
                    && set.Contains(PersistenceAuditor.BaselineKey("Scheduled task", "\\bar"))
                    && te.CurrentBaseline.PendingSources[0] == "Scheduled task" && te.CurrentBaseline.Origin == "Saved manually";
            });
            Check(A, "142. Legacy Swedish risk and verdict values are accepted", () =>
                SignatureDb.NormalizeRisk("h\u00f6g") == "high" && SignatureDb.NormalizeRisk("medel") == "medium"
                && SignatureDb.NormalizeRisk("l\u00e5g") == "low" && LegacyTerms.Map("os\u00e4ker") == "unsafe" && LegacyTerms.Map("KRITISK") == "CRITICAL");
            Check(A, "143. English credits, rules version and embedded photo", () =>
            {
                using (var img = MainForm.LoadDogPhoto())
                    return img != null && AppMeta.RulesVersion == "2027.01.01-r1" && AppMeta.Signature == "/shibdog"
                        && ChangelogData.GetFullChangelog().Contains("3.2.0") && ChangelogData.GetFullChangelog().IndexOfAny("\u00e5\u00e4\u00f6\u00c5\u00c4\u00d6".ToCharArray()) < 0;
            });
        }
    }
}
