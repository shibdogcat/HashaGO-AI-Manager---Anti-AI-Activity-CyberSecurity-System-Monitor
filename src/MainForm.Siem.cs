using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace HashaGoAiManager
{
    /// <summary>v3.1.0: fliken "SIEM & Efterlevnad" och inkopplingen av HashaGoSiemSuite.</summary>
    public partial class MainForm
    {
        private const string SiemTab = "SIEM & Compliance";
        private const int SiemFastSeconds = 15;
        private const int SiemSlowMinutes = 60;
        private const int SiemMaxRows = 500;
        private const int VOverview = 0, VAlerts = 1, VFim = 2, VSca = 3, VVuln = 4, VResp = 5, VComp = 6, VSettings = 7;

        private static readonly Color SiemRed = Color.FromArgb(255, 205, 205);
        private static readonly Color SiemOrange = Color.FromArgb(255, 228, 196);
        private static readonly Color SiemYellow = Color.FromArgb(255, 246, 205);
        private static readonly Color SiemGreen = Color.FromArgb(214, 245, 220);
        private static readonly Font SiemFont = new Font("Segoe UI", 8.8f);
        private static readonly Font SiemBold = new Font("Segoe UI", 8.8f, FontStyle.Bold);
        private static readonly Font SiemMono = new Font("Consolas", 9f);

        private class SiemSnapshot
        {
            public SiemSummary Sum;
            public List<RuleAlert> Alerts;
            public List<FimEvent> Fim;
            public List<FimPath> Paths;
            public List<string> UserFolders;
            public List<string> FimErrors;
            public ScaReport Sca;
            public List<VulnFinding> Vulns;
            public List<InventoryEvent> Inv;
            public InventorySnapshot Inventory;
            public List<ResponseRecord> Responses;
            public List<ResponseBinding> Bindings;
            public ComplianceReport Comp;
            public string Channels = "";
            public bool DryRun, RespEnabled, AllowKill;
            public int KevCount, FeedCount;
            public string KevVersion, FeedVersion;
        }

        private class SiemRow
        {
            public string Key;
            public object[] Cells;
            public object Tag;
            public Color? Back, Fore;
        }

        private volatile HashaGoSiemSuite _siem;
        private volatile bool _siemStopping;
        private volatile string _siemInitError;
        private volatile ScanReport _siemReport;
        private volatile bool _siemRevertAuthorized;
        private readonly object _siemLock = new object();
        private readonly object _siemCfgLock = new object();
        private DateTime _siemLastFast = DateTime.MinValue, _siemLastSlow = DateTime.MinValue;
        private int _siemFastBusy, _siemSlowBusy;
        private readonly List<RuleAlert> _siemNotifyQueue = new List<RuleAlert>();
        private string _siemAppliedKey;

        private SiemSnapshot _siemSnap;
        private bool _siemRefreshing, _siemRefreshAgain, _siemActionBusy, _siemSettingsLoaded;
        private readonly Dictionary<DataGridView, string> _siemGridSig = new Dictionary<DataGridView, string>();

        private TabControl _siemTabs, _siemVulnTabs, _siemCompTabs;
        private MetricCard _scAlerts, _scHigh, _scCrit, _scFim, _scSca, _scVuln, _scInv, _scResp;
        private TextBox _siemCrt, _siemAlertInfo, _siemFimInfo, _siemScaInfo, _siemVulnInfo;
        private DataGridView _sgLevels, _sgAlerts, _sgFim, _sgPaths, _sgSca, _sgVuln, _sgInv, _sgProgs, _sgResp, _sgBind, _sgTactics, _sgTech, _sgFw, _sgCtrl, _sgFind;
        private NumericUpDown _siemMinLevel, _siemCfgMin, _siemCfgInterval;
        private ComboBox _siemScaFilter;
        private CheckBox _siemKevOnly, _siemDryRun, _siemRespOn, _siemAllowKill;
        private CheckBox _siemCfgFim, _siemCfgRt, _siemCfgSca, _siemCfgInv, _siemCfgVuln, _siemCfgLog;
        private Label _slAlerts, _slFim, _slSca, _slVuln, _slResp, _slComp;

        // ================= Inkoppling =================

        /// <summary>Anropas från konstruktorn. Sviten läser filer och slår upp värdnamn, så den skapas i bakgrunden.</summary>
        private void InitSiem()
        {
            var settings = _policy.Settings;
            _siemAppliedKey = SiemSettingsKey(settings);
            Task.Run(() =>
            {
                HashaGoSiemSuite suite = null;
                try
                {
                    suite = new HashaGoSiemSuite(_baseDir, _audit, _sigs, settings);
                    suite.Response.Notify = a => { lock (_siemNotifyQueue) _siemNotifyQueue.Add(a); };
                    suite.Response.ActivateLockdown = a => SiemSetLockdown(true, a == null ? "" : a.RuleId + " " + a.Description);
                    suite.Response.DeactivateLockdown = () => SiemSetLockdown(false, "reverting countermeasure");
                    suite.Response.IsLockdownActive = () => _policy.TotalLockdownActive;
                    suite.Response.FindProcess = SiemFindProcess;
                    lock (_siemLock)
                    {
                        if (_siemStopping) { suite.Dispose(); return; }
                        suite.Start();
                        var rep = _siemReport;
                        if (rep != null) suite.UpdateScanReport(rep);
                        _siem = suite;
                    }
                    SiemKick(true, true);
                }
                catch (Exception ex)
                {
                    _siemInitError = ex.Message;
                    if (suite != null) { try { suite.Dispose(); } catch { } }
                    _threatLogger.LogErrorOnce(_audit, "SIEM", ex.Message);
                    SiemUi(() => { if (_siemCrt != null) _siemCrt.Text = "The SIEM modules could not be started: " + _siemInitError; });
                }
            });
        }

        private static string SiemSettingsKey(AppSettings s)
        {
            return (s.ClusterControllerHost ?? "") + "|" + s.SyslogEnabled + "|" + (s.SyslogHost ?? "");
        }

        private ProcessFinding SiemFindProcess(int pid)
        {
            var rep = _siemReport;
            if (rep == null || rep.Processes == null) return null;
            return rep.Processes.FirstOrDefault(p => p != null && p.Pid == pid);
        }

        /// <summary>Anropas från den vanliga bakgrundsskanningen. Cyklerna körs i egna bakgrundstrådar så att de inte fördröjer skanningen.</summary>
        private void SiemOnScan(ScanReport report, bool full)
        {
            if (_siemStopping) return;
            _siemReport = report;
            var suite = _siem;
            if (suite == null) return;
            suite.UpdateScanReport(report);
            SiemKick(full, false);
        }

        private void SiemKick(bool full, bool force)
        {
            var suite = _siem;
            if (suite == null || _siemStopping) return;
            var now = DateTime.UtcNow;
            bool fast, slow;
            lock (_siemLock)
            {
                fast = force || suite.HasPendingFim || (now - _siemLastFast).TotalSeconds >= SiemFastSeconds;
                slow = full && (force || (now - _siemLastSlow).TotalMinutes >= SiemSlowMinutes);
            }
            if (fast && Interlocked.CompareExchange(ref _siemFastBusy, 1, 0) == 0)
            {
                lock (_siemLock) _siemLastFast = now;
                Task.Run(() =>
                {
                    try
                    {
                        var st = _policy.Settings;
                        string key = SiemSettingsKey(st);
                        if (key != _siemAppliedKey) { _siemAppliedKey = key; suite.ApplySettings(st); }
                        var r = suite.RunFastCycle();
                        SiemAfterCycle(r);
                    }
                    catch (Exception ex) { _threatLogger.LogErrorOnce(_audit, "SIEM", ex.Message); }
                    finally { Interlocked.Exchange(ref _siemFastBusy, 0); SiemUi(() => { if (_activeTab == SiemTab) SiemRefresh(); }); }
                });
            }
            if (slow && Interlocked.CompareExchange(ref _siemSlowBusy, 1, 0) == 0)
            {
                lock (_siemLock) _siemLastSlow = now;
                Task.Run(() =>
                {
                    try { SiemAfterCycle(suite.RunSlowCycle()); }
                    catch (Exception ex) { _threatLogger.LogErrorOnce(_audit, "SIEM", ex.Message); }
                    finally { Interlocked.Exchange(ref _siemSlowBusy, 0); SiemUi(() => { if (_activeTab == SiemTab) SiemRefresh(); }); }
                });
            }
        }

        /// <summary>Aktuella allvarliga filändringar till Översikt och Högrisk.</summary>
        private List<RuleAlert> SiemActiveFim()
        {
            var suite = _siem;
            return suite == null ? new List<RuleAlert>() : FimBridge.Active(suite.Fim.GetEvents(), DateTime.UtcNow);
        }

        private void SiemAfterCycle(SiemCycleResult r)
        {
            if (r == null || r.Skipped) return;
            try { _threatLogger.LogSiemAlerts(r.Alerts, _audit); }
            catch (Exception ex) { _threatLogger.LogErrorOnce(_audit, "SIEM-hotloggning", ex.Message); }
            LogScanErrors("SIEM", r.Errors.Take(20).ToList());

            List<RuleAlert> notify;
            lock (_siemNotifyQueue) { notify = _siemNotifyQueue.ToList(); _siemNotifyQueue.Clear(); }
            var kev = r.NewVulnerabilities.Where(v => v.Kev).ToList();
            SiemUi(() =>
            {
                SiemNotify(notify, kev);
            });
        }

        private void SiemNotify(List<RuleAlert> alerts, List<VulnFinding> kev)
        {
            var ev = alerts.Select(a => new ThreatEvent { Key = a.Id, Action = FimBridge.IsFim(a) ? "THREAT_FIM" : "THREAT_SIEM", Target = a.Description, Details = a.Details, HighRisk = a.Level >= 10, Uncertain = true }).ToList();
            ev.AddRange(kev.Select(v => new ThreatEvent { Key = v.Cve, Action = "THREAT_SIEM", Target = "Actively exploited vulnerability " + v.Cve + " i " + v.InstalledName, HighRisk = true, Uncertain = true }));
            var list = ThreatLogger.SelectForToast(ev, _policy.Settings).OrderByDescending(e => e.HighRisk).ToList();
            if (list.Count == 0) return;
            bool high = list.Any(e => e.HighRisk);
            var lines = list.Take(3).Select(e => SiemUtil.Cut(e.Target, 70)).ToList();
            if (list.Count > 3) lines.Add("… and " + (list.Count - 3) + " more.");
            ShowBalloon(6000, "HashaGO SIEM: " + list.Count + (list.Count == 1 ? " new alert" : " new alerts"), string.Join("\n", lines), high ? ToolTipIcon.Warning : ToolTipIcon.Info);
        }

        private bool SiemUi(Action a)
        {
            try
            {
                if (_siemStopping || _exiting || IsDisposed || !IsHandleCreated) return false;
                BeginInvoke((Action)(() =>
                {
                    if (_exiting) return;
                    try { a(); }
                    catch (Exception ex) { _threatLogger.LogErrorOnce(_audit, "SIEM interface", ex.Message); }
                }));
                return true;
            }
            catch { return false; }
        }

        /// <summary>Körs på bakgrundstråd. Väntar högst två minuter; UI-tråden väntar aldrig på en cykel.</summary>
        private readonly object _siemLockdownLock = new object();

        private bool SiemSetLockdown(bool activate, string reason)
        {
            lock (_siemLockdownLock) return SiemSetLockdownCore(activate, reason);
        }

        private bool SiemSetLockdownCore(bool activate, string reason)
        {
            if (!activate)
            {
                if (!_policy.TotalLockdownActive) return true;
                // En automatisk upplåsning får inte kringgå Admin-PIN.
                if (!_siemRevertAuthorized && AdminGate.RequiresAuth(_policy.Settings, AdminGate.UnlockLockdown)) return false;
            }
            if (IsHandleCreated && !InvokeRequired) return false;
            var done = new TaskCompletionSource<bool>();
            int state = 0; // 0 väntar, 1 startad, 2 övergiven
            _siemLockWaiter = done;
            if (!SiemUi(async () =>
            {
                bool ok = false;
                try
                {
                    if (Interlocked.CompareExchange(ref state, 1, 0) != 0) return;
                    if (_lockdownBusy) return;
                    if (activate && _policy.TotalLockdownActive) return;
                    await ToggleTotalLockdownAsync(activate, true, string.IsNullOrEmpty(reason) ? "SIEM" : reason, true);
                }
                catch (Exception ex) { _threatLogger.LogErrorOnce(_audit, "SIEM Lockdown", ex.Message); }
                finally { done.TrySetResult(ok); }
            })) return false;
            if (!done.Task.Wait(TimeSpan.FromMinutes(2)))
            {
                if (Interlocked.CompareExchange(ref state, 2, 0) == 0) return false;
                return _policy.TotalLockdownActive == activate;
            }
            return done.Task.Result;
        }

        private volatile TaskCompletionSource<bool> _siemLockWaiter;

        /// <summary>Anropas av ToggleTotalLockdownAsync när låsningen har ändrats.</summary>
        private void SiemLockdownChanged(bool activate, bool fromSiem)
        {
            var w = _siemLockWaiter;
            if (fromSiem && w != null) w.TrySetResult(_policy.TotalLockdownActive == activate);
            var suite = _siem;
            if (!activate && !fromSiem && suite != null)
                Task.Run(() => { try { suite.Response.MarkLockdownEnded(); } catch { } });
        }

        private void SiemShutdown()
        {
            lock (_siemLock)
            {
                _siemStopping = true;
                var w = _siemLockWaiter;
                if (w != null) w.TrySetResult(false);
                var suite = _siem;
                _siem = null;
                if (suite != null) { try { suite.Dispose(); } catch { } }
            }
        }

        // ================= Hjälpare för gränssnittet =================

        private static string SiemTime(string iso)
        {
            var t = SiemUtil.ParseIso(iso);
            return t == DateTime.MinValue ? "" : DateTime.SpecifyKind(t, DateTimeKind.Utc).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
        }

        private static string SiemJoin(IEnumerable<string> l) { return l == null ? "" : string.Join(", ", l.ToArray()); }

        private static string SiemMap(ComplianceMapping m, string sep)
        {
            if (m == null) return "";
            return string.Join(sep, m.All().Where(kv => kv.Value != null && kv.Value.Count > 0).Select(kv => kv.Key + ": " + SiemJoin(kv.Value)).ToArray());
        }

        private static Color? SiemLevelColor(int level)
        {
            if (level >= 12) return SiemRed;
            if (level >= 10) return SiemOrange;
            if (level >= 7) return SiemYellow;
            return null;
        }

        private static string SiemLevelText(int level) { return level + " (" + SiemUtil.Severity(level) + ")"; }

        private static DataGridView SiemGrid(params string[] cols)
        {
            var g = CreateRetroGrid();
            for (int i = 0; i < cols.Length; i++)
            {
                var parts = cols[i].Split('|');
                int idx = g.Columns.Add("c" + i, parts[0]);
                if (parts.Length > 1) g.Columns[idx].FillWeight = float.Parse(parts[1], CultureInfo.InvariantCulture);
            }
            return g;
        }

        private static SiemRow Row(string key, object tag, Color? back, params object[] cells)
        {
            return new SiemRow { Key = key ?? "", Tag = tag, Back = back, Cells = cells };
        }

        private void SiemFill(DataGridView g, List<SiemRow> rows, int max = SiemMaxRows)
        {
            if (rows.Count > max) rows = rows.Take(max).ToList();
            var sb = new StringBuilder();
            foreach (var r in rows) { sb.Append(r.Key).Append('\u0001').Append(r.Back.HasValue ? r.Back.Value.ToArgb() : 0); foreach (var c in r.Cells) sb.Append('\u0001').Append(c); sb.Append('\n'); }
            string sig = sb.ToString(), old;
            if (_siemGridSig.TryGetValue(g, out old) && old == sig)
            {
                var map = new Dictionary<string, SiemRow>();
                foreach (var r in rows) map[r.Key] = r;
                foreach (DataGridViewRow gr in g.Rows) { var cur = gr.Tag as SiemRow; SiemRow n; if (cur != null && map.TryGetValue(cur.Key, out n)) gr.Tag = n; }
                return;
            }
            _siemGridSig[g] = sig;
            var sel = g.SelectedRows.Count > 0 ? g.SelectedRows[0].Tag as SiemRow : null;
            int first = -1;
            try { first = g.FirstDisplayedScrollingRowIndex; } catch { }
            var sorted = g.SortedColumn;
            var dir = g.SortOrder;
            g.SuspendLayout();
            g.Rows.Clear();
            foreach (var r in rows)
            {
                int i = g.Rows.Add(r.Cells.Select(c => c ?? "").ToArray());
                var gr = g.Rows[i];
                gr.Tag = r;
                if (r.Back.HasValue) gr.DefaultCellStyle.BackColor = r.Back.Value;
                if (r.Fore.HasValue) gr.DefaultCellStyle.ForeColor = r.Fore.Value;
            }
            if (sorted != null && dir != SortOrder.None) g.Sort(sorted, dir == SortOrder.Ascending ? System.ComponentModel.ListSortDirection.Ascending : System.ComponentModel.ListSortDirection.Descending);
            if (sel != null)
                foreach (DataGridViewRow gr in g.Rows)
                {
                    var cur = gr.Tag as SiemRow;
                    if (cur != null && cur.Key == sel.Key) { try { g.CurrentCell = gr.Cells[0]; gr.Selected = true; } catch { } break; }
                }
            try { if (first > 0 && first < g.Rows.Count) g.FirstDisplayedScrollingRowIndex = first; } catch { }
            g.ResumeLayout();
        }

        private static T SiemSel<T>(DataGridView g) where T : class
        {
            if (g.SelectedRows.Count == 0) return null;
            var r = g.SelectedRows[0].Tag as SiemRow;
            return r == null ? null : r.Tag as T;
        }

        private static TabPage SiemPage(TabControl t, string title)
        {
            var p = new TabPage(title.Replace("&", "&&")) { BackColor = RetroColors.Bg, Padding = new Padding(6) };
            t.TabPages.Add(p);
            return p;
        }

        private static FlowLayoutPanel SiemBar()
        {
            return new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true, BackColor = RetroColors.Bg, Padding = new Padding(0, 0, 0, 4) };
        }

        private static RetroButton SiemBtn(Control parent, string text, Action click)
        {
            var b = new RetroButton { Text = text, Font = SiemFont, Height = 28, Margin = new Padding(0, 2, 6, 2) };
            b.Width = TextRenderer.MeasureText(text, SiemFont).Width + 28;
            b.Click += (s, e) =>
            {
                try { click(); }
                catch (Exception ex) { SiemMsg(ex.Message, true); }
            };
            parent.Controls.Add(b);
            return b;
        }

        private static Label SiemLbl(Control parent, string text)
        {
            var l = new Label { Text = text, AutoSize = true, UseMnemonic = false, Margin = new Padding(0, 8, 6, 0), Font = SiemFont };
            parent.Controls.Add(l);
            return l;
        }

        private static CheckBox SiemChk(Control parent, string text)
        {
            var c = new CheckBox { Text = text, AutoSize = true, UseMnemonic = false, Margin = new Padding(4, 7, 10, 0), Font = SiemFont };
            parent.Controls.Add(c);
            return c;
        }

        private static Label SiemHeader(string text)
        {
            return new Label { Text = text, Dock = DockStyle.Top, Height = 24, UseMnemonic = false, Font = SiemBold, TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };
        }

        private static TextBox SiemInfo(int height)
        {
            return new TextBox { Dock = DockStyle.Bottom, Height = height, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Color.White, Font = SiemFont };
        }

        private static void SiemMsg(string text, bool error)
        {
            MessageBox.Show(text, "SIEM & Compliance", MessageBoxButtons.OK, error ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }

        private static bool SiemAsk(string text)
        {
            return MessageBox.Show(text, "SIEM & Compliance", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        /// <summary>Lägger fill-kontrollen först och sedan kantkontrollerna inifrån och ut.</summary>
        private static void SiemStack(Control host, Control fill, params Control[] innerToOuter)
        {
            host.Controls.Add(fill);
            foreach (var c in innerToOuter) host.Controls.Add(c);
        }

        private static Control SiemSplit(Control top, Control bottom, int bottomHeight)
        {
            var p = new Panel { Dock = DockStyle.Fill, BackColor = RetroColors.Bg };
            bottom.Dock = DockStyle.Bottom; bottom.Height = bottomHeight;
            SiemStack(p, top, new Panel { Dock = DockStyle.Bottom, Height = 6 }, bottom);
            return p;
        }

        private static Control SiemSection(string title, Control fill, Control bar)
        {
            var p = new Panel { BackColor = RetroColors.Bg };
            if (bar != null) SiemStack(p, fill, bar, SiemHeader(title)); else SiemStack(p, fill, SiemHeader(title));
            return p;
        }

        private void SiemGo(int view)
        {
            _siemTabs.SelectedIndex = view;
            SiemRender();
        }

        // ================= Sidan =================

        private Control BuildSiemPage()
        {
            _siemTabs = new TabControl { Dock = DockStyle.Fill, Font = SiemFont, Multiline = true };

            // --- Översikt
            var p = SiemPage(_siemTabs, "Overview");
            var cards = new TableLayoutPanel { Dock = DockStyle.Top, Height = 160, ColumnCount = 4, RowCount = 2, BackColor = RetroColors.Bg };
            for (int i = 0; i < 4; i++) cards.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25f));
            for (int i = 0; i < 2; i++) cards.RowStyles.Add(new RowStyle(SizeType.Percent, 50f));
            _scAlerts = SiemCard(cards, "Total alerts", "Show all events", () => { _siemMinLevel.Value = 0; SiemGo(VAlerts); });
            _scHigh = SiemCard(cards, "Severe alerts (10+)", "Show alerts at level 10 and above", () => { _siemMinLevel.Value = 10; SiemGo(VAlerts); });
            _scCrit = SiemCard(cards, "Critical Alerts (12+)", "Show alerts at level 12 and up", () => { _siemMinLevel.Value = 12; SiemGo(VAlerts); });
            _scFim = SiemCard(cards, "File changes", "View changes in watched files", () => SiemGo(VFim));
            _scSca = SiemCard(cards, "Configuration score", "View the configuration assessment", () => SiemGo(VSca));
            _scVuln = SiemCard(cards, "Vulnerabilities", "View vulnerable programs. Red means that at least one vulnerability is actively exploited (CISA KEV).", () => { _siemKevOnly.Checked = false; _siemVulnTabs.SelectedIndex = 0; SiemGo(VVuln); });
            _scInv = SiemCard(cards, "Inventory changes", "View changes in inventory", () => { _siemVulnTabs.SelectedIndex = 1; SiemGo(VVuln); });
            _scResp = SiemCard(cards, "Active countermeasures", "Show countermeasures. In dry run, the number of actions that would have been performed is shown.", () => SiemGo(VResp));
            _siemCrt = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.FixedSingle, BackColor = RetroColors.CrtBg, ForeColor = RetroColors.CrtGreen, Font = SiemMono, Text = "Starting the SIEM modules..." };
            _sgLevels = SiemGrid("Level", "Severity", "Number of alerts");
            _sgLevels.Dock = DockStyle.Right; _sgLevels.Width = 300;
            _sgLevels.CellDoubleClick += (s, e) => { var lv = SiemSel<string>(_sgLevels); if (lv != null) { _siemMinLevel.Value = int.Parse(lv); SiemGo(VAlerts); } };
            var bar = SiemBar();
            SiemBtn(bar, "Run SIEM check now", SiemRunNow);
            SiemBtn(bar, "Show actively exploited (KEV)", () => { _siemKevOnly.Checked = true; _siemVulnTabs.SelectedIndex = 0; SiemGo(VVuln); });
            SiemStack(p, _siemCrt, new Panel { Dock = DockStyle.Right, Width = 6 }, _sgLevels, bar, cards);

            // --- Händelser
            p = SiemPage(_siemTabs, "Events (Log Rules)");
            bar = SiemBar();
            SiemLbl(bar, "Min level:");
            _siemMinLevel = new NumericUpDown { Minimum = 0, Maximum = 15, Width = 55, Margin = new Padding(0, 5, 10, 0) };
            _siemMinLevel.ValueChanged += (s, e) => SiemRender();
            bar.Controls.Add(_siemMinLevel);
            _slAlerts = SiemLbl(bar, "");
            _sgAlerts = SiemGrid("Level|40", "Time|110", "Rule|65", "Description|260", "MITRE|80", "Count|40");
            _siemAlertInfo = SiemInfo(90);
            _sgAlerts.SelectionChanged += (s, e) =>
            {
                var a = SiemSel<RuleAlert>(_sgAlerts);
                _siemAlertInfo.Text = a == null ? "" : string.Join("\r\n", new[] {
                    a.RuleId + " · level " + SiemLevelText(a.Level) + " · " + a.Description,
                    "Channel: " + a.Channel + " · Event ID: " + a.EventId + " · Computer: " + a.Computer + " · User: " + a.User + " · IP: " + a.SourceIp,
                    "Process: " + a.ProcessName + (a.Pid > 0 ? " (PID " + a.Pid + ")" : "") + " " + a.ProcessPath + (string.IsNullOrEmpty(a.FilePath) ? "" : " · File: " + a.FilePath),
                    a.Details });
            };
            SiemStack(p, _sgAlerts, _siemAlertInfo, bar);

            // --- Filintegritet
            p = SiemPage(_siemTabs, "File integrity");
            bar = SiemBar();
            SiemBtn(bar, "Scan now", () => SiemAction("File scanning", s => { var ev = s.ScanFimNow(); if (s.HasPendingFim) SiemKick(false, false); return ev.Count + " new file changes."; }));
            SiemBtn(bar, "Reset baseline", () =>
            {
                if (!SiemReady() || !SiemAsk("Create a new baseline from the files' current contents?\nChanges not yet detected will not be reported.")) return;
                if (!RequireAdminAuthIfEnabled("Reset file integrity baseline", AdminGate.SiemFimBaseline)) return;
                SiemAction("New baseline", s => { lock (_siemCfgLock) return "New baseline with " + s.Fim.RebuildBaseline() + " files."; });
            });
            SiemBtn(bar, "Clear the list", () =>
            {
                if (!SiemReady() || !RequireAdminAuthIfEnabled("Clear the list of file changes", AdminGate.SiemFimBaseline)) return;
                SiemAction("Clear", s => { s.Fim.ClearEvents(); SiemUtil.Log(_audit, "fim", "FIM_EVENTS_CLEARED", "", "The list of file changes was cleared"); return null; });
            });
            _slFim = SiemLbl(bar, "");
            _sgFim = SiemGrid("Level|40", "Time|110", "Change|70", "Category|100", "Path|260", "Changed|100");
            _siemFimInfo = SiemInfo(56);
            _sgFim.SelectionChanged += (s, e) =>
            {
                var f = SiemSel<FimEvent>(_sgFim);
                _siemFimInfo.Text = f == null ? "" : f.Path + " · MITRE " + f.Mitre + "\r\nBefore: " + f.BeforeSha256 + " (" + f.BeforeSize + " bytes) " + f.BeforeOwner + "\r\nAfter: " + f.AfterSha256 + " (" + f.AfterSize + " bytes) " + f.AfterOwner;
            };
            var fimTop = new Panel { Dock = DockStyle.Fill };
            SiemStack(fimTop, _sgFim, _siemFimInfo);
            var pbar = SiemBar();
            SiemBtn(pbar, "Add folder…", SiemAddFolder);
            SiemBtn(pbar, "Remove selected folder", SiemRemoveFolder);
            _sgPaths = SiemGrid("Type|60", "Category|110", "Path|300", "Subfolders|60", "Level|40");
            SiemStack(p, SiemSplit(fimTop, SiemSection("Watched paths", _sgPaths, pbar), 200), bar);

            // --- Konfigurationsgranskning
            p = SiemPage(_siemTabs, "Configuration assessment");
            _slSca = SiemHeader("The configuration has not been assessed yet.");
            bar = SiemBar();
            SiemLbl(bar, "Show:");
            _siemScaFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 140, Margin = new Padding(0, 4, 10, 0) };
            _siemScaFilter.Items.AddRange(new object[] { "All", "Failed", "Passed", "Not applicable" });
            _siemScaFilter.SelectedIndex = 0;
            _siemScaFilter.SelectedIndexChanged += (s, e) => SiemRender();
            bar.Controls.Add(_siemScaFilter);
            SiemBtn(bar, "Reassess", SiemRunNow);
            _sgSca = SiemGrid("Result|70", "ID|60", "Category|90", "Check|220", "Framework|200");
            _siemScaInfo = SiemInfo(150);
            _sgSca.SelectionChanged += (s, e) =>
            {
                var c = SiemSel<ScaCheck>(_sgSca);
                _siemScaInfo.Text = c == null ? "" : string.Join("\r\n", new[] {
                    c.Id + " · " + c.Title + " — " + c.ResultText, "Evidence: " + c.Evidence, "Rationale: " + c.Rationale,
                    "Remediation: " + c.Remediation, "MITRE: " + c.Mitre, SiemMap(c.Compliance, "\r\n") });
            };
            SiemStack(p, _sgSca, _siemScaInfo, bar, _slSca);

            // --- Sårbarheter & Inventering
            p = SiemPage(_siemTabs, "Vulnerabilities & Inventory");
            _slVuln = SiemHeader("");
            bar = SiemBar();
            SiemBtn(bar, "Import CISA KEV file…", SiemImportKev);
            SiemBtn(bar, "Rescan inventory", SiemRunNow);
            _siemKevOnly = SiemChk(bar, "Only actively exploited (KEV)");
            _siemKevOnly.CheckedChanged += (s, e) => SiemRender();
            _siemVulnTabs = new TabControl { Dock = DockStyle.Fill };
            var sub = SiemPage(_siemVulnTabs, "Vulnerabilities");
            _sgVuln = SiemGrid("CVE|100", "CVSS|45", "KEV|45", "Program|160", "Installed|80", "Fixed in|80", "Description|200");
            _siemVulnInfo = SiemInfo(70);
            _sgVuln.SelectionChanged += (s, e) =>
            {
                var v = SiemSel<VulnFinding>(_sgVuln);
                _siemVulnInfo.Text = v == null ? "" : v.Cve + " · " + v.Severity + " · " + v.Title + "\r\nRemediation: " + v.Remediation + "\r\nLocation: " + v.Location + " · MITRE " + v.Mitre;
            };
            SiemStack(sub, _sgVuln, _siemVulnInfo);
            sub = SiemPage(_siemVulnTabs, "Inventory changes");
            _sgInv = SiemGrid("Level|40", "Time|110", "Event|160", "Target|140", "Details|200", "MITRE|70");
            sub.Controls.Add(_sgInv);
            sub = SiemPage(_siemVulnTabs, "Installed programs");
            _sgProgs = SiemGrid("Program|220", "Version|90", "Publisher|140", "Type|60", "Installed|80");
            sub.Controls.Add(_sgProgs);
            SiemStack(p, _siemVulnTabs, bar, _slVuln);

            // --- Motåtgärder
            p = SiemPage(_siemTabs, "Countermeasures");
            _slResp = SiemHeader("");
            bar = SiemBar();
            _siemRespOn = SiemChk(bar, "Countermeasures on");
            _siemDryRun = SiemChk(bar, "Dry run (logs only)");
            _siemAllowKill = SiemChk(bar, "Allow termination of processes");
            _siemDryRun.Checked = true;
            foreach (var c in new[] { _siemRespOn, _siemDryRun, _siemAllowKill }) c.AutoCheck = false;
            _siemRespOn.Click += (s, e) => SiemToggleResponse(0);
            _siemDryRun.Click += (s, e) => SiemToggleResponse(1);
            _siemAllowKill.Click += (s, e) => SiemToggleResponse(2);
            SiemBtn(bar, "Revert selected action", () => SiemRevert(false));
            SiemBtn(bar, "Revert all", () => SiemRevert(true));
            _sgResp = SiemGrid("Status|70", "Time|105", "Action|110", "Target|150", "Rule|60", "Expires|105", "Message|160");
            var bbar = SiemBar();
            SiemBtn(bbar, "Toggle selected rule", SiemToggleBinding);
            _sgBind = SiemGrid("On|40", "Rule|180", "Min level|60", "Action|130", "Reverts after|90");
            SiemStack(p, SiemSplit(_sgResp, SiemSection("Rules for automatic actions", _sgBind, bbar), 200), bar, _slResp);

            // --- Efterlevnad & MITRE
            p = SiemPage(_siemTabs, "Compliance & MITRE");
            _slComp = SiemHeader("");
            bar = SiemBar();
            SiemBtn(bar, "Export report (HTML/CSV)…", SiemExport);
            _siemCompTabs = new TabControl { Dock = DockStyle.Fill };
            _sgTactics = SiemGrid("Framework|100", "Tactic ID|70", "Tactic|220", "Count|50", "Max level|60");
            _sgTech = SiemGrid("Framework|90", "Technique ID|70", "Technique|200", "Tactic|160", "Count|45", "Max level|60");
            _sgFw = SiemGrid("Framework|140", "Findings|60", "Severe|60", "Affected requirements|70", "Passed|60", "Failed|60", "Score %|60");
            _sgCtrl = SiemGrid("Framework|100", "Requirement|70", "Description|220", "Findings|45", "Max level|60", "Status|90");
            _sgFind = SiemGrid("Level|40", "Source|90", "Finding|200", "Target|140", "MITRE|90");
            SiemPage(_siemCompTabs, "Tactics").Controls.Add(_sgTactics);
            SiemPage(_siemCompTabs, "Techniques").Controls.Add(_sgTech);
            SiemPage(_siemCompTabs, "Framework").Controls.Add(_sgFw);
            SiemPage(_siemCompTabs, "Requirements").Controls.Add(_sgCtrl);
            SiemPage(_siemCompTabs, "Findings").Controls.Add(_sgFind);
            var disc = new Label { Dock = DockStyle.Bottom, Height = 22, Text = new ComplianceReport().Disclaimer, ForeColor = RetroColors.TextMuted, TextAlign = ContentAlignment.MiddleLeft };
            SiemStack(p, _siemCompTabs, disc, bar, _slComp);

            // --- Inställningar
            p = SiemPage(_siemTabs, "Settings");
            var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Padding = new Padding(8) };
            _siemCfgLog = SiemChk(flow, "Log rules for the Windows Event Log");
            _siemCfgFim = SiemChk(flow, "File integrity monitoring");
            _siemCfgRt = SiemChk(flow, "Monitor files in real time");
            _siemCfgSca = SiemChk(flow, "Configuration assessment");
            _siemCfgInv = SiemChk(flow, "Inventory");
            _siemCfgVuln = SiemChk(flow, "Vulnerability scanning");
            SiemLbl(flow, "Minimum level for alerts to be saved (0-15):");
            _siemCfgMin = new NumericUpDown { Minimum = 0, Maximum = 15, Width = 80 };
            flow.Controls.Add(_siemCfgMin);
            SiemLbl(flow, "Minutes between scheduled file scans:");
            _siemCfgInterval = new NumericUpDown { Minimum = 1, Maximum = 1440, Width = 80, Value = 60 };
            flow.Controls.Add(_siemCfgInterval);
            var sbar = new FlowLayoutPanel { AutoSize = true, Margin = new Padding(0, 12, 0, 0) };
            SiemBtn(sbar, "Save settings", SiemSaveSettings);
            SiemBtn(sbar, "Undo changes", SiemLoadSettings);
            SiemBtn(sbar, "Ignore list...", SiemEditIgnore);
            SiemBtn(sbar, "Countermeasure allowlist...", SiemEditAllow);
            flow.Controls.Add(sbar);
            SiemLbl(flow, "Changes require Admin PIN if enabled.");
            p.Controls.Add(flow);

            _siemTabs.SelectedIndexChanged += (s, e) => { if (_siemTabs.SelectedIndex == VComp) SiemRefresh(); SiemRender(); };
            return _siemTabs;
        }

        private static MetricCard SiemCard(Control host, string title, string tip, Action click)
        {
            var c = new MetricCard(title) { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 6) };
            c.SetText("–");
            c.MakeClickable(tip);
            c.CardClicked += (s, e) => click();
            host.Controls.Add(c);
            return c;
        }

        // ================= Uppdatering =================

        private async void SiemRefresh()
        {
            var suite = _siem;
            if (_siemTabs == null || _exiting) return;
            if (suite == null) { if (_siemInitError != null) _siemCrt.Text = "The SIEM modules could not be started: " + _siemInitError; return; }
            if (!_siemSettingsLoaded) SiemLoadSettings();
            if (_siemRefreshing) { _siemRefreshAgain = true; return; }
            _siemRefreshing = true;
            try
            {
                do
                {
                    _siemRefreshAgain = false;
                    bool comp = _siemTabs.SelectedIndex == VComp;
                    var prev = _siemSnap;
                    var snap = await Task.Run(() =>
                    {
                        var n = new SiemSnapshot();
                        n.Sum = suite.GetSummary();
                        n.Alerts = suite.GetAlerts();
                        n.Fim = suite.Fim.GetEvents();
                        n.Paths = suite.Fim.Config.Paths.ToList();
                        n.FimErrors = (suite.Fim.LastErrors ?? new List<string>()).ToList();
                        lock (_siemCfgLock) n.UserFolders = (suite.Config.FimUserFolders ?? new List<string>()).ToList();
                        n.Sca = suite.GetScaReport();
                        n.Vulns = suite.GetVulnerabilities();
                        n.Inv = suite.GetInventoryEvents();
                        n.Inventory = suite.Inventory.Current;
                        n.Responses = suite.Response.GetHistory();
                        var rc = suite.Response.Config;
                        n.Bindings = rc.Bindings.Where(b => b != null).ToList();
                        n.DryRun = rc.DryRun; n.RespEnabled = rc.Enabled; n.AllowKill = rc.AllowKill;
                        n.KevCount = suite.Vulnerabilities.KevCount; n.FeedCount = suite.Vulnerabilities.EntryCount;
                        n.KevVersion = suite.Vulnerabilities.KevVersion; n.FeedVersion = suite.Vulnerabilities.FeedVersion;
                        try { n.Channels = string.Join("\r\n", suite.Rules.ChannelStatus.ToList().Select(kv => "  " + kv.Key + ": " + kv.Value).ToArray()); }
                        catch (InvalidOperationException) { n.Channels = prev == null ? "" : prev.Channels; }
                        n.Comp = comp ? suite.GetComplianceReport() : (prev == null ? null : prev.Comp);
                        return n;
                    });
                    if (_exiting) return;
                    _siemSnap = snap;
                    SiemRender();
                } while (_siemRefreshAgain);
            }
            catch (Exception ex) { _threatLogger.LogErrorOnce(_audit, "SIEM interface", ex.Message); }
            finally { _siemRefreshing = false; }
        }

        private void SiemRender()
        {
            var n = _siemSnap;
            if (n == null || _exiting) return;
            var s = n.Sum;
            switch (_siemTabs.SelectedIndex)
            {
                case VOverview:
                    _scAlerts.SetValue(s.Alerts);
                    _scHigh.SetValue(s.HighAlerts, s.HighAlerts > 0 ? (Color?)RetroColors.LockdownRed : null);
                    _scCrit.SetValue(s.CriticalAlerts, s.CriticalAlerts > 0 ? (Color?)RetroColors.LockdownRed : null);
                    _scFim.SetValue(s.FimEvents);
                    _scSca.SetText(n.Sca == null ? "–" : s.ScaScorePercent + " %", n.Sca != null && s.ScaScorePercent < 50 ? (Color?)RetroColors.LockdownRed : null);
                    _scVuln.SetText(s.KevVulnerabilities > 0 ? s.Vulnerabilities + " (" + s.KevVulnerabilities + " KEV)" : s.Vulnerabilities.ToString(), s.KevVulnerabilities > 0 ? (Color?)RetroColors.LockdownRed : null);
                    _scInv.SetValue(n.Inv.Count);
                    _scResp.SetText(s.DryRunResponses > 0 ? s.ActiveResponses + " (" + s.DryRunResponses + " test)" : s.ActiveResponses.ToString());
                    var sb = new StringBuilder();
                    sb.AppendLine("HASHAGO SIEM · " + Environment.MachineName);
                    sb.AppendLine(s.Text).AppendLine();
                    sb.AppendLine("Alerts:           " + s.Alerts + " (highest level " + s.HighestAlertLevel + ")");
                    sb.AppendLine("File integrity:   " + s.FimFiles + " watched files, " + s.FimEvents + " changes");
                    sb.AppendLine("Configuration:    " + (n.Sca == null ? "not assessed" : s.ScaPassed + " passed, " + s.ScaFailed + " failed, " + s.ScaNotApplicable + " not applicable"));
                    sb.AppendLine("Inventory:        " + s.Programs + " program, " + s.Services + " services, " + s.ListeningPorts + " ports, " + s.Users + " accounts");
                    sb.AppendLine("Vulnerabilities:  " + s.Vulnerabilities + " (" + s.CriticalVulnerabilities + " critical, " + s.KevVulnerabilities + " actively exploited)");
                    sb.AppendLine("Countermeasures:  " + s.ActiveResponses + " active · " + s.DryRunResponses + " in dry run · " + (!n.RespEnabled ? "disabled" : s.ResponseDryRun ? "dry run" : "LIVE MODE"));
                    sb.AppendLine("Last check:       " + (_siemFastBusy != 0 ? "in progress" : SiemTime(s.LastFastCycleUtc)) + " · full: " + (_siemSlowBusy != 0 ? "in progress" : SiemTime(s.LastSlowCycleUtc)));
                    if (!string.IsNullOrEmpty(s.LastError)) sb.AppendLine("Last error:       " + s.LastError);
                    if (n.Channels.Length > 0) sb.AppendLine().AppendLine("Log channels:").AppendLine(n.Channels);
                    string txt = sb.ToString();
                    if (_siemCrt.Text != txt) _siemCrt.Text = txt;
                    SiemFill(_sgLevels, n.Alerts.GroupBy(a => a.Level).OrderByDescending(g => g.Key)
                        .Select(g => Row(g.Key.ToString(), g.Key.ToString(), SiemLevelColor(g.Key), g.Key, SiemUtil.Severity(g.Key), g.Count())).ToList());
                    break;

                case VAlerts:
                    int min = (int)_siemMinLevel.Value;
                    var al = Enumerable.Reverse(n.Alerts).Where(a => a.Level >= min).ToList();
                    _slAlerts.Text = al.Count + " of " + n.Alerts.Count + " alerts" + (al.Count > SiemMaxRows ? " (showing the " + SiemMaxRows + " latest)" : "");
                    SiemFill(_sgAlerts, al.Take(SiemMaxRows).Select(a => Row(a.Id, a, SiemLevelColor(a.Level), a.Level, SiemTime(a.TimeUtc), a.RuleId, a.Description, SiemJoin(a.Mitre), a.Count)).ToList());
                    break;

                case VFim:
                    _slFim.Text = s.FimFiles + " files in the baseline · " + n.Fim.Count + " changes" + (n.FimErrors.Count > 0 ? " · " + n.FimErrors.Count + " errors: " + SiemUtil.Cut(n.FimErrors[0], 80) : "");
                    SiemFill(_sgFim, Enumerable.Reverse(n.Fim).Take(SiemMaxRows).Select(f => Row(f.Id, f, SiemLevelColor(f.Level), f.Level, SiemTime(f.TimeUtc), f.ChangeText, f.Category, f.Path, SiemJoin(f.ChangedFields))).ToList());
                    SiemFill(_sgPaths, n.Paths.OrderBy(x => x.Category == "Custom folder" ? 0 : 1).Select(x => Row(x.Category + "|" + x.Path, x, null, x.Category == "Custom folder" ? "Custom" : "Built-in", x.Category, x.Path, x.Recursive ? "Yes" : "No", x.Level)).ToList());
                    break;

                case VSca:
                    if (n.Sca == null) { _slSca.Text = _siemSlowBusy != 0 ? "Assessment in progress..." : "The configuration has not been assessed yet."; break; }
                    _slSca.Text = "Score " + n.Sca.ScorePercent + " % · " + n.Sca.Passed + " passed · " + n.Sca.Failed + " failed · " + n.Sca.NotApplicable + " not applicable · " + SiemTime(n.Sca.TimeUtc);
                    int flt = _siemScaFilter.SelectedIndex;
                    SiemFill(_sgSca, n.Sca.Checks.Where(c => flt <= 0 || (flt == 1 && c.Result == ScaResult.Fail) || (flt == 2 && c.Result == ScaResult.Pass) || (flt == 3 && c.Result == ScaResult.NotApplicable))
                        .OrderBy(c => c.Result == ScaResult.Fail ? 0 : c.Result == ScaResult.Pass ? 1 : 2)
                        .Select(c => Row(c.Id, c, c.Result == ScaResult.Fail ? (Color?)SiemRed : c.Result == ScaResult.Pass ? (Color?)SiemGreen : null, c.ResultText, c.Id, c.Category, c.Title, SiemMap(c.Compliance, " · "))).ToList());
                    break;

                case VVuln:
                    _slVuln.Text = s.Vulnerabilities + " vulnerabilities, " + s.KevVulnerabilities + " actively exploited · feed " + n.FeedVersion + " (" + n.FeedCount + " entries) · KEV catalog: " + (n.KevCount > 0 ? n.KevVersion + " (" + n.KevCount + ")" : "not imported");
                    SiemFill(_sgVuln, n.Vulns.Where(v => !_siemKevOnly.Checked || v.Kev).OrderByDescending(v => v.Kev).ThenByDescending(v => v.Cvss).Select(v =>
                    {
                        var r = Row(v.Cve + "|" + v.InstalledName + "|" + v.InstalledVersion + "|" + v.Location, v, v.Kev ? (Color?)SiemRed : v.Cvss >= 9 ? (Color?)SiemOrange : null,
                            v.Cve, v.Cvss, v.Kev ? "YES" : "No", v.InstalledName, v.InstalledVersion, v.FixedVersion, v.Title);
                        if (v.Kev) r.Fore = RetroColors.LockdownBanner;
                        return r;
                    }).ToList());
                    SiemFill(_sgInv, Enumerable.Reverse(n.Inv).Take(SiemMaxRows).Select(i => Row(i.Id, i, SiemLevelColor(i.Level), i.Level, SiemTime(i.TimeUtc), i.Title, i.Target, i.Details, i.Mitre)).ToList());
                    if (n.Inventory != null && n.Inventory.Programs != null)
                    {
                        var progs = n.Inventory.Programs.OrderBy(x => x.Name).Select(x => Row(x.Name + "|" + x.Version + "|" + x.Location, x, null, x.Name, x.Version, x.Vendor, x.Kind, x.InstallDate)).ToList();
                        SiemFill(_sgProgs, progs, 1500);
                    }
                    break;

                case VResp:
                    _siemRespOn.Checked = n.RespEnabled; _siemDryRun.Checked = n.DryRun; _siemAllowKill.Checked = n.AllowKill;
                    _slResp.Text = s.ActiveResponses + " active actions · " + s.DryRunResponses + " in dry run · " + (!n.RespEnabled ? "Countermeasures are disabled" : n.DryRun ? "Dry run: nothing changes on the computer" : "LIVE MODE: actions are performed automatically");
                    _slResp.ForeColor = n.RespEnabled && !n.DryRun ? RetroColors.LockdownRed : RetroColors.TextDark;
                    SiemFill(_sgResp, Enumerable.Reverse(n.Responses).OrderBy(r => r.IsActive ? 0 : 1).Take(SiemMaxRows)
                        .Select(r => Row(r.Id, r, r.IsActive ? (Color?)SiemOrange : r.Status == ResponseStatus.Failed ? (Color?)SiemRed : null, r.StatusText, SiemTime(r.TimeUtc), r.ActionText, r.Target, r.RuleId, SiemTime(r.ExpiresUtc), r.Message)).ToList());
                    SiemFill(_sgBind, n.Bindings.Select((b, i) => Row(i + "|" + b.Name, b, null, b.Enabled ? "Yes" : "No", b.Name, b.MinLevel, ActiveResponse.ActionName(b.Action),
                        b.TimeoutSeconds > 0 ? (b.TimeoutSeconds / 60.0).ToString("0.#") + " min" : "–")).ToList());
                    break;

                case VComp:
                    var c2 = n.Comp;
                    if (c2 == null) { _slComp.Text = "Compiling the report..."; break; }
                    _slComp.Text = c2.TotalFindings + " findings, of which " + c2.HighFindings + " severe · " + c2.Tactics.Count + " tactics · " + c2.Techniques.Count + " techniques";
                    SiemFill(_sgTactics, c2.Tactics.Select(t => Row(t.Framework + t.TacticId, t, SiemLevelColor(t.MaxLevel), t.Framework, t.TacticId, t.Name, t.Count, t.MaxLevel)).ToList());
                    SiemFill(_sgTech, c2.Techniques.Select(t => Row(t.Framework + t.TechniqueId, t, SiemLevelColor(t.MaxLevel), t.Framework, t.TechniqueId, t.Name, t.Tactics, t.Count, t.MaxLevel)).ToList());
                    SiemFill(_sgFw, c2.Frameworks.Select(f => Row(f.Framework, f, null, f.Framework, f.Findings, f.HighFindings, f.ControlsAffected, f.ChecksPassed, f.ChecksFailed, f.ScorePercent)).ToList());
                    SiemFill(_sgCtrl, c2.Controls.Select(k => Row(k.Framework + k.Control, k, null, k.Framework, k.Control, k.Title, k.Findings, k.MaxLevel, k.Status)).ToList());
                    SiemFill(_sgFind, c2.Findings.OrderByDescending(f => f.Level).Take(SiemMaxRows).Select((f, i) => Row(i + f.Title, f, SiemLevelColor(f.Level), f.Level, f.Source, f.Title, f.Target, SiemJoin(f.Mitre))).ToList());
                    break;
            }
        }

        // ================= Åtgärder =================

        private bool SiemReady()
        {
            if (_siem == null) { SiemMsg(_siemInitError != null ? "The SIEM modules could not be started: " + _siemInitError : "The SIEM modules are still starting.", true); return false; }
            if (_siemActionBusy) { SiemMsg("Another SIEM operation is in progress. Wait for it to complete.", false); return false; }
            return true;
        }

        private void SiemRunNow()
        {
            if (_siem == null) { SiemReady(); return; }
            SiemKick(true, true);
            SetStatusRight("SIEM monitoring started in the background...");
            SiemRender();
        }

        private async void SiemAction(string what, Func<HashaGoSiemSuite, string> work)
        {
            var suite = _siem;
            if (suite == null || _siemActionBusy) return;
            _siemActionBusy = true;
            SetStatusRight(what + " in progress...");
            string msg = null; bool err = false;
            try { msg = await Task.Run(() => work(suite)); }
            catch (Exception ex) { msg = what + " failed: " + ex.Message; err = true; }
            finally { _siemActionBusy = false; }
            if (_exiting) return;
            SetStatusRight(err ? msg : what + " done.");
            SiemRefresh();
            if (!string.IsNullOrEmpty(msg)) SiemMsg(msg, err);
        }

        private void SiemChange(string what, Action<HashaGoSiemSuite> change, Action<HashaGoSiemSuite> after)
        {
            SiemAction(what, s =>
            {
                lock (_siemCfgLock)
                {
                    if (_siemStopping) return null;
                    change(s);
                    s.SaveConfig();
                    if (after != null) after(s);
                }
                return null;
            });
        }

        private void SiemAddFolder()
        {
            if (!SiemReady() || !EnsurePolicyWritable(false)) return;
            string dir;
            using (var d = new FolderBrowserDialog { Description = "Select a folder to watch (including subfolders).", ShowNewFolderButton = false })
            {
                if (d.ShowDialog(this) != DialogResult.OK) return;
                dir = d.SelectedPath;
            }
            if (string.IsNullOrEmpty(dir)) return;
            if (string.Equals((Path.GetPathRoot(dir) ?? "").TrimEnd('\\'), dir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            { SiemMsg("An entire drive cannot be watched. Select a smaller folder.", true); return; }
            var cur = _siem.Config.FimUserFolders ?? new List<string>();
            if (cur.Any(x => string.Equals(x, dir, StringComparison.OrdinalIgnoreCase))) { SiemMsg("The folder is already being watched.", false); return; }
            if (!RequireAdminAuthIfEnabled("Add Watched Folder", AdminGate.SiemFimPaths)) return;
            SiemChange("Add folder", s =>
            {
                var l = new List<string>(s.Config.FimUserFolders ?? new List<string>()); l.Add(dir); s.Config.FimUserFolders = l;
                SiemUtil.Log(_audit, "fim", "FIM_PATH_ADDED", dir, "Watched folder added");
            }, s => { if (s.Config.FimEnabled) { s.ScanFimNow(); if (s.HasPendingFim) SiemKick(false, false); } });
        }

        private void SiemRemoveFolder()
        {
            if (!SiemReady() || !EnsurePolicyWritable(false)) return;
            var fp = SiemSel<FimPath>(_sgPaths);
            if (fp == null) { SiemMsg("Select a folder from the list.", false); return; }
            if (fp.Category != "Custom folder") { SiemMsg("Built-in paths cannot be removed.", false); return; }
            string dir = fp.Path;
            if (!RequireAdminAuthIfEnabled("Remove Watched Folder", AdminGate.SiemFimPaths)) return;
            SiemChange("Remove folder", s =>
            {
                s.Config.FimUserFolders = (s.Config.FimUserFolders ?? new List<string>()).Where(x => x == null || !string.Equals(x.Trim(), dir, StringComparison.OrdinalIgnoreCase)).ToList();
                SiemUtil.Log(_audit, "fim", "FIM_PATH_REMOVED", dir, "Watched folder removed");
            }, null);
        }

        private void SiemImportKev()
        {
            if (!SiemReady() || !EnsurePolicyWritable(false)) return;
            string file;
            using (var d = new OpenFileDialog { Title = "Import CISA KEV catalog", Filter = "CISA KEV (*.json)|*.json|All files|*.*" })
            {
                if (d.ShowDialog(this) != DialogResult.OK) return;
                file = d.FileName;
            }
            if (!RequireAdminAuthIfEnabled("Import CISA KEV file", AdminGate.SiemImport)) return;
            SiemAction("KEV import", s =>
            {
                int n = s.ImportKev(file);
                if (n <= 0) throw new InvalidDataException("The file did not contain any valid KEV records. " + (s.Vulnerabilities.Errors.LastOrDefault() ?? ""));
                if (Interlocked.CompareExchange(ref _siemSlowBusy, 1, 0) != 0) return n + " CVEs imported. A check is already running; click \"Rescan inventory\" when it finishes.";
                try { lock (_siemLock) _siemLastSlow = DateTime.UtcNow; SiemAfterCycle(s.RunSlowCycle()); }
                finally { Interlocked.Exchange(ref _siemSlowBusy, 0); }
                return n + " CVEs imported from CISA KEV.";
            });
        }

        private void SiemToggleResponse(int which)
        {
            if (!SiemReady() || !EnsurePolicyWritable(false)) return;
            var rc = _siem.Response.Config;
            if (which == 0)
            {
                bool on = !rc.Enabled;
                if (!RequireAdminAuthIfEnabled(on ? "Turn on countermeasures" : "Turn off countermeasures", AdminGate.SiemSettings)) return;
                SiemChange("Countermeasures", s => s.Response.Config.Enabled = on, null);
            }
            else if (which == 1)
            {
                bool dry = !rc.DryRun;
                if (!dry)
                {
                    if (!SiemAsk("Turn off dry run?\n\nThe program can then automatically block IP addresses, pause processes and move files to quarantine according to the rules below.")) return;
                    if (!RequireAdminAuthIfEnabled("Turn off dry run for countermeasures", AdminGate.SiemResponseLive)) return;
                }
                SiemChange("Dry run", s => s.Response.Config.DryRun = dry, null);
            }
            else
            {
                bool kill = !rc.AllowKill;
                if (kill && !SiemAsk("Allow processes to be terminated automatically? This cannot be undone.")) return;
                if (!RequireAdminAuthIfEnabled("Change permission to terminate processes", AdminGate.SiemResponseLive)) return;
                SiemChange("Termination of processes", s => s.Response.Config.AllowKill = kill, null);
            }
        }

        private void SiemToggleBinding()
        {
            if (!SiemReady() || !EnsurePolicyWritable(false)) return;
            var b = SiemSel<ResponseBinding>(_sgBind);
            if (b == null) { SiemMsg("Select a rule from the list.", false); return; }
            if (!RequireAdminAuthIfEnabled("Change countermeasure rule", AdminGate.SiemSettings)) return;
            SiemChange("Countermeasure rule", s => b.Enabled = !b.Enabled, null);
        }

        private void SiemRevert(bool all)
        {
            if (!SiemReady()) return;
            var r = all ? null : SiemSel<ResponseRecord>(_sgResp);
            if (!all && (r == null || !r.IsActive)) { SiemMsg("Select an active action that can be reverted.", false); return; }
            if (all && _siem.Response.GetActive().Count == 0) { SiemMsg("There are no active actions.", false); return; }
            if (!RequireAdminAuthIfEnabled(all ? "Revert all countermeasures" : "Revert countermeasure", AdminGate.SiemRevert)) return;
            string id = all ? null : r.Id;
            SiemAction("Recovery", s =>
            {
                _siemRevertAuthorized = true;
                try
                {
                    if (id == null) return s.Response.RevertAll() + " actions reverted.";
                    if (!s.Response.Revert(id)) throw new InvalidOperationException(r.Message);
                    return "The action was reverted.";
                }
                finally { _siemRevertAuthorized = false; }
            });
        }

        private void SiemExport()
        {
            if (!SiemReady()) return;
            string file; bool csv;
            using (var d = new SaveFileDialog { Title = "Export report", Filter = "HTML report (*.html)|*.html|CSV (*.csv)|*.csv", FileName = "HashaGO-compliance-" + DateTime.Now.ToString("yyyyMMdd-HHmm") })
            {
                if (d.ShowDialog(this) != DialogResult.OK) return;
                file = d.FileName;
                csv = file.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) || (d.FilterIndex == 2 && !file.EndsWith(".html", StringComparison.OrdinalIgnoreCase));
            }
            SiemAction("Export", s => { if (csv) s.ExportReportCsv(file); else s.ExportReportHtml(file); return "The report was saved:\n" + file; });
        }

        private void SiemLoadSettings()
        {
            var s = _siem;
            if (s == null) return;
            var c = s.Config;
            _siemCfgLog.Checked = c.LogRulesEnabled; _siemCfgFim.Checked = c.FimEnabled; _siemCfgRt.Checked = c.FimRealtime;
            _siemCfgSca.Checked = c.ScaEnabled; _siemCfgInv.Checked = c.InventoryEnabled; _siemCfgVuln.Checked = c.VulnEnabled;
            _siemCfgMin.Value = Math.Max(0, Math.Min(15, c.MinAlertLevel));
            _siemCfgInterval.Value = Math.Max(1, Math.Min(1440, c.FimIntervalSeconds / 60));
            _siemSettingsLoaded = true;
        }

        private void SiemSaveSettings()
        {
            if (!SiemReady() || !EnsurePolicyWritable(false)) return;
            if (!RequireAdminAuthIfEnabled("Change SIEM settings", AdminGate.SiemSettings)) { SiemLoadSettings(); return; }
            bool log = _siemCfgLog.Checked, fim = _siemCfgFim.Checked, rt = _siemCfgRt.Checked, sca = _siemCfgSca.Checked, inv = _siemCfgInv.Checked, vuln = _siemCfgVuln.Checked;
            int min = (int)_siemCfgMin.Value, secs = (int)_siemCfgInterval.Value * 60;
            SiemChange("Save SIEM settings", s =>
            {
                var c = s.Config;
                c.LogRulesEnabled = log; c.FimEnabled = fim; c.FimRealtime = rt; c.ScaEnabled = sca; c.InventoryEnabled = inv; c.VulnEnabled = vuln;
                c.MinAlertLevel = min; c.FimIntervalSeconds = secs;
            }, s => SiemKick(true, true));
        }

        // ================= Listredigerare (v3.1.1) =================

        /// <summary>Visar en dialog med en textruta per lista, en post per rad. Returnerar null vid avbrott.</summary>
        private List<List<string>> SiemEditLists(string title, string intro, string[] labels, List<string>[] values, Func<List<List<string>>, string> validate)
        {
            using (var dlg = new Form { Text = title, StartPosition = FormStartPosition.CenterParent, Size = new Size(640, 180 + 130 * labels.Length), MinimumSize = new Size(480, 360),
                BackColor = RetroColors.Bg, ForeColor = RetroColors.TextDark, Font = SiemFont, Padding = new Padding(10), MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false })
            {
                var grid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = labels.Length * 2, BackColor = RetroColors.Bg };
                grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
                var boxes = new List<TextBox>();
                for (int i = 0; i < labels.Length; i++)
                {
                    grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 26f));
                    grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100f / labels.Length));
                    grid.Controls.Add(SiemHeader(labels[i]), 0, i * 2);
                    var tb = new TextBox { Dock = DockStyle.Fill, Multiline = true, AcceptsReturn = true, WordWrap = false, ScrollBars = ScrollBars.Both, BorderStyle = BorderStyle.Fixed3D,
                        BackColor = Color.White, Font = SiemMono, Text = string.Join("\r\n", (values[i] ?? new List<string>()).ToArray()) };
                    grid.Controls.Add(tb, 0, i * 2 + 1);
                    boxes.Add(tb);
                }
                List<List<string>> result = null;
                var bar = SiemBar();
                bar.Dock = DockStyle.Bottom; bar.FlowDirection = FlowDirection.RightToLeft; bar.Padding = new Padding(0, 8, 0, 0);
                SiemBtn(bar, "Cancel", () => dlg.Close());
                SiemBtn(bar, "Save", () =>
                {
                    var l = boxes.Select(b => SiemLists.Parse(b.Text)).ToList();
                    string err = validate(l);
                    if (err != null) { SiemMsg(err, true); return; }
                    result = l;
                    dlg.Close();
                });
                var head = new Label { Text = intro, Dock = DockStyle.Top, Height = 48, UseMnemonic = false, Font = SiemFont };
                SiemStack(dlg, grid, bar, head);
                dlg.ShowDialog(this);
                return result;
            }
        }

        private void SiemEditIgnore()
        {
            if (!SiemReady() || !EnsurePolicyWritable(false)) return;
            if (!RequireAdminAuthIfEnabled("Change the file integrity ignore list", AdminGate.SiemFimPaths)) return;
            var c = _siem.Config;
            var l = SiemEditLists("Ignore list for file integrity", "Files that match are not watched. Write one entry per line. A pattern that is too wide can hide attacks.",
                new[] { "Path Patterns (Regular Expressions)", "File extensions (e.g. .cache)" }, new[] { c.FimIgnorePatterns, c.FimIgnoreExtensions },
                x => SiemLists.ValidateIgnore(x[0], x[1]));
            if (l == null) return;
            SiemAction("Save ignore list", s =>
            {
                lock (_siemCfgLock) { if (!_siemStopping) s.SetFimIgnore(l[0], l[1]); }
                return null;
            });
        }

        private void SiemEditAllow()
        {
            if (!SiemReady() || !EnsurePolicyWritable(false)) return;
            if (!RequireAdminAuthIfEnabled("Change the allowlist for countermeasures", AdminGate.SiemSettings)) return;
            var c = _siem.Response.Config;
            var l = SiemEditLists("Countermeasure allowlist", "Automatic countermeasures never touch what is written here. Write one entry per line.",
                new[] { "IP addresses or networks (e.g. 192.0.2.0/24)", "Process name (e.g. tool.exe)", "Full paths to files or folders" },
                new[] { c.AllowlistIps, c.AllowlistProcesses, c.AllowlistPaths }, x => SiemLists.ValidateAllow(x[0], x[1], x[2]));
            if (l == null) return;
            SiemChange("Save allowlist", s =>
            {
                var r = s.Response.Config;
                r.AllowlistIps = l[0]; r.AllowlistProcesses = l[1]; r.AllowlistPaths = l[2];
                SiemUtil.Log(_audit, "response", "AR_ALLOWLIST_CHANGED", "", SiemUtil.Cut(string.Join(" ; ", l.SelectMany(x => x).ToArray()), 600));
            }, null);
        }
    }
}
