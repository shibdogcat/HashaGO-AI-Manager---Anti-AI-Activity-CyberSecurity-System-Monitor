using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace HashaGoAiManager
{
    public partial class MainForm
    {
        private const string CleanerTab = "Cleaner";
        private CleanerEngine _cleaner;
        private CpuOptimizer _cpuOpt;
        private CleanerReport _cleanPreview;
        private DataGridView _cleanGrid, _cpuGrid;
        private RetroButton _btnCleanScan, _btnCleanRun, _btnCleanApps, _btnCleanPowerUndo, _btnCleanElevate;
        private RetroButton _btnCpuSample, _btnCpuLower, _btnCpuUndo;
        private CheckBox _chkCleanDryRun;
        private Label _lblCleanTotal, _lblCpuStatus;
        private TextBox _txtCleanLog;
        private bool _cleanBusy, _cleanFilling, _cpuBusy;
        private readonly HashSet<string> _cleanSel = new HashSet<string>();
        private List<CpuProcessSample> _cpuSamples = new List<CpuProcessSample>();

        private Control BuildCleanerPage()
        {
            _cleaner = new CleanerEngine(_audit);
            if (_policy != null && _policy.Settings != null && _policy.Settings.CleanerBackgroundApps != null && _policy.Settings.CleanerBackgroundApps.Count > 0)
                _cleaner.BackgroundAppNames = new List<string>(_policy.Settings.CleanerBackgroundApps);
            _cleaner.ConfirmCloseWindowedApp = (appName, title) =>
            {
                bool allow = false;
                try
                {
                    Invoke((Action)(() =>
                    {
                        string msg = appName + " has an open window" + (string.IsNullOrEmpty(title) ? "" : " (" + title + ")") + ".\n\nClose it?";
                        allow = MessageBox.Show(this, msg, "HashaGO Cleaner", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
                    }));
                }
                catch { }
                return allow;
            };

            string appDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "HashaGO-AI Manager");
            _cpuOpt = new CpuOptimizer(_audit, appDir);

            var tabs = new TabControl { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 9f) };
            var tpClean = new TabPage("System Cleaner") { BackColor = RetroColors.Bg };
            tpClean.Controls.Add(BuildSystemCleanerTab());
            var tpCpu = new TabPage("CPU Optimizer") { BackColor = RetroColors.Bg };
            tpCpu.Controls.Add(BuildCpuOptimizerTab());
            tabs.TabPages.Add(tpClean);
            tabs.TabPages.Add(tpCpu);
            return tabs;
        }

        private Control BuildSystemCleanerTab()
        {
            var root = new Panel { Dock = DockStyle.Fill, BackColor = RetroColors.Bg };
            var top = new BevelPanel { Dock = DockStyle.Top, Height = 114, Padding = new Padding(8) };
            top.Controls.Add(new Label
            {
                Text = "HashaGO Cleaner previews before acting. Documents and locked files are kept. Recycle Bin, background apps and optimization are off by default.",
                Location = new Point(10, 8),
                AutoSize = true,
                Font = new Font("Segoe UI", 8.8f, FontStyle.Bold)
            });

            _btnCleanScan = new RetroButton { Text = "Scan (preview)", Location = new Point(10, 36), Size = new Size(134, 30), BackColor = RetroColors.BadgeMint };
            _btnCleanRun = new RetroButton { Text = "Run selected", Location = new Point(150, 36), Size = new Size(124, 30), BackColor = RetroColors.BtnBlush, Enabled = false };
            _chkCleanDryRun = new CheckBox { Text = "Preview only (dry run)", Location = new Point(284, 42), AutoSize = true, Font = new Font("Segoe UI", 8.8f) };
            _btnCleanApps = new RetroButton { Text = "Edit app list...", Location = new Point(450, 36), Size = new Size(118, 30) };
            _btnCleanPowerUndo = new RetroButton { Text = "Undo power plan", Location = new Point(574, 36), Size = new Size(132, 30), Enabled = _cleaner.LastPowerPlanUndo != null };
            _btnCleanElevate = new RetroButton { Text = "Restart as admin", Location = new Point(712, 36), Size = new Size(134, 30), BackColor = RetroColors.BadgeYellow, Visible = !LockdownEnforcer.IsElevated() };

            _lblCleanTotal = new Label { Text = "Run a preview first. Nothing is changed during preview.", Location = new Point(10, 78), AutoSize = true, Font = new Font("Segoe UI", 9f) };

            _btnCleanScan.Click += (s, e) => CleanerScan();
            _btnCleanRun.Click += (s, e) => CleanerRun();
            _btnCleanApps.Click += (s, e) => EditCleanerBackgroundApps();
            _btnCleanPowerUndo.Click += (s, e) =>
            {
                string msg = _cleaner.RestorePreviousPowerPlan();
                _btnCleanPowerUndo.Enabled = _cleaner.LastPowerPlanUndo != null;
                _lblCleanTotal.Text = msg;
                _txtCleanLog.AppendText("\r\n" + msg);
            };
            _btnCleanElevate.Click += (s, e) => RestartAsAdministrator();

            top.Controls.Add(_btnCleanScan); top.Controls.Add(_btnCleanRun); top.Controls.Add(_chkCleanDryRun);
            top.Controls.Add(_btnCleanApps); top.Controls.Add(_btnCleanPowerUndo); top.Controls.Add(_btnCleanElevate);
            top.Controls.Add(_lblCleanTotal);

            _cleanGrid = CreateRetroGrid();
            _cleanGrid.ReadOnly = false;
            _cleanGrid.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = "Run", FillWeight = 28 });
            foreach (var col in new[] { "Category|138", "Items|36", "Size|48", "Skipped|42", "Details|225" })
            {
                var p = col.Split('|');
                int i = _cleanGrid.Columns.Add(p[0], p[0]);
                _cleanGrid.Columns[i].FillWeight = int.Parse(p[1]);
                _cleanGrid.Columns[i].ReadOnly = true;
            }
            foreach (DataGridViewColumn c in _cleanGrid.Columns) c.SortMode = DataGridViewColumnSortMode.NotSortable;
            _cleanGrid.CurrentCellDirtyStateChanged += (s, e) => { if (_cleanGrid.IsCurrentCellDirty) _cleanGrid.CommitEdit(DataGridViewDataErrorContexts.Commit); };
            _cleanGrid.CellValueChanged += (s, e) =>
            {
                if (_cleanFilling || e.RowIndex < 0 || e.ColumnIndex != 0) return;
                var row = _cleanGrid.Rows[e.RowIndex];
                string id = (string)row.Tag;
                if (Convert.ToBoolean(row.Cells[0].Value)) _cleanSel.Add(id); else _cleanSel.Remove(id);
                CleanerUpdateTotal();
            };

            _txtCleanLog = new TextBox { Dock = DockStyle.Bottom, Height = 190, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9.2f), BackColor = Color.FromArgb(28, 28, 28), ForeColor = RetroColors.CrtGreen, Text = "hashagocleaner :: ready" };

            var initial = new CleanerReport { DryRun = true };
            foreach (var c in _cleaner.Categories())
            {
                if (c.DefaultOn) _cleanSel.Add(c.Id);
                string note = c.NeedsAdmin && !LockdownEnforcer.IsElevated() ? "[Requires Admin] " + c.Description : c.Description;
                initial.Items.Add(new CleanerItem { Category = c, Note = note, Available = !c.NeedsAdmin || LockdownEnforcer.IsElevated() });
            }
            CleanerFill(initial, false);

            root.Controls.Add(_cleanGrid);
            root.Controls.Add(new Panel { Dock = DockStyle.Bottom, Height = 6 });
            root.Controls.Add(_txtCleanLog);
            root.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 6 });
            root.Controls.Add(top);
            return root;
        }

        private Control BuildCpuOptimizerTab()
        {
            var root = new Panel { Dock = DockStyle.Fill, BackColor = RetroColors.Bg };
            var top = new BevelPanel { Dock = DockStyle.Top, Height = 96, Padding = new Padding(8) };
            top.Controls.Add(new Label
            {
                Text = "Gentle CPU optimizer: sample top CPU apps (~2 s) and lower chosen background apps to Below Normal. Protected/system/foreground apps are never touched. No registry tweaks, no services disabled.",
                Location = new Point(10, 8),
                AutoSize = true,
                Font = new Font("Segoe UI", 8.6f, FontStyle.Bold)
            });

            _btnCpuSample = new RetroButton { Text = "Sample CPU (2 s)", Location = new Point(10, 38), Size = new Size(146, 30), BackColor = RetroColors.BadgeMint };
            _btnCpuLower = new RetroButton { Text = "Lower selected to Below Normal", Location = new Point(164, 38), Size = new Size(220, 30), BackColor = RetroColors.BadgeYellow, Enabled = false };
            _btnCpuUndo = new RetroButton { Text = "Undo all priorities", Location = new Point(392, 38), Size = new Size(156, 30), Enabled = _cpuOpt.Lowered.Count > 0 };
            _lblCpuStatus = new Label { Text = "Click 'Sample CPU (2 s)' to inspect current CPU usage.", Location = new Point(560, 45), AutoSize = true, Font = new Font("Segoe UI", 8.8f) };

            _btnCpuSample.Click += (s, e) => CpuSampleAsync();
            _btnCpuLower.Click += (s, e) => CpuLowerSelected();
            _btnCpuUndo.Click += (s, e) =>
            {
                _lblCpuStatus.Text = _cpuOpt.UndoAll();
                _btnCpuUndo.Enabled = _cpuOpt.Lowered.Count > 0;
                CpuSampleAsync();
            };

            top.Controls.Add(_btnCpuSample); top.Controls.Add(_btnCpuLower); top.Controls.Add(_btnCpuUndo); top.Controls.Add(_lblCpuStatus);

            _cpuGrid = CreateRetroGrid();
            _cpuGrid.ReadOnly = false;
            _cpuGrid.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = "Lower", FillWeight = 30 });
            foreach (var col in new[] { "PID|48", "Process|140", "CPU %|55", "Priority|85", "Status|160" })
            {
                var p = col.Split('|');
                int i = _cpuGrid.Columns.Add(p[0], p[0]);
                _cpuGrid.Columns[i].FillWeight = int.Parse(p[1]);
                _cpuGrid.Columns[i].ReadOnly = true;
            }
            _cpuGrid.CurrentCellDirtyStateChanged += (s, e) => { if (_cpuGrid.IsCurrentCellDirty) _cpuGrid.CommitEdit(DataGridViewDataErrorContexts.Commit); };

            root.Controls.Add(_cpuGrid);
            root.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 6 });
            root.Controls.Add(top);
            return root;
        }

        private void CpuSampleAsync()
        {
            if (_cpuBusy) return;
            _cpuBusy = true;
            _btnCpuSample.Enabled = false; _btnCpuLower.Enabled = false;
            _lblCpuStatus.Text = "Sampling CPU usage (~2 s)...";
            Task.Factory.StartNew(() =>
            {
                List<CpuProcessSample> samples = null;
                try { samples = _cpuOpt.SampleProcesses(2000); } catch { samples = new List<CpuProcessSample>(); }
                try
                {
                    if (IsDisposed || !IsHandleCreated) return;
                    BeginInvoke((Action)(() =>
                    {
                        _cpuBusy = false; _btnCpuSample.Enabled = true;
                        _cpuSamples = samples ?? new List<CpuProcessSample>();
                        _cpuGrid.Rows.Clear();
                        foreach (var s in _cpuSamples)
                        {
                            string status = s.IsProtected ? "Protected (cannot lower)" : (s.IsForeground ? "Foreground (kept)" : (_cpuOpt.Lowered.ContainsKey(s.Pid) ? "Lowered (undoable)" : "Eligible background app"));
                            int idx = _cpuGrid.Rows.Add(false, s.Pid, s.Name, s.CpuPercent.ToString("0.0") + "%", s.Priority.ToString(), status);
                            var row = _cpuGrid.Rows[idx];
                            row.Tag = s;
                            if (!s.CanLower) { row.Cells[0].ReadOnly = true; row.DefaultCellStyle.ForeColor = Color.Gray; }
                        }
                        _btnCpuLower.Enabled = _cpuSamples.Any(x => x.CanLower);
                        _btnCpuUndo.Enabled = _cpuOpt.Lowered.Count > 0;
                        _lblCpuStatus.Text = "Showing top " + _cpuSamples.Count + " processes. Select background apps to lower.";
                    }));
                }
                catch (InvalidOperationException) { }
            });
        }

        private void CpuLowerSelected()
        {
            var chosen = new List<CpuProcessSample>();
            foreach (DataGridViewRow row in _cpuGrid.Rows)
            {
                var s = row.Tag as CpuProcessSample;
                if (s != null && s.CanLower && Convert.ToBoolean(row.Cells[0].Value)) chosen.Add(s);
            }
            if (chosen.Count == 0) { _lblCpuStatus.Text = "Select at least one eligible background process first."; return; }
            _lblCpuStatus.Text = _cpuOpt.LowerSelected(chosen);
            _btnCpuUndo.Enabled = _cpuOpt.Lowered.Count > 0;
            CpuSampleAsync();
        }

        private void EditCleanerBackgroundApps()
        {
            using (var dlg = new Form())
            {
                dlg.Text = "Background apps to close — HashaGO Cleaner";
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.MinimizeBox = false; dlg.MaximizeBox = false;
                dlg.BackColor = RetroColors.Bg;
                dlg.ClientSize = new Size(460, 340);
                dlg.Controls.Add(new Label { Text = "One process name per line (without .exe). Protected Windows/security/driver/browser apps are never closed.", Location = new Point(12, 10), Size = new Size(436, 34), Font = new Font("Segoe UI", 8.8f) });
                var tb = new TextBox { Multiline = true, ScrollBars = ScrollBars.Vertical, Location = new Point(12, 48), Size = new Size(436, 236), Font = new Font("Consolas", 9.5f), Text = string.Join("\r\n", _cleaner.BackgroundAppNames ?? new List<string>()) };
                var btnSave = new RetroButton { Text = "Save", Size = new Size(92, 30), Location = new Point(256, 296), BackColor = RetroColors.BadgeMint };
                var btnReset = new RetroButton { Text = "Defaults", Size = new Size(92, 30), Location = new Point(12, 296) };
                var btnCancel = new RetroButton { Text = "Cancel", Size = new Size(92, 30), Location = new Point(356, 296) };
                btnReset.Click += (s, e) => tb.Text = string.Join("\r\n", CleanerEngine.DefaultBackgroundApps);
                btnSave.Click += (s, e) => { dlg.DialogResult = DialogResult.OK; dlg.Close(); };
                btnCancel.Click += (s, e) => { dlg.DialogResult = DialogResult.Cancel; dlg.Close(); };
                dlg.Controls.Add(tb); dlg.Controls.Add(btnSave); dlg.Controls.Add(btnReset); dlg.Controls.Add(btnCancel);
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    var names = tb.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                        .Select(x => x.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    _cleaner.BackgroundAppNames = names;
                    if (_policy != null && _policy.Settings != null)
                    {
                        _policy.Settings.CleanerBackgroundApps = names;
                        _policy.Save();
                    }
                    _lblCleanTotal.Text = "Saved " + names.Count + " background app name(s). Run a new preview to see matches.";
                }
            }
        }

        private void RestartAsAdministrator()
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = Application.ExecutablePath,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                Process.Start(psi);
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Could not restart as administrator: " + ex.Message, AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void CleanerFill(CleanerReport r, bool numbers)
        {
            _cleanFilling = true;
            _cleanGrid.Rows.Clear();
            foreach (var it in r.Items)
            {
                bool num = numbers && !it.Category.IsActionOnly && it.Available;
                bool showCount = numbers && it.Available && (!it.Category.IsActionOnly || it.Category.IsBackgroundApps);
                int i = _cleanGrid.Rows.Add(it.Available && _cleanSel.Contains(it.Category.Id), it.Category.Name,
                    showCount ? it.Count.ToString() : "-", num ? CleanerEngine.FormatSize(it.Bytes) : "-", num ? it.Skipped.ToString() : "-", it.Note);
                var row = _cleanGrid.Rows[i];
                row.Tag = it.Category.Id;
                if (!it.Available) { row.Cells[0].ReadOnly = true; row.DefaultCellStyle.ForeColor = Color.Gray; }
            }
            _cleanFilling = false;
        }

        private List<CleanerItem> CleanerChosen()
        {
            return _cleanPreview == null ? new List<CleanerItem>() : _cleanPreview.Items.Where(i => i.Available && _cleanSel.Contains(i.Category.Id)).ToList();
        }

        private void CleanerUpdateTotal()
        {
            if (_cleanPreview == null) return;
            var ch = CleanerChosen();
            _lblCleanTotal.Text = "Selected: " + ch.Count + " categories, " + ch.Sum(i => i.Count) + " items, " + CleanerEngine.FormatSize(ch.Sum(i => i.Bytes));
            _btnCleanRun.Enabled = !_cleanBusy && ch.Count > 0;
        }

        private static string CleanerText(CleanerReport r)
        {
            var lines = r.Items.Select(i => (i.Category.IsActionOnly || !i.Available)
                ? "  " + i.Category.Name + ": " + i.Note
                : "  " + i.Category.Name + ": " + i.Count + " items, " + CleanerEngine.FormatSize(i.Bytes) + ", " + i.Skipped + " skipped");
            string logNote = string.IsNullOrEmpty(r.LogFilePath) ? "" : "\r\nLog file: " + r.LogFilePath;
            return r.Summary + "\r\n" + string.Join("\r\n", lines) + logNote;
        }

        private void CleanerBackground(string msg, Func<CleanerReport> work, Action<CleanerReport> done)
        {
            _cleanBusy = true;
            _btnCleanScan.Enabled = false; _btnCleanRun.Enabled = false; _cleanGrid.Enabled = false;
            _lblCleanTotal.Text = msg;
            Task.Factory.StartNew(() =>
            {
                CleanerReport r = null; string err = null;
                try { r = work(); } catch (Exception ex) { err = ex.Message; SiemUtil.Log(_audit, "cleaner", "CLEANER_ERROR", "cleaner", err); }
                try
                {
                    if (IsDisposed || !IsHandleCreated) return;
                    BeginInvoke((Action)(() =>
                    {
                        _cleanBusy = false; _btnCleanScan.Enabled = true; _cleanGrid.Enabled = true;
                        if (err != null) { _cleanPreview = null; _lblCleanTotal.Text = "Cleaner error: " + err; return; }
                        done(r);
                    }));
                }
                catch (InvalidOperationException) { }
            });
        }

        private void CleanerScan()
        {
            if (_cleanBusy) return;
            CleanerBackground("Scanning...", () => _cleaner.Preview(), r =>
            {
                _cleanPreview = r;
                CleanerFill(r, true);
                _txtCleanLog.Text = CleanerText(r);
                CleanerUpdateTotal();
            });
        }

        private void CleanerRun()
        {
            if (_cleanBusy || _cleanPreview == null) return;
            var ch = CleanerChosen();
            if (ch.Count == 0) return;
            bool dryRun = _chkCleanDryRun != null && _chkCleanDryRun.Checked;

            if (!dryRun)
            {
                var rb = ch.FirstOrDefault(i => i.Category.IsRecycleBin);
                if (rb != null && rb.Count > 0)
                {
                    string rbMsg = "Permanently empty the Recycle Bin (" + rb.Count + " item(s), " + CleanerEngine.FormatSize(rb.Bytes) + ")?\n\nThis cannot be undone.";
                    if (MessageBox.Show(this, rbMsg, "Confirm Recycle Bin", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                }
                string q = "Run " + ch.Count + " selected cleaner action(s) (" + ch.Sum(i => i.Count) + " items, " + CleanerEngine.FormatSize(ch.Sum(i => i.Bytes)) + ")?\n\n" + string.Join("\n", ch.Select(i => "- " + i.Category.Name));
                if (MessageBox.Show(this, q, "HashaGO Cleaner", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                if (!RequireAdminAuthIfEnabled("Run HashaGO Cleaner", AdminGate.Other)) return;
            }

            var prev = _cleanPreview;
            var ids = ch.Select(i => i.Category.Id).ToList();
            CleanerBackground(dryRun ? "Running dry run..." : "Cleaning...", () => _cleaner.Clean(prev, ids, dryRun), r =>
            {
                if (!dryRun) _cleanPreview = null;
                CleanerFill(r, true);
                if (!dryRun) _cleanGrid.Enabled = false;
                _btnCleanPowerUndo.Enabled = _cleaner.LastPowerPlanUndo != null;
                _txtCleanLog.Text = CleanerText(r) + (dryRun ? "\r\n\r\nDry run complete. Nothing was changed." : "\r\n\r\nRun a new preview to clean again.");
                _lblCleanTotal.Text = dryRun ? "Dry run complete. Nothing was changed." : "Done. Freed " + CleanerEngine.FormatSize(r.Bytes) + ".";
            });
        }

        public static Image LoadDogPhoto()
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("hasha.png"))
            {
                if (s == null) return null;
                using (var img = Image.FromStream(s)) return new Bitmap(img);
            }
        }

        private Control BuildCreditsPanel()
        {
            var p = new BevelPanel { Dock = DockStyle.Top, Height = 236 };
            var pic = new PictureBox { Location = new Point(14, 12), Size = new Size(130, 212), SizeMode = PictureBoxSizeMode.Zoom, Image = LoadDogPhoto(), BackColor = Color.Transparent };
            p.Controls.Add(pic);
            var labels = new[]
            {
                new Label { Text = AppMeta.ProductLine, Font = new Font("Segoe UI", 12.5f, FontStyle.Bold), ForeColor = RetroColors.TealActive },
                new Label { Text = AppMeta.Tagline, Font = new Font("Segoe UI", 11f, FontStyle.Bold) },
                new Label { Text = AppMeta.PreviewLabel, Font = new Font("Segoe UI", 10f, FontStyle.Bold) },
                new Label { Text = AppMeta.PreviewNote, Font = new Font("Segoe UI", 9.5f) },
                new Label { Text = AppMeta.Credit, Font = new Font("Segoe UI", 11f, FontStyle.Italic) },
                new Label { Text = AppMeta.Signature, Font = new Font("Segoe UI", 11f, FontStyle.Bold) }
            };
            int[] gaps = { 10, 6, 2, 12, 4, 0 };
            foreach (var l in labels) { l.AutoSize = false; l.UseMnemonic = false; p.Controls.Add(l); }

            // Stack the labels and size each one to its wrapped text, so nothing is clipped at any width or DPI.
            bool busy = false;
            EventHandler layout = (s, e) =>
            {
                if (busy) return;
                busy = true;
                int width = Math.Max(300, p.ClientSize.Width - 160 - 16);
                int y = 14;
                for (int k = 0; k < labels.Length; k++)
                {
                    var l = labels[k];
                    int h = l.GetPreferredSize(new Size(width, 0)).Height + 2;
                    l.SetBounds(160, y, width, h);
                    y += h + gaps[k];
                }
                int total = Math.Max(236, y + 14);
                if (p.Height != total) p.Height = total;
                busy = false;
            };
            p.Resize += layout;
            layout(p, EventArgs.Empty);
            return p;
        }
    }
}
