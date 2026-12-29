using System;
using System.Collections.Generic;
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
        private CleanerReport _cleanPreview;
        private DataGridView _cleanGrid;
        private RetroButton _btnCleanScan, _btnCleanRun;
        private Label _lblCleanTotal;
        private TextBox _txtCleanLog;
        private bool _cleanBusy, _cleanFilling;
        private readonly HashSet<string> _cleanSel = new HashSet<string>();

        private Control BuildCleanerPage()
        {
            _cleaner = new CleanerEngine(_audit);
            var root = new Panel { BackColor = RetroColors.Bg };
            var top = new BevelPanel { Dock = DockStyle.Top, Height = 84, Padding = new Padding(8) };
            top.Controls.Add(new Label { Text = "HashaGO Cleaner: removes temporary and cache files only. Documents, the Recycle Bin and locked files are left alone.", Location = new Point(10, 8), AutoSize = true, Font = new Font("Segoe UI", 9f, FontStyle.Bold) });
            _btnCleanScan = new RetroButton { Text = "Scan (preview)", Location = new Point(10, 40), Size = new Size(150, 30), BackColor = RetroColors.BadgeMint };
            _btnCleanRun = new RetroButton { Text = "Clean selected", Location = new Point(170, 40), Size = new Size(150, 30), BackColor = RetroColors.BtnBlush, Enabled = false };
            _lblCleanTotal = new Label { Text = "Run a preview first. Nothing is deleted during preview.", Location = new Point(332, 47), AutoSize = true, Font = new Font("Segoe UI", 9f) };
            _btnCleanScan.Click += (s, e) => CleanerScan();
            _btnCleanRun.Click += (s, e) => CleanerRun();
            top.Controls.Add(_btnCleanScan); top.Controls.Add(_btnCleanRun); top.Controls.Add(_lblCleanTotal);

            _cleanGrid = CreateRetroGrid();
            _cleanGrid.ReadOnly = false;
            _cleanGrid.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = "Clean", FillWeight = 30 });
            foreach (var col in new[] { "Category|120", "Files|40", "Size|50", "Skipped|40", "Details|220" })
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

            _txtCleanLog = new TextBox { Dock = DockStyle.Bottom, Height = 170, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9.5f), BackColor = Color.FromArgb(28, 28, 28), ForeColor = RetroColors.CrtGreen, Text = "hashagocleaner :: ready" };

            var initial = new CleanerReport { DryRun = true };
            foreach (var c in _cleaner.Categories())
            {
                if (c.DefaultOn) _cleanSel.Add(c.Id);
                initial.Items.Add(new CleanerItem { Category = c, Note = c.Description });
            }
            CleanerFill(initial, false);

            root.Controls.Add(_cleanGrid);
            root.Controls.Add(new Panel { Dock = DockStyle.Bottom, Height = 6 });
            root.Controls.Add(_txtCleanLog);
            root.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 6 });
            root.Controls.Add(top);
            return root;
        }

        private void CleanerFill(CleanerReport r, bool numbers)
        {
            _cleanFilling = true;
            _cleanGrid.Rows.Clear();
            foreach (var it in r.Items)
            {
                bool num = numbers && !it.Category.IsDns && it.Available;
                int i = _cleanGrid.Rows.Add(it.Available && _cleanSel.Contains(it.Category.Id), it.Category.Name,
                    num ? it.Count.ToString() : "-", num ? CleanerEngine.FormatSize(it.Bytes) : "-", num ? it.Skipped.ToString() : "-", it.Note);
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
            _lblCleanTotal.Text = "Selected: " + ch.Sum(i => i.Count) + " files, " + CleanerEngine.FormatSize(ch.Sum(i => i.Bytes));
            _btnCleanRun.Enabled = !_cleanBusy && ch.Count > 0;
        }

        private static string CleanerText(CleanerReport r)
        {
            var lines = r.Items.Select(i => (i.Category.IsDns || !i.Available)
                ? "  " + i.Category.Name + ": " + i.Note
                : "  " + i.Category.Name + ": " + i.Count + " files, " + CleanerEngine.FormatSize(i.Bytes) + ", " + i.Skipped + " skipped");
            return r.Summary + "\r\n" + string.Join("\r\n", lines);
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
            string q = "Permanently delete " + ch.Sum(i => i.Count) + " files (" + CleanerEngine.FormatSize(ch.Sum(i => i.Bytes)) + ")?\n\n" + string.Join("\n", ch.Select(i => "- " + i.Category.Name));
            if (MessageBox.Show(q, "HashaGO Cleaner", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            if (!RequireAdminAuthIfEnabled("Run HashaGO Cleaner", AdminGate.Other)) return;
            var prev = _cleanPreview;
            var ids = ch.Select(i => i.Category.Id).ToList();
            CleanerBackground("Cleaning...", () => _cleaner.Clean(prev, ids), r =>
            {
                _cleanPreview = null;
                CleanerFill(r, true);
                _cleanGrid.Enabled = false;
                _txtCleanLog.Text = CleanerText(r) + "\r\n\r\nRun a new preview to clean again.";
                _lblCleanTotal.Text = "Done. Freed " + CleanerEngine.FormatSize(r.Bytes) + ".";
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
            p.Controls.Add(new PictureBox { Location = new Point(14, 12), Size = new Size(130, 212), SizeMode = PictureBoxSizeMode.Zoom, Image = LoadDogPhoto(), BackColor = Color.Transparent });
            p.Controls.Add(new Label { Text = AppMeta.ProductLine, Location = new Point(160, 14), Size = new Size(620, 50), Font = new Font("Segoe UI", 13f, FontStyle.Bold), ForeColor = RetroColors.TealActive });
            p.Controls.Add(new Label { Text = AppMeta.Tagline, Location = new Point(162, 68), AutoSize = true, Font = new Font("Segoe UI", 11f, FontStyle.Bold) });
            p.Controls.Add(new Label { Text = AppMeta.PreviewLabel, Location = new Point(162, 96), AutoSize = true, Font = new Font("Segoe UI", 10f, FontStyle.Bold) });
            p.Controls.Add(new Label { Text = AppMeta.PreviewNote, Location = new Point(162, 118), Size = new Size(600, 40), Font = new Font("Segoe UI", 9.5f) });
            p.Controls.Add(new Label { Text = AppMeta.Credit, Location = new Point(162, 166), AutoSize = true, Font = new Font("Segoe UI", 11f, FontStyle.Italic), UseMnemonic = false });
            p.Controls.Add(new Label { Text = AppMeta.Signature, Location = new Point(162, 194), AutoSize = true, Font = new Font("Segoe UI", 11f, FontStyle.Bold) });
            return p;
        }
    }
}
