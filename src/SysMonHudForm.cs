using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

namespace HashaGoAiManager
{
    /// <summary>
    /// Integrated HashaGO SysMon HUD (ported from hashagosysmon v1.7 into HashaGO-AI Manager v2.2.0).
    /// Runs inside the single hashago-ai-manager.exe process and shares live AI lockdown/scan state.
    /// </summary>
    public sealed class SysMonHudForm : Form
    {
        // Månsvart palette
        private static readonly Color ColBack = Color.FromArgb(0x1C, 0x1C, 0x1C);
        private static readonly Color ColBorder = Color.FromArgb(0x32, 0x32, 0x32);
        private static readonly Color ColBorderLocked = Color.FromArgb(0xFF, 0x3B, 0x30);
        private static readonly Color ColHeaderAccent = Color.FromArgb(0xFF, 0x8C, 0x24);
        private static readonly Color ColText = Color.FromArgb(0xDC, 0xE0, 0xDC);
        private static readonly Color ColTextDim = Color.FromArgb(0x90, 0x96, 0x90);
        private static readonly Color ColLampGreen = Color.FromArgb(0x33, 0xFF, 0x66);
        private static readonly Color ColLampGreenHi = Color.FromArgb(0xB8, 0xFF, 0xCA);
        private static readonly Color ColLampRed = Color.FromArgb(0xFF, 0x3B, 0x30);
        private static readonly Color ColLampRedHi = Color.FromArgb(0xFF, 0xA8, 0xA2);
        private static readonly Color ColLampGrey = Color.FromArgb(0x6A, 0x6E, 0x6A);
        private static readonly Color ColLampEdge = Color.FromArgb(0x10, 0x14, 0x10);

        private readonly string _iniPath;
        private readonly Action _onOpenMain;
        private readonly Action<bool> _onToggleLockdown;
        private readonly Action _onHideHud;

        private readonly SysMonSampler _sampler = new SysMonSampler();
        private readonly SysMonHardwareLamps _hwLamps = new SysMonHardwareLamps();
        private readonly Timer _sampleTimer = new Timer();
        private readonly Timer _layerTimer = new Timer();

        private AiActivitySnapshot _aiState = new AiActivitySnapshot();

        private readonly string[] _metricLines =
        {
            "CPU   --",
            "GPU   --",
            "RAM   --",
            "VRAM  --",
            "Net   --"
        };

        private Font _monoFont;
        private Font _headerFont;
        private int _charW = 8;
        private int _lineH = 16;
        private int _headerH = 20;
        private int _padX = 10;
        private int _padY = 7;

        private int _savedX = int.MinValue;
        private int _savedY = int.MinValue;
        private bool _locked = false;
        private bool _dragging = false;
        private bool _dragMoved = false;
        private Point _dragCursorStart;
        private Point _dragFormStart;
        private int _slowTick = 0;

        private ContextMenuStrip _menu;
        private ToolStripMenuItem _miLockdown;
        private ToolStripMenuItem _miLockPos;

        [DllImport("gdi32.dll", CharSet = CharSet.Unicode)]
        private static extern int AddFontResourceEx(string name, uint fl, IntPtr res);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr FindWindow(string cls, string win);
        [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")]
        private static extern IntPtr SetWindowLongPtr(IntPtr h, int idx, IntPtr val);
        [DllImport("user32.dll")]
        private static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);

        private const int GWLP_HWNDPARENT = -8;
        private const int WS_EX_TOOLWINDOW = 0x00000080;
        private const int WS_EX_NOACTIVATE = 0x08000000;
        private const int WM_MOUSEACTIVATE = 0x0021;
        private const int MA_NOACTIVATE = 3;

        public bool IsPositionLocked { get { return _locked; } }
        public AiActivitySnapshot CurrentAiState { get { return _aiState; } }

        public SysMonHudForm(string baseDir, Action onOpenMain, Action<bool> onToggleLockdown, Action onHideHud)
        {
            _iniPath = Path.Combine(baseDir ?? Path.GetTempPath(), "sysmon-hud.ini");
            _onOpenMain = onOpenMain;
            _onToggleLockdown = onToggleLockdown;
            _onHideHud = onHideHud;

            Text = "HashaGO SysMon HUD";
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            BackColor = ColBack;
            DoubleBuffered = true;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);

            TryLoadIbmPlexMono();
            InitFontsAndSize();
            LoadIni();
            BuildContextMenu();

            _sampleTimer.Interval = 1500;
            _sampleTimer.Tick += (s, e) => SampleAll();

            _layerTimer.Interval = 3000;
            _layerTimer.Tick += (s, e) => EnsureDesktopLayer();

            MouseDown += Hud_MouseDown;
            MouseMove += Hud_MouseMove;
            MouseUp += Hud_MouseUp;
            MouseDoubleClick += (s, e) => { if (_onOpenMain != null) _onOpenMain(); };
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
                return cp;
            }
        }

        protected override bool ShowWithoutActivation { get { return true; } }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_MOUSEACTIVATE)
            {
                m.Result = new IntPtr(MA_NOACTIVATE);
                return;
            }
            base.WndProc(ref m);
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            PlaceWindow();
            EnsureDesktopLayer();
            SampleAll();
            _sampleTimer.Start();
            _layerTimer.Start();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try { _sampleTimer.Stop(); _sampleTimer.Dispose(); } catch { }
                try { _layerTimer.Stop(); _layerTimer.Dispose(); } catch { }
                try { _sampler.Dispose(); } catch { }
                try { if (_monoFont != null) _monoFont.Dispose(); } catch { }
                try { if (_headerFont != null) _headerFont.Dispose(); } catch { }
                try { if (_menu != null) _menu.Dispose(); } catch { }
            }
            base.Dispose(disposing);
        }

        private void TryLoadIbmPlexMono()
        {
            try
            {
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string[] cands =
                {
                    Path.Combine(local, @"MicrosoftWindowsFontsIBMPlexMono-Regular.ttf"),
                    Path.Combine(local, @"HashaGoExplIBMPlexMono-Regular.ttf")
                };
                foreach (string c in cands)
                {
                    if (File.Exists(c)) { AddFontResourceEx(c, 0x10, IntPtr.Zero); break; }
                }
            }
            catch { }
        }

        private void InitFontsAndSize()
        {
            AutoScaleMode = AutoScaleMode.None;
            string family = "Consolas";
            try
            {
                using (var test = new Font("IBM Plex Mono", 9.5f, FontStyle.Regular))
                {
                    if (string.Equals(test.Name, "IBM Plex Mono", StringComparison.OrdinalIgnoreCase))
                        family = "IBM Plex Mono";
                }
            }
            catch { }

            _monoFont = new Font(family, 9.5f, FontStyle.Regular);
            _headerFont = new Font(family, 8.2f, FontStyle.Bold);

            int maxRowW = 280;
            using (var g = Graphics.FromHwnd(IntPtr.Zero))
            {
                float dpiScale = Math.Max(1.0f, g.DpiX / 96.0f);
                _padX = (int)Math.Round(10 * dpiScale);
                _padY = (int)Math.Round(7 * dpiScale);

                Size sz = TextRenderer.MeasureText(g, "0000000000", _monoFont, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding);
                _charW = Math.Max(7, (int)Math.Round(sz.Width / 10.0));
                _lineH = Math.Max(16, sz.Height + (int)Math.Round(2 * dpiScale));
                Size hsz = TextRenderer.MeasureText(g, "HASHAGO SYSMON · AI LÅST", _headerFont, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding);
                _headerH = Math.Max(18, hsz.Height + (int)Math.Round(6 * dpiScale));

                // Measure real widest lines at native desktop DPI so nothing clips at 100%/125%/150% DPI
                Size sNet = TextRenderer.MeasureText(g, "Net   ↓ 99,9 MB/s  ↑ 99,9 MB/s", _monoFont, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding);
                Size sBlk = TextRenderer.MeasureText(g, "BLOCKERAD", _monoFont, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding);
                int lampDia = Math.Max(8, (int)Math.Round(_lineH * 0.54));
                int lampRowW = _charW * 18 + lampDia + _charW + sBlk.Width;
                maxRowW = Math.Max(Math.Max(sNet.Width, lampRowW), Math.Max(hsz.Width, _charW * 31));
            }

            int rows = 12; // 5 metrics + 7 lamp rows
            int w = _padX * 2 + maxRowW + 8;
            int h = _padY * 2 + _headerH + 6 + _lineH * rows + 6;
            ClientSize = new Size(w, h);
        }

        private void BuildContextMenu()
        {
            _menu = new ContextMenuStrip();
            _menu.Items.Add("Öppna HashaGO-AI Manager", null, (s, e) => { if (_onOpenMain != null) _onOpenMain(); });

            _miLockdown = new ToolStripMenuItem("Blockera all AI (Total låsning)", null, (s, e) =>
            {
                if (_onToggleLockdown != null) _onToggleLockdown(!_aiState.TotalLockdownActive);
            });
            _menu.Items.Add(_miLockdown);
            _menu.Items.Add(new ToolStripSeparator());

            _miLockPos = new ToolStripMenuItem("Lås position", null, (s, e) =>
            {
                _locked = !_locked;
                _miLockPos.Checked = _locked;
                SaveIni();
            });
            _miLockPos.Checked = _locked;
            _menu.Items.Add(_miLockPos);

            _menu.Items.Add("Flytta till hörnet", null, (s, e) =>
            {
                _savedX = int.MinValue;
                _savedY = int.MinValue;
                PlaceWindow();
                SaveIni();
            });

            _menu.Items.Add(new ToolStripSeparator());
            _menu.Items.Add("Dölj Systemmonitor (HUD)", null, (s, e) =>
            {
                if (_onHideHud != null) _onHideHud();
                else Hide();
            });
        }

        public void UpdateAiState(AiActivitySnapshot snapshot)
        {
            if (snapshot == null) return;
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action(() => UpdateAiState(snapshot))); } catch { }
                return;
            }
            _aiState = snapshot;
            if (_miLockdown != null)
            {
                _miLockdown.Text = _aiState.TotalLockdownActive
                    ? "Avsluta Total AI-låsning (Återställ)"
                    : "Blockera all AI (Total låsning)";
            }
            Invalidate();
        }

        private void EnsureDesktopLayer()
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                IntPtr progman = FindWindow("Progman", null);
                if (progman != IntPtr.Zero)
                    SetWindowLongPtr(Handle, GWLP_HWNDPARENT, progman);
                SetWindowPos(Handle, new IntPtr(1) /*HWND_BOTTOM*/, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010);
            }
            catch { }
        }

        public void PlaceWindow()
        {
            Rectangle wa = Screen.PrimaryScreen != null ? Screen.PrimaryScreen.WorkingArea : new Rectangle(0, 0, 1920, 1080);
            int sx, sy;
            if (_savedX != int.MinValue && _savedY != int.MinValue)
            {
                sx = _savedX;
                sy = _savedY;
            }
            else
            {
                int mg = 10;
                sx = wa.Right - Width - mg;
                sy = wa.Top + mg;
            }
            if (sx < wa.Left - Width + 24) sx = wa.Left + 8;
            if (sy < wa.Top - Height + 24) sy = wa.Top + 8;
            Location = new Point(sx, sy);
        }

        private void Hud_MouseDown(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Right)
            {
                _menu.Show(this, e.Location);
                return;
            }
            if (e.Button == MouseButtons.Left && !_locked)
            {
                _dragging = true;
                _dragMoved = false;
                _dragCursorStart = Cursor.Position;
                _dragFormStart = Location;
                Capture = true;
            }
        }

        private void Hud_MouseMove(object sender, MouseEventArgs e)
        {
            if (!_dragging) return;
            Point cur = Cursor.Position;
            int dx = cur.X - _dragCursorStart.X;
            int dy = cur.Y - _dragCursorStart.Y;
            if (Math.Abs(dx) > 3 || Math.Abs(dy) > 3) _dragMoved = true;
            _savedX = _dragFormStart.X + dx;
            _savedY = _dragFormStart.Y + dy;
            Location = new Point(_savedX, _savedY);
        }

        private void Hud_MouseUp(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                bool wasMoved = _dragMoved;
                if (_dragging)
                {
                    _dragging = false;
                    Capture = false;
                    if (wasMoved) SaveIni();
                }

                // Single-clicking on the AI LED rows (rows 5 & 6) restores HashaGO-AI Manager
                if (!wasMoved)
                {
                    int rowTop = _padY + _headerH + 5;
                    int aiTop = rowTop + 5 * _lineH;
                    int aiBottom = rowTop + 7 * _lineH;
                    if (e.Y >= aiTop && e.Y <= aiBottom)
                    {
                        if (_onOpenMain != null) _onOpenMain();
                    }
                }
            }
        }

        private void SampleAll()
        {
            if (IsDisposed) return;

            double cpu = -1; try { cpu = _sampler.Cpu(); } catch { }
            ulong tot = 0, avail = 0; try { SysMonSampler.Ram(out tot, out avail); } catch { }
            double used = tot >= avail ? (double)(tot - avail) : 0;
            double vu = 0, vt = 0; bool vOk = false;
            try { vOk = _sampler.Vram(out vu, out vt) && vt > 0; } catch { }
            int gpuPct = -1;
            try { gpuPct = _sampler.GpuUtil(); } catch { }
            bool dgpuSleep = vOk && vu < 32.0 * 1048576 && gpuPct <= 0;

            _metricLines[0] = "CPU   " + (cpu < 0 ? "--" : Math.Round(cpu).ToString(CultureInfo.InvariantCulture) + "%");
            _metricLines[1] = dgpuSleep ? "GPU   vila" : (gpuPct < 0 ? "GPU   --" : "GPU   " + gpuPct.ToString(CultureInfo.InvariantCulture) + "%");
            _metricLines[2] = tot == 0 ? "RAM   --" : "RAM   " + FmtGb(used) + "/" + FmtGb(tot) + " GB  " + Math.Round(100.0 * used / tot).ToString(CultureInfo.InvariantCulture) + "%";
            _metricLines[3] = vOk
                ? "VRAM  " + FmtGb(vu) + "/" + FmtGb(vt) + " GB  " + (vu < 32.0 * 1048576 ? "vila" : Math.Round(100.0 * vu / vt).ToString(CultureInfo.InvariantCulture) + "%")
                : "VRAM  --";

            try { _hwLamps.UpdatePrivacy(); } catch { }
            if (_slowTick % 2 == 0) { try { _hwLamps.UpdateNet(); } catch { } }
            if (_slowTick % 4 == 0) { try { _hwLamps.UpdateBt(); } catch { } }
            _slowTick++;

            double rx = -1, tx = -1;
            try { _sampler.NetSpeed(_hwLamps.Online, out rx, out tx); } catch { }
            _metricLines[4] = _hwLamps.Online
                ? "Net   ↓ " + FmtRate(rx) + "  ↑ " + FmtRate(tx)
                : "Net   OFFLINE";

            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(ColBack);

            bool lockdown = _aiState != null && _aiState.TotalLockdownActive;
            Color accent = lockdown ? ColLampRed : ColHeaderAccent;
            Color border = lockdown ? ColBorderLocked : ColBorder;

            // Top accent strip
            using (var brAccent = new SolidBrush(accent))
                g.FillRectangle(brAccent, 1, 1, ClientSize.Width - 2, 2);

            // Outer border
            using (var pen = new Pen(border, 1))
                g.DrawRectangle(pen, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);

            // Compact header row
            string hdrText = lockdown ? "HASHAGO SYSMON · AI LÅST" : "HASHAGO SYSMON · v" + AppMeta.Version;
            TextRenderer.DrawText(g, hdrText, _headerFont, new Point(_padX, _padY), accent, TextFormatFlags.NoPadding);

            int sepY = _padY + _headerH;
            using (var penSep = new Pen(Color.FromArgb(0x2D, 0x2D, 0x2D), 1))
                g.DrawLine(penSep, _padX, sepY, ClientSize.Width - _padX, sepY);

            int baseY = sepY + 5;

            // Rows 0..4: CPU, GPU, RAM, VRAM, Net
            for (int i = 0; i < _metricLines.Length; i++)
            {
                TextRenderer.DrawText(g, _metricLines[i], _monoFont, new Point(_padX, baseY + i * _lineH), ColText, TextFormatFlags.NoPadding);
            }

            // Rows 5..6: Internal AI & External AI (directly bound to HashaGO-AI Manager live state!)
            AiLedState intState = _aiState != null ? _aiState.InternalAi : AiLedState.Idle;
            AiLedState extState = _aiState != null ? _aiState.ExternalAi : AiLedState.Idle;
            string intLabel = _aiState != null ? _aiState.InternalLabel : "AV";
            string extLabel = _aiState != null ? _aiState.ExternalLabel : "AV";

            DrawLampRow(g, baseY, 5, "Internal AI", (int)intState, intLabel, intState == AiLedState.Blocked ? ColLampRed : (intState == AiLedState.Active ? ColLampGreen : ColTextDim));
            DrawLampRow(g, baseY, 6, "External AI", (int)extState, extLabel, extState == AiLedState.Blocked ? ColLampRed : (extState == AiLedState.Active ? ColLampGreen : ColTextDim));

            // Rows 7..11: Camera, Mic, Wi-Fi, Ethernet, Bluetooth
            DrawLampRow(g, baseY, 7, "Camera", _hwLamps.Camera, _hwLamps.Camera == SysMonHardwareLamps.GREEN ? "ON" : "OFF", ColText);
            DrawLampRow(g, baseY, 8, "Mic", _hwLamps.Mic, _hwLamps.Mic == SysMonHardwareLamps.GREEN ? "ON" : "OFF", ColText);
            DrawLampRow(g, baseY, 9, "Wi-Fi", _hwLamps.Wifi, _hwLamps.WifiText, ColText);
            DrawLampRow(g, baseY, 10, "Ethernet", _hwLamps.Ethernet, _hwLamps.EthText, ColText);
            DrawLampRow(g, baseY, 11, "Bluetooth Devices", _hwLamps.Bt, "(" + _hwLamps.BtCount + ")", ColText);
        }

        private void DrawLampRow(Graphics g, int baseY, int row, string label, int state, string suffix, Color suffixColor)
        {
            int y = baseY + row * _lineH;
            TextRenderer.DrawText(g, label, _monoFont, new Point(_padX, y), ColText, TextFormatFlags.NoPadding);

            int d = Math.Max(8, (int)Math.Round(_lineH * 0.54));
            int lx = _padX + _charW * 18;
            int ly = y + (_lineH - d) / 2;

            Color lampCol = state == 2 ? ColLampGreen : (state == 1 ? ColLampRed : ColLampGrey);
            using (var br = new SolidBrush(lampCol))
            using (var pen = new Pen(ColLampEdge, 1))
            {
                g.FillEllipse(br, lx, ly, d, d);
                g.DrawEllipse(pen, lx, ly, d, d);
            }
            if (state != 0 && d >= 8)
            {
                Color hiCol = state == 2 ? ColLampGreenHi : ColLampRedHi;
                int hd = Math.Max(2, d / 4);
                using (var brHi = new SolidBrush(hiCol))
                    g.FillEllipse(brHi, lx + d / 4, ly + d / 4, hd, hd);
            }

            if (!string.IsNullOrEmpty(suffix))
            {
                TextRenderer.DrawText(g, suffix, _monoFont, new Point(lx + d + _charW, y), suffixColor, TextFormatFlags.NoPadding);
            }
        }

        private static string FmtGb(double bytes)
        {
            return (bytes / 1073741824.0).ToString("0.0", CultureInfo.GetCultureInfo("sv-SE"));
        }

        private static string FmtRate(double bps)
        {
            if (bps < 0) return "--";
            double kb = bps / 1024.0;
            if (kb < 1.0) return "0 KB/s";
            if (kb < 100.0) return kb.ToString("0.0", CultureInfo.GetCultureInfo("sv-SE")) + " KB/s";
            if (kb < 1024.0) return Math.Round(kb).ToString(CultureInfo.InvariantCulture) + " KB/s";
            double mb = kb / 1024.0;
            return mb.ToString(mb < 10.0 ? "0.0" : "0", CultureInfo.GetCultureInfo("sv-SE")) + " MB/s";
        }

        private void LoadIni()
        {
            try
            {
                // Migrate legacy position if new ini does not exist yet
                string path = _iniPath;
                if (!File.Exists(path))
                {
                    string legacy = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        @"HashaGoExplhashagosysmonhashagosysmon.ini");
                    if (File.Exists(legacy)) path = legacy;
                }
                if (!File.Exists(path)) return;
                foreach (string line in File.ReadAllLines(path))
                {
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = line.Substring(0, eq).Trim().ToLowerInvariant();
                    string v = line.Substring(eq + 1).Trim();
                    int n;
                    if (k == "x" && int.TryParse(v, out n)) _savedX = n;
                    else if (k == "y" && int.TryParse(v, out n)) _savedY = n;
                    else if (k == "locked") _locked = v == "1" || v.Equals("true", StringComparison.OrdinalIgnoreCase);
                }
            }
            catch { }
        }

        private void SaveIni()
        {
            try
            {
                string dir = Path.GetDirectoryName(_iniPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                var sb = new StringBuilder();
                if (_savedX != int.MinValue) sb.AppendLine("x=" + _savedX);
                if (_savedY != int.MinValue) sb.AppendLine("y=" + _savedY);
                sb.AppendLine("locked=" + (_locked ? "1" : "0"));
                File.WriteAllText(_iniPath, sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }
    }

    // ---------- Hardware & Performance Sampler (ported from hashagosysmon v1.7) ----------
    internal sealed class SysMonSampler : IDisposable
    {
        [DllImport("pdh.dll", CharSet = CharSet.Unicode)] private static extern uint PdhOpenQuery(string src, IntPtr user, out IntPtr q);
        [DllImport("pdh.dll", CharSet = CharSet.Unicode)] private static extern uint PdhAddEnglishCounter(IntPtr q, string path, IntPtr user, out IntPtr c);
        [DllImport("pdh.dll")] private static extern uint PdhCollectQueryData(IntPtr q);
        [DllImport("pdh.dll")] private static extern uint PdhGetFormattedCounterValue(IntPtr c, uint fmt, out uint type, out PDH_FMT_COUNTERVALUE v);
        [DllImport("pdh.dll", CharSet = CharSet.Unicode)] private static extern uint PdhGetFormattedCounterArray(IntPtr c, uint fmt, ref uint size, out uint count, IntPtr buf);
        [DllImport("pdh.dll")] private static extern uint PdhCloseQuery(IntPtr q);
        [StructLayout(LayoutKind.Sequential)] private struct PDH_FMT_COUNTERVALUE { public uint CStatus; public double doubleValue; }
        [StructLayout(LayoutKind.Sequential)] private struct PDH_FMT_COUNTERVALUE_ITEM { public IntPtr szName; public PDH_FMT_COUNTERVALUE FmtValue; }
        private const uint PDH_FMT_DOUBLE = 0x200, PDH_MORE_DATA = 0x800007D2;

        [StructLayout(LayoutKind.Sequential)]
        private struct MEMORYSTATUSEX
        {
            public uint dwLength, dwMemoryLoad;
            public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
        }
        [DllImport("kernel32.dll")] private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX b);
        [DllImport("kernel32.dll")] private static extern bool GetSystemTimes(out long idle, out long kernel, out long user);

        private IntPtr _cpuQ, _cpuC;
        private bool _cpuOk = false;
        private long _pIdle, _pKernel, _pUser;
        private IntPtr _gpuQ, _gpuC;
        private bool _gpuOk = false;
        private long _prevRx = -1, _prevTx = -1;
        private int _prevNetTick = 0;
        private string _nvLuid = null;
        private double _nvTotal = 0;
        private int _luidAge = 1000;
        private readonly SysMonNvml _nvml = new SysMonNvml();

        public SysMonSampler()
        {
            InitCpu();
        }

        public void Dispose()
        {
            try { if (_cpuQ != IntPtr.Zero) { PdhCloseQuery(_cpuQ); _cpuQ = IntPtr.Zero; } } catch { }
            try { if (_gpuQ != IntPtr.Zero) { PdhCloseQuery(_gpuQ); _gpuQ = IntPtr.Zero; } } catch { }
        }

        private void InitCpu()
        {
            try
            {
                if (_cpuQ != IntPtr.Zero) { PdhCloseQuery(_cpuQ); _cpuQ = IntPtr.Zero; }
                if (PdhOpenQuery(null, IntPtr.Zero, out _cpuQ) == 0 &&
                    PdhAddEnglishCounter(_cpuQ, @"Processor Information(_Total)% Processor Utility", IntPtr.Zero, out _cpuC) == 0)
                { _cpuOk = true; PdhCollectQueryData(_cpuQ); return; }
                if (_cpuQ != IntPtr.Zero) { PdhCloseQuery(_cpuQ); _cpuQ = IntPtr.Zero; }
                if (PdhOpenQuery(null, IntPtr.Zero, out _cpuQ) == 0 &&
                    PdhAddEnglishCounter(_cpuQ, @"Processor(_Total)% Processor Time", IntPtr.Zero, out _cpuC) == 0)
                { _cpuOk = true; PdhCollectQueryData(_cpuQ); return; }
            }
            catch { }
            _cpuOk = false;
        }

        public double Cpu()
        {
            if (_cpuOk)
            {
                try
                {
                    if (PdhCollectQueryData(_cpuQ) == 0)
                    {
                        uint t; PDH_FMT_COUNTERVALUE v;
                        if (PdhGetFormattedCounterValue(_cpuC, PDH_FMT_DOUBLE, out t, out v) == 0)
                        {
                            double x = v.doubleValue;
                            if (x < 0) x = 0; if (x > 100) x = 100;
                            return x;
                        }
                    }
                }
                catch { }
            }
            long idle, kernel, user;
            if (!GetSystemTimes(out idle, out kernel, out user)) return -1;
            long di = idle - _pIdle, dk = kernel - _pKernel, du = user - _pUser;
            _pIdle = idle; _pKernel = kernel; _pUser = user;
            long total = dk + du;
            if (total <= 0) return -1;
            double busy = 100.0 * (total - di) / total;
            return Math.Max(0, Math.Min(100, busy));
        }

        public static void Ram(out ulong total, out ulong avail)
        {
            var m = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX)) };
            if (GlobalMemoryStatusEx(ref m)) { total = m.ullTotalPhys; avail = m.ullAvailPhys; }
            else { total = 0; avail = 0; }
        }

        public bool Vram(out double used, out double total)
        {
            used = 0; total = 0;
            if (_luidAge++ >= 20 || _nvLuid == null)
            {
                SysMonDxgi.FindNvidia(out _nvLuid, out _nvTotal);
                _luidAge = 0;
                if (_nvLuid == null) _gpuOk = false;
            }
            if (_nvLuid != null)
            {
                double ded;
                if (GpuDedicated(_nvLuid, out ded))
                {
                    double t = _nvTotal;
                    double nt, nu;
                    bool nvOk = _nvml.Query(out nu, out nt) && nt > 0;
                    if (nvOk) t = nt;
                    used = nvOk ? Math.Max(ded, nu) : ded;
                    total = t > 0 ? t : _nvTotal;
                    return total > 0;
                }
            }
            double u2, t2;
            if (_nvml.Query(out u2, out t2) && t2 > 0) { used = u2; total = t2; return true; }
            return false;
        }

        public int GpuUtil()
        {
            int u;
            return _nvml.QueryUtil(out u) ? u : -1;
        }

        public void NetSpeed(bool online, out double rxBps, out double txBps)
        {
            rxBps = 0; txBps = 0;
            if (!online) { _prevRx = -1; _prevTx = -1; return; }
            long rx = 0, tx = 0;
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback || ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    try
                    {
                        IPv4InterfaceStatistics st = ni.GetIPv4Statistics();
                        rx += st.BytesReceived;
                        tx += st.BytesSent;
                    }
                    catch { }
                }
            }
            catch { return; }
            int now = Environment.TickCount;
            if (_prevRx >= 0 && now != _prevNetTick)
            {
                double dt = Math.Max(0.2, unchecked(now - _prevNetTick) / 1000.0);
                if (rx >= _prevRx) rxBps = (rx - _prevRx) / dt;
                if (tx >= _prevTx) txBps = (tx - _prevTx) / dt;
            }
            _prevRx = rx; _prevTx = tx; _prevNetTick = now;
        }

        private bool GpuDedicated(string luid, out double val)
        {
            val = 0;
            try
            {
                if (!_gpuOk)
                {
                    if (_gpuQ != IntPtr.Zero) { PdhCloseQuery(_gpuQ); _gpuQ = IntPtr.Zero; }
                    if (PdhOpenQuery(null, IntPtr.Zero, out _gpuQ) != 0) return false;
                    if (PdhAddEnglishCounter(_gpuQ, @"GPU Adapter Memory(*)Dedicated Usage", IntPtr.Zero, out _gpuC) != 0) return false;
                    _gpuOk = true;
                }
                if (PdhCollectQueryData(_gpuQ) != 0) { _gpuOk = false; return false; }
                uint size = 0, count;
                uint r = PdhGetFormattedCounterArray(_gpuC, PDH_FMT_DOUBLE, ref size, out count, IntPtr.Zero);
                if (r != PDH_MORE_DATA || size == 0) return false;
                IntPtr buf = Marshal.AllocHGlobal((int)size);
                try
                {
                    r = PdhGetFormattedCounterArray(_gpuC, PDH_FMT_DOUBLE, ref size, out count, buf);
                    if (r != 0) return false;
                    int isz = Marshal.SizeOf(typeof(PDH_FMT_COUNTERVALUE_ITEM));
                    bool found = false;
                    for (uint i = 0; i < count; i++)
                    {
                        var it = (PDH_FMT_COUNTERVALUE_ITEM)Marshal.PtrToStructure(new IntPtr(buf.ToInt64() + i * isz), typeof(PDH_FMT_COUNTERVALUE_ITEM));
                        string name = Marshal.PtrToStringUni(it.szName);
                        if (name != null && name.StartsWith(luid, StringComparison.OrdinalIgnoreCase))
                        {
                            if (it.FmtValue.CStatus == 0 || it.FmtValue.CStatus == 1) { val += it.FmtValue.doubleValue; found = true; }
                        }
                    }
                    return found;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            catch { _gpuOk = false; return false; }
        }
    }

    internal static class SysMonDxgi
    {
        [DllImport("dxgi.dll")] private static extern int CreateDXGIFactory1(ref Guid riid, out IntPtr f);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int EnumAdapters1(IntPtr self, uint i, out IntPtr a);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetDesc1(IntPtr self, IntPtr desc);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate uint ReleaseD(IntPtr self);
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Desc
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Description;
            public uint VendorId, DeviceId, SubSysId, Revision;
            public UIntPtr DedicatedVideoMemory, DedicatedSystemMemory, SharedSystemMemory;
            public uint LuidLow; public int LuidHigh; public uint Flags;
        }
        private static IntPtr VT(IntPtr o, int i) { return Marshal.ReadIntPtr(Marshal.ReadIntPtr(o), i * IntPtr.Size); }
        private static void Rel(IntPtr o) { try { ((ReleaseD)Marshal.GetDelegateForFunctionPointer(VT(o, 2), typeof(ReleaseD)))(o); } catch { } }

        public static void FindNvidia(out string luid, out double total)
        {
            luid = null; total = 0;
            IntPtr f = IntPtr.Zero;
            try
            {
                Guid g = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
                if (CreateDXGIFactory1(ref g, out f) != 0) return;
                var en = (EnumAdapters1)Marshal.GetDelegateForFunctionPointer(VT(f, 12), typeof(EnumAdapters1));
                for (uint i = 0; ; i++)
                {
                    IntPtr a;
                    if (en(f, i, out a) != 0 || a == IntPtr.Zero) break;
                    try
                    {
                        var gd = (GetDesc1)Marshal.GetDelegateForFunctionPointer(VT(a, 10), typeof(GetDesc1));
                        IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Desc)));
                        try
                        {
                            if (gd(a, p) == 0)
                            {
                                var d = (Desc)Marshal.PtrToStructure(p, typeof(Desc));
                                bool nv = d.VendorId == 0x10DE || (d.Description ?? "").IndexOf("NVIDIA", StringComparison.OrdinalIgnoreCase) >= 0;
                                if (nv && (d.Flags & 2) == 0)
                                {
                                    luid = "luid_0x" + d.LuidHigh.ToString("x8") + "_0x" + d.LuidLow.ToString("x8");
                                    total = d.DedicatedVideoMemory.ToUInt64();
                                    return;
                                }
                            }
                        }
                        finally { Marshal.FreeHGlobal(p); }
                    }
                    finally { Rel(a); }
                }
            }
            catch { luid = null; }
            finally { if (f != IntPtr.Zero) Rel(f); }
        }
    }

    internal sealed class SysMonNvml
    {
        [DllImport("nvml.dll")] private static extern int nvmlInit_v2();
        [DllImport("nvml.dll")] private static extern int nvmlShutdown();
        [DllImport("nvml.dll")] private static extern int nvmlDeviceGetHandleByIndex_v2(uint i, out IntPtr h);
        [StructLayout(LayoutKind.Sequential)] private struct Mem2 { public uint version; public ulong total, reserved, free, used; }
        [StructLayout(LayoutKind.Sequential)] private struct UtilRates { public uint gpu; public uint memory; }
        [DllImport("nvml.dll")] private static extern int nvmlDeviceGetMemoryInfo_v2(IntPtr h, ref Mem2 m);
        [DllImport("nvml.dll")] private static extern int nvmlDeviceGetUtilizationRates(IntPtr h, out UtilRates u);
        private bool _inited = false;
        private IntPtr _dev = IntPtr.Zero;
        private DateTime _nextTry = DateTime.MinValue;

        public bool QueryUtil(out int gpuPct)
        {
            gpuPct = -1;
            try
            {
                if (!_inited || _dev == IntPtr.Zero) return false;
                UtilRates u;
                if (nvmlDeviceGetUtilizationRates(_dev, out u) != 0) return false;
                gpuPct = (int)Math.Min(100u, u.gpu);
                return true;
            }
            catch { return false; }
        }

        public bool Query(out double used, out double total)
        {
            used = 0; total = 0;
            try
            {
                if (!_inited)
                {
                    if (DateTime.UtcNow < _nextTry) return false;
                    _nextTry = DateTime.UtcNow.AddSeconds(30);
                    if (nvmlInit_v2() != 0) return false;
                    if (nvmlDeviceGetHandleByIndex_v2(0, out _dev) != 0) { nvmlShutdown(); return false; }
                    _inited = true;
                }
                var m = new Mem2 { version = (uint)(Marshal.SizeOf(typeof(Mem2)) | (2 << 24)) };
                if (nvmlDeviceGetMemoryInfo_v2(_dev, ref m) != 0) { try { nvmlShutdown(); } catch { } _inited = false; return false; }
                used = m.used; total = m.total;
                return true;
            }
            catch { _inited = false; _nextTry = DateTime.UtcNow.AddSeconds(30); return false; }
        }
    }

    internal sealed class SysMonHardwareLamps
    {
        public const int GREY = 0, RED = 1, GREEN = 2;
        public int Camera = RED, Mic = RED, Wifi = RED, Ethernet = RED, Bt = GREY, BtCount = 0;
        public bool Online = false;
        public string WifiText = "OFFLINE", EthText = "OFFLINE";

        [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);

        private static bool ConsentActive(string kind)
        {
            string rootPath = @"SoftwareMicrosoftWindowsCurrentVersionCapabilityAccessManagerConsentStore" + kind;
            try
            {
                using (RegistryKey root = Registry.CurrentUser.OpenSubKey(rootPath))
                {
                    if (root != null && ScanConsentKey(root)) return true;
                }
            }
            catch { }
            return false;
        }

        private static bool ScanConsentKey(RegistryKey key)
        {
            foreach (string subName in key.GetSubKeyNames())
            {
                try
                {
                    using (RegistryKey sub = key.OpenSubKey(subName))
                    {
                        if (sub == null) continue;
                        object startObj = sub.GetValue("LastUsedTimeStart");
                        object stopObj = sub.GetValue("LastUsedTimeStop");
                        if (startObj != null && stopObj != null)
                        {
                            long start = Convert.ToInt64(startObj);
                            long stop = Convert.ToInt64(stopObj);
                            if (start > 0 && stop == 0) return true;
                        }
                        if (string.Equals(subName, "NonPackaged", StringComparison.OrdinalIgnoreCase))
                        {
                            if (ScanConsentKey(sub)) return true;
                        }
                    }
                }
                catch { }
            }
            return false;
        }

        public void UpdatePrivacy()
        {
            Camera = ConsentActive("webcam") ? GREEN : RED;
            Mic = ConsentActive("microphone") ? GREEN : RED;
        }

        [ComImport, Guid("DCB00000-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
        private interface INetworkListManager
        {
            void _0(); void _1(); void _2(); void _3();
            bool IsConnectedToInternet { get; }
            bool IsConnected { get; }
        }

        private static bool IsRealEthernet(NetworkInterface ni)
        {
            if (ni.NetworkInterfaceType != NetworkInterfaceType.Ethernet &&
                ni.NetworkInterfaceType != NetworkInterfaceType.GigabitEthernet &&
                ni.NetworkInterfaceType != NetworkInterfaceType.FastEthernetT) return false;
            string d = ((ni.Description ?? "") + " " + (ni.Name ?? "")).ToLowerInvariant();
            if (d.Contains("bluetooth") || d.Contains("virtual") || d.Contains("hyper-v") ||
                d.Contains("loopback") || d.Contains("tap-") || d.Contains("wintun") ||
                d.Contains("vpn") || d.Contains("zerotier") || d.Contains("tailscale") ||
                d.Contains("vmware") || d.Contains("vbox")) return false;
            return true;
        }

        private static bool IsRealWifi(NetworkInterface ni)
        {
            if (ni.NetworkInterfaceType != NetworkInterfaceType.Wireless80211) return false;
            string d = ((ni.Description ?? "") + " " + (ni.Name ?? "")).ToLowerInvariant();
            if (d.Contains("virtual") || d.Contains("wi-fi direct")) return false;
            return true;
        }

        public void UpdateNet()
        {
            bool wifiUp = false, ethUp = false, inet = false;
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (IsRealWifi(ni)) wifiUp = true;
                    else if (IsRealEthernet(ni)) ethUp = true;
                }
            }
            catch { }
            try
            {
                Type t = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"));
                object o = Activator.CreateInstance(t);
                try { inet = ((INetworkListManager)o).IsConnectedToInternet; }
                finally { Marshal.FinalReleaseComObject(o); }
            }
            catch { inet = wifiUp || ethUp; }

            Online = inet && (wifiUp || ethUp);
            if (!Online)
            {
                Wifi = RED; Ethernet = RED;
                WifiText = "OFFLINE"; EthText = "OFFLINE";
            }
            else
            {
                Wifi = wifiUp ? GREEN : RED; WifiText = wifiUp ? "ON" : "OFF";
                Ethernet = ethUp ? GREEN : RED; EthText = ethUp ? "ON" : "OFF";
            }
        }

        [StructLayout(LayoutKind.Sequential)] private struct BLUETOOTH_FIND_RADIO_PARAMS { public int dwSize; }
        [StructLayout(LayoutKind.Sequential)]
        private struct BLUETOOTH_DEVICE_SEARCH_PARAMS
        {
            public int dwSize, fReturnAuthenticated, fReturnRemembered, fReturnUnknown, fReturnConnected, fIssueInquiry;
            public byte cTimeoutMultiplier;
            public IntPtr hRadio;
        }
        [StructLayout(LayoutKind.Sequential)] private struct SYSTEMTIME { public ushort y, m, dow, d, h, min, s, ms; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct BLUETOOTH_DEVICE_INFO
        {
            public int dwSize; public ulong Address; public uint ulClassofDevice;
            public int fConnected, fRemembered, fAuthenticated;
            public SYSTEMTIME stLastSeen, stLastUsed;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 248)] public string szName;
        }
        [DllImport("BluetoothAPIs.dll", SetLastError = true)] private static extern IntPtr BluetoothFindFirstRadio(ref BLUETOOTH_FIND_RADIO_PARAMS p, out IntPtr radio);
        [DllImport("BluetoothAPIs.dll")] private static extern bool BluetoothFindRadioClose(IntPtr h);
        [DllImport("BluetoothAPIs.dll", SetLastError = true)] private static extern IntPtr BluetoothFindFirstDevice(ref BLUETOOTH_DEVICE_SEARCH_PARAMS p, ref BLUETOOTH_DEVICE_INFO info);
        [DllImport("BluetoothAPIs.dll", SetLastError = true)] private static extern bool BluetoothFindNextDevice(IntPtr h, ref BLUETOOTH_DEVICE_INFO info);
        [DllImport("BluetoothAPIs.dll")] private static extern bool BluetoothFindDeviceClose(IntPtr h);

        public void UpdateBt()
        {
            var rp = new BLUETOOTH_FIND_RADIO_PARAMS { dwSize = Marshal.SizeOf(typeof(BLUETOOTH_FIND_RADIO_PARAMS)) };
            IntPtr radio;
            IntPtr rh = BluetoothFindFirstRadio(ref rp, out radio);
            if (rh == IntPtr.Zero) { Bt = GREY; BtCount = 0; return; }
            BluetoothFindRadioClose(rh);
            CloseHandle(radio);

            var connected = new HashSet<ulong>();
            var sp = new BLUETOOTH_DEVICE_SEARCH_PARAMS
            {
                dwSize = Marshal.SizeOf(typeof(BLUETOOTH_DEVICE_SEARCH_PARAMS)),
                fReturnAuthenticated = 1, fReturnRemembered = 1, fReturnUnknown = 0,
                fReturnConnected = 1, fIssueInquiry = 0, cTimeoutMultiplier = 1, hRadio = IntPtr.Zero
            };
            var di = new BLUETOOTH_DEVICE_INFO { dwSize = Marshal.SizeOf(typeof(BLUETOOTH_DEVICE_INFO)) };
            IntPtr dh = BluetoothFindFirstDevice(ref sp, ref di);
            if (dh != IntPtr.Zero)
            {
                do
                {
                    if (di.fConnected != 0) connected.Add(di.Address);
                    di = new BLUETOOTH_DEVICE_INFO { dwSize = Marshal.SizeOf(typeof(BLUETOOTH_DEVICE_INFO)) };
                }
                while (BluetoothFindNextDevice(dh, ref di));
                BluetoothFindDeviceClose(dh);
            }
            int ble = 0;
            try { ble = SysMonBle.Count(); } catch { }
            BtCount = connected.Count + ble;
            Bt = BtCount > 0 ? GREEN : RED;
        }
    }

    internal static class SysMonBle
    {
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] private static extern int CM_Get_Device_Interface_List_Size(out uint len, ref Guid cls, string devId, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] private static extern int CM_Get_Device_Interface_List(ref Guid cls, string devId, char[] buf, uint len, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] private static extern int CM_Locate_DevNode(out uint dev, string id, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] private static extern int CM_Get_DevNode_Status(out uint status, out uint problem, uint dev, uint flags);

        public static int Count()
        {
            Guid g = new Guid("781aee18-7733-4ce4-add0-91f41c67b592");
            uint len;
            if (CM_Get_Device_Interface_List_Size(out len, ref g, null, 0) != 0 || len <= 1) return 0;
            char[] buf = new char[len];
            if (CM_Get_Device_Interface_List(ref g, null, buf, len, 0) != 0) return 0;
            int n = 0;
            foreach (string path in new string(buf).Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string s = path;
                if (s.StartsWith(@"\\?\")) s = s.Substring(4);
                int cut = s.LastIndexOf("#{", StringComparison.Ordinal);
                if (cut > 0) s = s.Substring(0, cut);
                string id = s.Replace('#', '\\');
                uint dev, st, prob;
                if (CM_Locate_DevNode(out dev, id, 0) == 0 && CM_Get_DevNode_Status(out st, out prob, dev, 0) == 0)
                {
                    if ((st & 0x8) != 0) n++; // DN_STARTED
                }
            }
            return n;
        }
    }
}
