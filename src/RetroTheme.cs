using System;
using System.Drawing;
using System.Windows.Forms;

namespace HashaGoAiManager
{
    public static class RetroColors
    {
        public static readonly Color Bg = Color.FromArgb(192, 192, 192);          // #C0C0C0 Win95 silver-gray
        public static readonly Color PanelBg = Color.FromArgb(196, 196, 196);     // #C4C4C4
        public static readonly Color Highlight = Color.White;                      // #FFFFFF
        public static readonly Color Shadow = Color.FromArgb(128, 128, 128);       // #808080
        public static readonly Color DarkShadow = Color.FromArgb(40, 40, 40);      // #282828
        public static readonly Color TealActive = Color.FromArgb(13, 79, 79);      // #0D4F4F HashaGO deep teal
        public static readonly Color CrtBg = Color.FromArgb(12, 20, 16);           // #0C1410 CRT terminal
        public static readonly Color CrtGreen = Color.FromArgb(51, 255, 102);      // #33FF66 HashaGO green
        public static readonly Color CrtText = Color.FromArgb(214, 242, 222);      // Soft phosphor light green
        public static readonly Color BadgeYellow = Color.FromArgb(247, 232, 158);  // #F7E89E Needs review
        public static readonly Color BadgeMint = Color.FromArgb(200, 245, 208);    // #C8F5D0 Clean
        public static readonly Color BtnBlush = Color.FromArgb(242, 198, 198);     // #F2C6C6 Block all AI (idle)
        public static readonly Color LockdownRed = Color.FromArgb(185, 28, 28);    // #B91C1C Active Lockdown
        public static readonly Color LockdownBanner = Color.FromArgb(153, 27, 27); // #991B1B Banner
        public static readonly Color GridBg = Color.FromArgb(245, 245, 245);
        public static readonly Color TextDark = Color.FromArgb(18, 18, 18);
        public static readonly Color TextMuted = Color.FromArgb(65, 65, 65);
    }

    public class BevelPanel : Panel
    {
        public bool Inset { get; set; }

        public BevelPanel()
        {
            BackColor = RetroColors.Bg;
            DoubleBuffered = true;
            ResizeRedraw = true;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            int w = Width - 1;
            int h = Height - 1;
            Color tl = Inset ? RetroColors.Shadow : RetroColors.Highlight;
            Color br = Inset ? RetroColors.Highlight : RetroColors.DarkShadow;
            Color brIn = Inset ? RetroColors.Bg : RetroColors.Shadow;

            using (var pTL = new Pen(tl))
            using (var pBR = new Pen(br))
            using (var pBRIn = new Pen(brIn))
            {
                g.DrawLine(pTL, 0, 0, w, 0);
                g.DrawLine(pTL, 0, 0, 0, h);
                g.DrawLine(pBR, 0, h, w, h);
                g.DrawLine(pBR, w, 0, w, h);
                g.DrawLine(pBRIn, 1, h - 1, w - 1, h - 1);
                g.DrawLine(pBRIn, w - 1, 1, w - 1, h - 1);
            }
        }
    }

    public class RetroButton : Button
    {
        public bool IsActiveTab { get; set; }
        private Font _fitFont;
        private string _fitKey;

        public RetroButton()
        {
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            BackColor = RetroColors.Bg;
            ForeColor = RetroColors.TextDark;
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);
            Cursor = Cursors.Hand;
            DoubleBuffered = true;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            Color bg = IsActiveTab ? RetroColors.TealActive : BackColor;
            Color fg = IsActiveTab ? Color.White : ForeColor;

            using (var br = new SolidBrush(bg))
                g.FillRectangle(br, ClientRectangle);

            int w = Width - 1;
            int h = Height - 1;
            Color tl = IsActiveTab ? RetroColors.DarkShadow : RetroColors.Highlight;
            Color brCol = IsActiveTab ? RetroColors.Highlight : RetroColors.DarkShadow;
            Color brIn = IsActiveTab ? RetroColors.TealActive : RetroColors.Shadow;

            using (var pTL = new Pen(tl))
            using (var pBR = new Pen(brCol))
            using (var pBRIn = new Pen(brIn))
            {
                g.DrawLine(pTL, 0, 0, w, 0);
                g.DrawLine(pTL, 0, 0, 0, h);
                g.DrawLine(pBR, 0, h, w, h);
                g.DrawLine(pBR, w, 0, w, h);
                g.DrawLine(pBRIn, 1, h - 1, w - 1, h - 1);
                g.DrawLine(pBRIn, w - 1, 1, w - 1, h - 1);
            }

            var flags = TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
            if (TextAlign == ContentAlignment.MiddleLeft) flags |= TextFormatFlags.Left;
            else flags |= TextFormatFlags.HorizontalCenter;

            int pad = TextAlign == ContentAlignment.MiddleLeft ? 6 : 3;
            var rect = new Rectangle(Padding.Left + pad, 0, Math.Max(10, Width - Padding.Left - Padding.Right - 2 * pad), Height);
            TextRenderer.DrawText(g, Text, FittedFont(g, rect.Width), rect, fg, flags);
        }

        /// <summary>Shrinks the font (down to 75%) when the label would otherwise be clipped, e.g. at high DPI.</summary>
        private Font FittedFont(Graphics g, int maxWidth)
        {
            string key = Text + "|" + maxWidth + "|" + Font.Size + "|" + (int)Font.Style;
            if (key == _fitKey) return _fitFont ?? Font;
            _fitKey = key;
            if (_fitFont != null) { _fitFont.Dispose(); _fitFont = null; }
            var mf = TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix;
            var big = new Size(int.MaxValue, int.MaxValue);
            if (TextRenderer.MeasureText(g, Text, Font, big, mf).Width <= maxWidth) return Font;
            float min = Font.Size * 0.75f;
            for (float s = Font.Size - 0.25f; s >= min - 0.01f; s -= 0.25f)
            {
                if (_fitFont != null) _fitFont.Dispose();
                _fitFont = new Font(Font.FontFamily, s, Font.Style, Font.Unit);
                if (TextRenderer.MeasureText(g, Text, _fitFont, big, mf).Width <= maxWidth) break;
            }
            return _fitFont ?? Font;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _fitFont != null) { _fitFont.Dispose(); _fitFont = null; _fitKey = null; }
            base.Dispose(disposing);
        }
    }

    /// <summary>Win95 metric card. v2.1.1: optionally clickable (hand cursor, hover/pressed bevel, tooltip).</summary>
    public class MetricCard : BevelPanel
    {
        private readonly Label _lblTitle;
        private readonly Label _lblValue;
        private bool _clickable;
        private bool _hover;
        private bool _pressed;
        private ToolTip _tip;

        public event EventHandler CardClicked;

        public string Title { get { return _lblTitle.Text; } }
        public string ValueText { get { return _lblValue.Text; } }

        public MetricCard(string title)
        {
            Padding = new Padding(8, 4, 6, 4);
            var titleFont = new Font("Segoe UI", 9f, FontStyle.Regular);
            _lblTitle = new Label
            {
                Text = title,
                Dock = DockStyle.Top,
                Height = Math.Max(20, titleFont.Height + 2),
                AutoEllipsis = true,
                UseMnemonic = false,
                Font = titleFont,
                ForeColor = RetroColors.TextDark,
                BackColor = Color.Transparent
            };
            _lblValue = new Label
            {
                Text = "0",
                Dock = DockStyle.Fill,
                Font = new Font("Segoe UI", 16f, FontStyle.Bold),
                ForeColor = RetroColors.TextDark,
                BackColor = Color.Transparent,
                TextAlign = ContentAlignment.MiddleLeft
            };
            Controls.Add(_lblValue);
            Controls.Add(_lblTitle);
        }

        public void SetValue(int val, Color? accent = null)
        {
            _lblValue.Text = val.ToString();
            _lblValue.ForeColor = accent ?? RetroColors.TextDark;
        }

        public void SetText(string text, Color? accent = null)
        {
            _lblValue.Text = text;
            _lblValue.ForeColor = accent ?? RetroColors.TextDark;
        }

        /// <summary>Makes the card and every child label clickable.</summary>
        public void MakeClickable(string tooltip)
        {
            _clickable = true;
            Cursor = Cursors.Hand;
            _tip = new ToolTip { InitialDelay = 300, ReshowDelay = 100, AutoPopDelay = 6000 };
            Wire(this, tooltip);
            foreach (Control c in Controls) Wire(c, tooltip);
            ControlAdded += (s, e) => { if (_clickable) Wire(e.Control, tooltip); };
        }

        private void Wire(Control c, string tooltip)
        {
            c.Cursor = Cursors.Hand;
            if (_tip != null) _tip.SetToolTip(c, tooltip);
            c.MouseEnter -= OnAnyEnter; c.MouseEnter += OnAnyEnter;
            c.MouseLeave -= OnAnyLeave; c.MouseLeave += OnAnyLeave;
            c.MouseDown -= OnAnyDown; c.MouseDown += OnAnyDown;
            c.MouseUp -= OnAnyUp; c.MouseUp += OnAnyUp;
            c.Click -= OnAnyClick; c.Click += OnAnyClick;
        }

        private void OnAnyEnter(object s, EventArgs e) { _hover = true; Invalidate(); }
        private void OnAnyLeave(object s, EventArgs e)
        {
            // Leaving a child label into the card itself should keep hover state.
            if (ClientRectangle.Contains(PointToClient(Cursor.Position))) return;
            _hover = false; _pressed = false; Invalidate();
        }
        private void OnAnyDown(object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left) { _pressed = true; Invalidate(); } }
        private void OnAnyUp(object s, MouseEventArgs e) { _pressed = false; Invalidate(); }
        private void OnAnyClick(object s, EventArgs e)
        {
            var me = e as MouseEventArgs;
            if (me != null && me.Button != MouseButtons.Left) return;
            var h = CardClicked;
            if (h != null) h(this, EventArgs.Empty);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            if (_clickable && _hover && !_pressed)
            {
                using (var b = new SolidBrush(Color.FromArgb(212, 212, 212)))
                    e.Graphics.FillRectangle(b, ClientRectangle);
            }
            else if (_clickable && _pressed)
            {
                using (var b = new SolidBrush(Color.FromArgb(176, 176, 176)))
                    e.Graphics.FillRectangle(b, ClientRectangle);
            }

            bool savedInset = Inset;
            if (_clickable && _pressed) Inset = true;
            base.OnPaint(e);
            Inset = savedInset;

            if (_clickable && _hover && !_pressed)
            {
                // Brighter outer bevel highlight on hover.
                using (var pen = new Pen(Color.White, 2))
                    e.Graphics.DrawRectangle(pen, 1, 1, Math.Max(1, Width - 3), Math.Max(1, Height - 3));
                using (var pen = new Pen(RetroColors.TealActive))
                    e.Graphics.DrawRectangle(pen, 3, 3, Math.Max(1, Width - 7), Math.Max(1, Height - 7));
            }
        }
    }
}
