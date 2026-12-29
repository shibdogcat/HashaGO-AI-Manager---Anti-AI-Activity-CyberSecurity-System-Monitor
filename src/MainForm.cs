using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace HashaGoAiManager
{
    public partial class MainForm : Form
    {
        private readonly string _baseDir;
        private readonly SignatureDb _sigs;
        private readonly PolicyEngine _policy;
        private readonly AuditLog _audit;
        private readonly ProcessGuard _procGuard;
        private readonly NetworkGuard _netGuard;
        private readonly ShadowAiScanner _shadowScanner;
        private readonly ModelScanner _modelScanner;
        private readonly McpAuditor _mcpAuditor;
        private readonly BehaviorRules _behaviorRules;
        private readonly PersistenceAuditor _persistAuditor;
        private readonly ThreatEngine _threatEngine;
        private readonly LockdownEnforcer _enforcer;

        private ScanReport _lastReport = new ScanReport { ScannedAt = DateTime.Now };
        private readonly Timer _pollTimer = new Timer();
        private readonly ScanScheduler _scheduler = new ScanScheduler();
        private readonly ThreatLogger _threatLogger = new ThreatLogger();
        private readonly AdminGate _adminGate = new AdminGate();
        private static readonly Font BannerFontBold = new Font("Segoe UI", 9f, FontStyle.Bold);
        private static readonly Font BannerFontRegular = new Font("Segoe UI", 9f, FontStyle.Regular);
        private bool _slowScanDone;
        private string _stickyStatus;
        private bool _exiting;
        private bool _loadWarningShown;
        private bool _auditVerifyBusy;
        private bool _integrityBusy;
        private AuditVerifyResult _lastVerify;
        private List<AuditEntry> _lastAuditEntries;
        private List<BehaviorAlert> _eventLogAlerts = new List<BehaviorAlert>();
        private readonly List<ModelScanFinding> _manualModels = new List<ModelScanFinding>();
        private RetroButton _btnAcceptPolicy;
        private string _activeTab = "Översikt";

        private NotifyIcon _trayIcon;
        private ToolStripMenuItem _miTrayHud;
        private SysMonHudForm _sysMonHud;
        private RetroButton _btnHudToggle;
        private bool _allowClose = false;

        // Header & Banner controls
        private Label _lblSubtitle;
        private Label _lblPolicyBadge;
        private Label _lblFackBadge;
        private BevelPanel _bannerPanel;
        private Label _lblBanner;
        private Label _lblStatusLeft;
        private Label _lblStatusRight;

        // Navigation
        private readonly Dictionary<string, RetroButton> _navButtons = new Dictionary<string, RetroButton>();
        private Panel _contentHost;
        private readonly Dictionary<string, Control> _pages = new Dictionary<string, Control>();

        // Overview controls
        private Label _lblCrtTitle;
        private TextBox _txtCrt;
        private MetricCard _cardPoster, _cardTrovardiga, _cardOkanda, _cardOsakra, _cardHogrisk, _cardFjarr;
        private RetroButton _btnLockdown;
        private ListBox _lstAlerts;

        // v2.1.1: clickable status boxes -> filtered list page
        private string _cardFilterKey;
        private Label _lblFilterBanner;
        private DataGridView _gridFilter;
        private bool _lockdownBusy;
        private readonly List<RetroButton> _lockdownButtons = new List<RetroButton>();

        // Grids & Page controls
        private DataGridView _gridProcs, _gridNet, _gridModels, _gridMcp, _gridShadow, _gridBehavior;
        private DataGridView _gridWinAi, _gridRemote, _gridPersist, _gridExtensions, _gridRules, _gridLog;
        private TextBox _txtSearchProcs, _txtBaselineInfo, _txtChangelog, _txtAbout, _txtExportStatus;
        private Label _lblLogVerify, _lblRulesHeader, _lblPolicyIntegrity, _lblNetSummary;
        private CheckBox _chkAutoBlock, _chkStartWin, _chkToastOsaker, _chkToastHigh, _chkTerminateLock;
        private CheckBox _chkBlockDoh, _chkBlockAiIps, _chkEventLogBehavior, _chkShowHud;
        private NumericUpDown _numPoll;

        public MainForm(string baseDir)
        {
            _baseDir = baseDir;
            Directory.CreateDirectory(_baseDir);

            _sigs = new SignatureDb();
            _sigs.LoadExternalToml(Path.Combine(_baseDir, "signatures.toml"));
            _policy = new PolicyEngine(_baseDir);
            _audit = new AuditLog(_baseDir);
            _threatLogger.EnablePersistence(_baseDir);
            _procGuard = new ProcessGuard(_sigs, _policy);
            _netGuard = new NetworkGuard(_sigs, _policy);
            _shadowScanner = new ShadowAiScanner();
            _modelScanner = new ModelScanner(_baseDir);
            _mcpAuditor = new McpAuditor(_baseDir);
            _behaviorRules = new BehaviorRules();
            _persistAuditor = new PersistenceAuditor();
            _threatEngine = new ThreatEngine(_baseDir);
            _enforcer = new LockdownEnforcer(_sigs, _policy, _procGuard, _audit);

            Text = AppMeta.Name + " v" + AppMeta.Version;
            Size = new Size(1220, 790);
            MinimumSize = new Size(1020, 680);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = RetroColors.Bg;
            ForeColor = RetroColors.TextDark;
            Font = new Font("Segoe UI", 9f);
            KeyPreview = true;
            KeyDown += MainForm_KeyDown;
            FormClosing += MainForm_FormClosing;

            InitNetShield();
            InitSiem();
            LoadIconsAndTray();
            BuildLayout();
            InitSysMonHud();
            SwitchTab("Översikt");

            _audit.Append("system", "APP_START", AppMeta.Name, "Startade v" + AppMeta.Version + " (Regler " + AppMeta.RulesVersion + ", Admin=" + LockdownEnforcer.IsElevated() + ")");

            _pollTimer.Interval = Math.Max(2, _policy.Settings.PollSecs) * 1000;
            _pollTimer.Tick += async (s, e) => await RunScanAsync(false);
            _pollTimer.Start();

            string warn = GetPolicyWarning();
            if (warn != null)
            {
                _audit.Append("policy", _policy.TamperDetected ? "POLICY_TAMPER" : "POLICY_LOAD_WARNING", "POLICY", warn.Replace("\n", " | "));
                _txtCrt.Text = "!! VARNING:   " + warn.Replace("\n", "\r\n!! VARNING:   ") + "\r\n" + _txtCrt.Text;
                ApplyPolicyWarningToStatus();
            }

            Shown += async (s, e) =>
            {
                var first = RunScanAsync(true);
                ProcessPendingRemoteOrder();
                ShowPolicyWarningOnce();
                await first;
            };
        }

        private void LoadIconsAndTray()
        {
            Icon appIcon = null;
            string icoPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "hashago-ai-manager.ico");
            if (!File.Exists(icoPath)) icoPath = Path.Combine(_baseDir, "hashago-ai-manager.ico");
            if (File.Exists(icoPath))
            {
                try { appIcon = new Icon(icoPath); } catch { }
            }
            if (appIcon != null) Icon = appIcon;

            var trayMenu = new ContextMenuStrip();
            trayMenu.Items.Add("Öppna HashaGO-AI Manager v" + AppMeta.Version, null, (s, e) => RestoreFromTray());
            _miTrayHud = new ToolStripMenuItem("Visa/Dölj Systemmonitor (HUD)", null, (s, e) => ToggleSysMonHud());
            trayMenu.Items.Add(_miTrayHud);
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add("Blockera all AI (Total tillfällig låsning)", null, async (s, e) => await ToggleTotalLockdownAsync(true));
            trayMenu.Items.Add("Avsluta Total AI-låsning (Återställ)", null, async (s, e) => await ToggleTotalLockdownAsync(false));
            trayMenu.Items.Add("Skanna nu", null, async (s, e) => await RunScanAsync(true));
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add("Avsluta helt", null, (s, e) => { if (!RequireAdminAuthIfEnabled("Avsluta HashaGO-AI Manager", AdminGate.ExitApp)) return; _allowClose = true; Close(); });

            _trayIcon = new NotifyIcon
            {
                Icon = appIcon ?? SystemIcons.Shield,
                Text = AppMeta.Name + " v" + AppMeta.Version,
                ContextMenuStrip = trayMenu,
                Visible = true
            };
            _trayIcon.DoubleClick += (s, e) => RestoreFromTray();
            _trayIcon.BalloonTipClicked += (s, e) => RestoreFromTray();
        }

        private void RestoreFromTray()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        private void MainForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            if (!_allowClose && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                _trayIcon.ShowBalloonTip(2500, AppMeta.Name + " v" + AppMeta.Version,
                    "Fortsätter övervaka i systemfältet (0% telemetri). Dubbelklicka på ikonen för att öppna.", ToolTipIcon.Info);
                return;
            }
            // Andra stängningsförsök (utom Windows-avstängning) kräver också behörighet.
            if (!_allowClose && (e.CloseReason == CloseReason.TaskManagerClosing || e.CloseReason == CloseReason.None)
                && !RequireAdminAuthIfEnabled("Avsluta HashaGO-AI Manager", AdminGate.ExitApp))
            {
                e.Cancel = true;
                return;
            }
            _exiting = true;
            _pollTimer.Stop();
            SiemShutdown();
            if (_clusterManager != null) { try { _clusterManager.Dispose(); } catch { } }
            if (_sysMonHud != null) { try { _sysMonHud.Close(); _sysMonHud.Dispose(); } catch { } _sysMonHud = null; }
            if (_trayIcon != null) { _trayIcon.Visible = false; _trayIcon.Dispose(); }
            _audit.Append("system", "APP_EXIT", AppMeta.Name, "Programmet avslutades normalt.");
        }

        private void MainForm_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.KeyCode == Keys.F5)
            {
                e.Handled = true;
                var _ = RunScanAsync(true);
            }
            else if (e.KeyCode == Keys.Oem2 || (e.Control && e.KeyCode == Keys.F))
            {
                SwitchTab("Processer");
                if (_txtSearchProcs != null) _txtSearchProcs.Focus();
            }
        }

        private Image LoadLogoImage()
        {
            string[] candidates =
            {
                Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "hashago-ai-manager-logo.jpg"),
                Path.Combine(_baseDir, "hashago-ai-manager-logo.jpg")
            };
            foreach (var c in candidates)
            {
                if (File.Exists(c))
                {
                    try { using (var fs = File.OpenRead(c)) return Image.FromStream(fs); } catch { }
                }
            }
            return null;
        }

        private void BuildLayout()
        {
            // 1. HEADER BAR
            var header = new BevelPanel { Dock = DockStyle.Top, Height = 64, Padding = new Padding(10, 6, 10, 6) };

            var picSmall = new PictureBox
            {
                Location = new Point(10, 8),
                Size = new Size(46, 46),
                SizeMode = PictureBoxSizeMode.Zoom,
                BorderStyle = BorderStyle.FixedSingle,
                Image = LoadLogoImage(),
                BackColor = RetroColors.CrtBg
            };
            header.Controls.Add(picSmall);

            var lblTitle = new Label
            {
                Text = AppMeta.Name,
                Location = new Point(66, 8),
                AutoSize = true,
                Font = new Font("Segoe UI", 14.5f, FontStyle.Bold),
                ForeColor = RetroColors.TextDark
            };
            header.Controls.Add(lblTitle);

            var lblVerBadge = new Label
            {
                Text = "v" + AppMeta.Version,
                Location = new Point(338, 13),
                AutoSize = true,
                BackColor = RetroColors.TealActive,
                ForeColor = Color.White,
                Font = new Font("Consolas", 8.5f, FontStyle.Bold),
                Padding = new Padding(5, 2, 5, 2)
            };
            header.Controls.Add(lblVerBadge);

            var lblRulesBadge = new Label
            {
                Text = "Regler " + AppMeta.RulesVersion,
                Location = new Point(408, 13),
                AutoSize = true,
                BackColor = RetroColors.PanelBg,
                ForeColor = RetroColors.TextDark,
                Font = new Font("Consolas", 8f, FontStyle.Regular),
                Padding = new Padding(5, 2, 5, 2)
            };
            header.Controls.Add(lblRulesBadge);

            _lblSubtitle = new Label
            {
                Text = "Övervakar · Policy: Tillåt allt · " + AppMeta.Edition,
                Location = new Point(68, 36),
                AutoSize = true,
                Font = new Font("Segoe UI", 9f),
                ForeColor = RetroColors.TextMuted,
                UseMnemonic = false
            };
            header.Controls.Add(_lblSubtitle);

            var rightFlow = new FlowLayoutPanel
            {
                Dock = DockStyle.Right,
                Width = 540,
                FlowDirection = FlowDirection.RightToLeft,
                Padding = new Padding(0, 10, 4, 0),
                BackColor = Color.Transparent
            };

            var btnRefresh = new RetroButton
            {
                Text = "Uppdatera",
                Size = new Size(92, 30),
                Font = new Font("Segoe UI", 9f),
                Margin = new Padding(6, 0, 0, 0)
            };
            btnRefresh.Click += async (s, e) => await RunScanAsync(true);

            _lblFackBadge = new Label
            {
                Text = "Fack: Skannar...",
                AutoSize = false,
                Size = new Size(150, 30),
                TextAlign = ContentAlignment.MiddleCenter,
                BackColor = RetroColors.BadgeMint,
                ForeColor = RetroColors.TextDark,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                Margin = new Padding(6, 0, 0, 0)
            };

            _lblPolicyBadge = new Label
            {
                Text = "TILLÅT ALLT",
                AutoSize = false,
                Size = new Size(124, 30),
                TextAlign = ContentAlignment.MiddleCenter,
                BackColor = Color.White,
                ForeColor = RetroColors.TextDark,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                Margin = new Padding(6, 0, 0, 0)
            };

            _btnHudToggle = new RetroButton
            {
                Text = _policy.Settings.ShowSysMonHud ? "HUD: PÅ" : "HUD: AV",
                Size = new Size(82, 30),
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                BackColor = _policy.Settings.ShowSysMonHud ? RetroColors.BadgeMint : RetroColors.PanelBg,
                Margin = new Padding(6, 0, 0, 0)
            };
            _btnHudToggle.Click += (s, e) => ToggleSysMonHud();
            rightFlow.Controls.Add(btnRefresh);
            rightFlow.Controls.Add(_btnHudToggle);
            rightFlow.Controls.Add(_lblFackBadge);
            rightFlow.Controls.Add(_lblPolicyBadge);
            header.Controls.Add(rightFlow);

            // 2. POLICY / LOCKDOWN BANNER
            _bannerPanel = new BevelPanel { Dock = DockStyle.Top, Height = 34, Padding = new Padding(12, 6, 12, 6) };
            _lblBanner = new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 9f),
                Text = "Standardpolicy: Tillåt allt. Appen upptäcker, klassar och varnar. 'Blockera all AI' blockerar tillfälligt ALL AI — inklusive tillåten/vitlistad AI."
            };
            _bannerPanel.Controls.Add(_lblBanner);

            // 3. STATUS BAR
            var statusBar = new BevelPanel { Dock = DockStyle.Bottom, Height = 26, Inset = true, Padding = new Padding(8, 2, 8, 2) };
            _lblStatusLeft = new Label
            {
                Dock = DockStyle.Left,
                Width = 650,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 8.5f),
                Text = "Initierar skyddsmotor v" + AppMeta.Version + "..."
            };
            _lblStatusRight = new Label
            {
                Dock = DockStyle.Right,
                Width = 500,
                TextAlign = ContentAlignment.MiddleRight,
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = RetroColors.TextMuted,
                Text = "v" + AppMeta.Version + " · Regler " + AppMeta.RulesVersion + " · 0% telemetri · / söker · F5 uppdaterar"
            };
            statusBar.Controls.Add(_lblStatusLeft);
            statusBar.Controls.Add(_lblStatusRight);

            // 4. MAIN BODY (SIDEBAR + CONTENT)
            var body = new Panel { Dock = DockStyle.Fill, BackColor = RetroColors.Bg, Padding = new Padding(6) };

            var sidebar = new BevelPanel { Dock = DockStyle.Left, Width = 184, Padding = new Padding(6), AutoScroll = true };
            string[] tabs =
            {
                "Översikt", "Processer", "Nätverk", "Nätverksskydd", SiemTab, "Modeller & MCP", "Beteende (Sigma)",
                "Windows-AI", "Fjärråtkomst", "Persistens", "Baslinje", "Regler",
                "Logg (SIEM)", "Andra enheter", "Inställningar", "Uppdateringslogg", "Om"
            };

            int y = 6;
            foreach (string t in tabs)
            {
                string tabName = t;
                var btn = new RetroButton
                {
                    Text = tabName,
                    Location = new Point(6, y),
                    Size = new Size(166, 25),
                    Font = new Font("Segoe UI", 8.7f),
                    TextAlign = ContentAlignment.MiddleLeft
                };
                btn.Click += (s, e) => SwitchTab(tabName);
                sidebar.Controls.Add(btn);
                _navButtons[tabName] = btn;
                y += 28;
            }

            _contentHost = new BevelPanel { Dock = DockStyle.Fill, Inset = true, Padding = new Padding(10), AutoScroll = true };

            body.Controls.Add(_contentHost);
            body.Controls.Add(new Panel { Dock = DockStyle.Left, Width = 6, BackColor = RetroColors.Bg });
            body.Controls.Add(sidebar);

            Controls.Add(body);
            Controls.Add(statusBar);
            Controls.Add(_bannerPanel);
            Controls.Add(header);

            // Build all pages
            _pages["Översikt"] = BuildOverviewPage();
            _pages["Processer"] = BuildProcessesPage();
            _pages["Nätverk"] = BuildNetworkPage();
            _pages["Nätverksskydd"] = BuildNetShieldPage();
            _pages[SiemTab] = BuildSiemPage();
            _pages["Modeller & MCP"] = BuildModelsAndMcpPage();
            _pages["Beteende (Sigma)"] = BuildBehaviorPage();
            _pages["Windows-AI"] = BuildWindowsAiPage();
            _pages["Fjärråtkomst"] = BuildRemotePage();
            _pages["Persistens"] = BuildPersistencePage();
            _pages["Baslinje"] = BuildBaselinePage();
            _pages["Regler"] = BuildRulesPage();
            _pages["Logg (SIEM)"] = BuildLogPage();
            _pages["Andra enheter"] = BuildMultiDevicePage();
            _pages["Inställningar"] = BuildSettingsPage();
            _pages["Uppdateringslogg"] = BuildChangelogPage();
            _pages["Om"] = BuildAboutPage();
            _pages["Filterlista"] = BuildFilterPage();

            foreach (var p in _pages.Values)
            {
                p.Dock = DockStyle.Fill;
                p.Visible = false;
                _contentHost.Controls.Add(p);
            }
        }

        private void SwitchTab(string tab)
        {
            _activeTab = tab;
            foreach (var kv in _navButtons)
            {
                kv.Value.IsActiveTab = kv.Key == tab;
                kv.Value.Invalidate();
            }
            foreach (var kv in _pages)
                kv.Value.Visible = kv.Key == tab;
            if (tab == SiemTab) SiemRefresh();
        }

        private Control BuildOverviewPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg, AutoScroll = true };

            // Hero card: Shiba logo + CRT terminal
            var hero = new BevelPanel { Dock = DockStyle.Top, Height = 206, Padding = new Padding(12) };
            var picHero = new PictureBox
            {
                Location = new Point(12, 12),
                Size = new Size(172, 172),
                SizeMode = PictureBoxSizeMode.Zoom,
                BorderStyle = BorderStyle.FixedSingle,
                Image = LoadLogoImage(),
                BackColor = RetroColors.CrtBg
            };
            hero.Controls.Add(picHero);

            _lblCrtTitle = new Label
            {
                Text = "SYS_INIT OK · v" + AppMeta.Version,
                Location = new Point(196, 12),
                AutoSize = true,
                Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
                ForeColor = RetroColors.TextDark
            };
            hero.Controls.Add(_lblCrtTitle);

            _txtCrt = new TextBox
            {
                Location = new Point(196, 40),
                Size = new Size(760, 152),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                ReadOnly = true,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = RetroColors.CrtBg,
                ForeColor = RetroColors.CrtGreen,
                Font = new Font("Consolas", 8.8f),
                Text = "Policy: Tillåt allt\r\nInitierar djupförsvar v" + AppMeta.Version + "..."
            };
            hero.Controls.Add(_txtCrt);

            // 6 Metric Cards
            var metricsPanel = new TableLayoutPanel
            {
                Dock = DockStyle.Top,
                Height = 82,
                ColumnCount = 6,
                RowCount = 1,
                Padding = new Padding(0, 8, 0, 8),
                BackColor = RetroColors.Bg
            };
            for (int i = 0; i < 6; i++)
                metricsPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 16.66f));

            _cardPoster = new MetricCard("Poster") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardTrovardiga = new MetricCard("Trovärdiga") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardOkanda = new MetricCard("Okända") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardOsakra = new MetricCard("Osäkra") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardHogrisk = new MetricCard("Högrisk") { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0) };
            _cardFjarr = new MetricCard("Fjärr/Tunnel") { Dock = DockStyle.Fill, Margin = new Padding(0) };

            metricsPanel.Controls.Add(_cardPoster, 0, 0);
            metricsPanel.Controls.Add(_cardTrovardiga, 1, 0);
            metricsPanel.Controls.Add(_cardOkanda, 2, 0);
            metricsPanel.Controls.Add(_cardOsakra, 3, 0);
            metricsPanel.Controls.Add(_cardHogrisk, 4, 0);
            metricsPanel.Controls.Add(_cardFjarr, 5, 0);

            // v2.1.1: every status box is clickable and opens the exact list it counts.
            WireCard(_cardPoster, DashboardFilters.Poster);
            WireCard(_cardTrovardiga, DashboardFilters.Trovardiga);
            WireCard(_cardOkanda, DashboardFilters.Okanda);
            WireCard(_cardOsakra, DashboardFilters.Osakra);
            WireCard(_cardHogrisk, DashboardFilters.Hogrisk);
            WireCard(_cardFjarr, DashboardFilters.Fjarr);

            // Actions panel
            var actions = new BevelPanel { Dock = DockStyle.Top, Height = 122, Padding = new Padding(12) };
            actions.Controls.Add(new Label
            {
                Text = "Åtgärder & Snabbkontroller",
                UseMnemonic = false,
                Location = new Point(12, 10),
                AutoSize = true,
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold)
            });
            actions.Controls.Add(new Label
            {
                Text = "'Blockera all AI' blockerar TILLFÄLLIGT ALL AI — inklusive vitlistad AI (plus DoT 853 & AI-IP). Sparade regler återställs automatiskt vid Återställ.",
                UseMnemonic = false,
                Location = new Point(12, 34),
                AutoSize = true,
                ForeColor = RetroColors.TextMuted
            });

            _btnLockdown = new RetroButton
            {
                Text = "Blockera all AI",
                Location = new Point(12, 66),
                Size = new Size(148, 36),
                BackColor = RetroColors.BtnBlush,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
            };
            _btnLockdown.Click += async (s, e) => await ToggleTotalLockdownAsync(!_policy.TotalLockdownActive);

            var btnRestore = new RetroButton
            {
                Text = "Återställ",
                Location = new Point(168, 66),
                Size = new Size(96, 36)
            };
            btnRestore.Click += async (s, e) => await ToggleTotalLockdownAsync(false);

            var btnNetLock = new RetroButton
            {
                Text = "Nätverkslås (Admin)",
                Location = new Point(272, 66),
                Size = new Size(172, 36)
            };
            btnNetLock.Click += async (s, e) =>
            {
                string extra = _policy.Settings.BlockPublicDohOnLockdown ? " --block-doh" : "";
                bool ok = await Task.Run(() => LockdownEnforcer.RunElevatedSelf("--elevated-action block-all" + extra));
                _audit.Append("firewall", "ADMIN_NET_LOCK", "FIREWALL+HOSTS+DOT", ok ? "Nätverkslås (Brandvägg + DoT 853 + Hosts) aktiverat." : "UAC avbröts eller misslyckades.");
                await RunScanAsync(true);
            };

            var btnExport = new RetroButton
            {
                Text = "Andra enheter (Export)",
                Location = new Point(452, 66),
                Size = new Size(184, 36)
            };
            btnExport.Click += (s, e) => RunMultiDeviceExport();

            var btnIntegrity = new RetroButton
            {
                Text = "Verifiera integritet",
                Location = new Point(644, 66),
                Size = new Size(168, 36)
            };
            btnIntegrity.Click += (s, e) => RunSelfIntegrityPopup();

            actions.Controls.Add(_btnLockdown);
            actions.Controls.Add(btnRestore);
            actions.Controls.Add(btnNetLock);
            actions.Controls.Add(btnExport);
            actions.Controls.Add(btnIntegrity);

            // Live Threat Alerts (with MITRE ATLAS & OWASP tags)
            var alertsBox = new BevelPanel { Dock = DockStyle.Fill, Padding = new Padding(12) };
            _lstAlerts = new ListBox
            {
                Dock = DockStyle.Fill,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.8f),
                BackColor = Color.FromArgb(250, 250, 248)
            };
            var lblAlertsHdr = new Label
            {
                Text = "Larm & Djupförsvarsvarningar (MITRE ATLAS · OWASP LLM/Agentic/MCP)",
                Dock = DockStyle.Top,
                Height = 26,
                UseMnemonic = false,
                Font = new Font("Segoe UI", 10f, FontStyle.Bold)
            };
            alertsBox.Controls.Add(_lstAlerts);
            alertsBox.Controls.Add(lblAlertsHdr);

            root.Controls.Add(alertsBox);
            root.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 8, BackColor = RetroColors.Bg });
            root.Controls.Add(actions);
            root.Controls.Add(metricsPanel);
            root.Controls.Add(hero);
            return root;
        }

        private Control BuildProcessesPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 44, Padding = new Padding(8, 6, 8, 6) };

            bar.Controls.Add(new Label { Text = "Sök:", Location = new Point(8, 12), AutoSize = true });
            _txtSearchProcs = new TextBox { Location = new Point(44, 9), Width = 220 };
            _txtSearchProcs.TextChanged += (s, e) => PopulateProcessGrid();
            bar.Controls.Add(_txtSearchProcs);

            int bx = 278;
            Action<string, int, EventHandler> addBtn = (text, w, h) =>
            {
                var b = new RetroButton { Text = text, Location = new Point(bx, 7), Size = new Size(w, 28) };
                b.Click += h;
                bar.Controls.Add(b);
                bx += w + 6;
            };
            addBtn("Tillåt (Vitlista)", 118, async (s, e) => await ActOnSelectedProcess("allow"));
            addBtn("Blockera", 88, async (s, e) => await ActOnSelectedProcess("block"));
            addBtn("Pausa", 74, async (s, e) => await ActOnSelectedProcess("suspend"));
            addBtn("Återuppta", 92, async (s, e) => await ActOnSelectedProcess("resume"));
            addBtn("Avsluta PID", 98, async (s, e) => await ActOnSelectedProcess("kill"));

            _gridProcs = CreateRetroGrid();
            _gridProcs.Columns.Add("Pid", "PID");
            _gridProcs.Columns.Add("Name", "Process");
            _gridProcs.Columns.Add("Category", "Kategori");
            _gridProcs.Columns.Add("Signed", "Signatur / Utgivare");
            _gridProcs.Columns.Add("Risk", "Risk");
            _gridProcs.Columns.Add("Policy", "Effektiv Policy");
            _gridProcs.Columns.Add("Parent", "Förälder");
            _gridProcs.Columns.Add("Sha256", "SHA-256 (kort)");

            root.Controls.Add(_gridProcs);
            root.Controls.Add(bar);
            return root;
        }

        private async Task ActOnSelectedProcess(string action)
        {
            if (_gridProcs.SelectedRows.Count == 0) return;
            var pf = _gridProcs.SelectedRows[0].Tag as ProcessFinding;
            if (pf == null) return;
            if (pf.IsSelfProtected && (action == "block" || action == "suspend" || action == "kill"))
            {
                MessageBox.Show("Processen är systemskyddad och kan ej blockeras.", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (action == "allow" || action == "block")
            {
                if (!EnsurePolicyWritable(true)) return;
                if (!RequireAdminAuthIfEnabled((action == "allow" ? "Tillåt " : "Blockera ") + pf.Name, AdminGate.EditRule)) return;
            }
            else if (action == "resume")
            {
                if (!RequireAdminAuthIfEnabled("Återuppta pausad process", AdminGate.ResumeProcess)) return;
            }

            if (action == "allow")
            {
                _policy.SetAllow(pf.Id);
                _audit.Append("policy", "ALLOWLIST", pf.Name, "Tillåten i overrides.json (ID: " + pf.Id + ")");
            }
            else if (action == "block")
            {
                _policy.SetBlock(pf.Id);
                if (NativeProcessOps.SuspendProcess(pf.Pid)) _procGuard.SuspendedPids.Add(pf.Pid);
                _audit.Append("policy", "BLOCK", pf.Name, "Blockerad & pausad (PID " + pf.Pid + ")");
            }
            else if (action == "suspend")
            {
                if (NativeProcessOps.SuspendProcess(pf.Pid)) _procGuard.SuspendedPids.Add(pf.Pid);
                _audit.Append("process", "SUSPEND", pf.Name, "Pausad manuellt (PID " + pf.Pid + ")");
            }
            else if (action == "resume")
            {
                NativeProcessOps.ResumeProcess(pf.Pid);
                _procGuard.SuspendedPids.Remove(pf.Pid);
                _audit.Append("process", "RESUME", pf.Name, "Återupptagen manuellt (PID " + pf.Pid + ")");
            }
            else if (action == "kill")
            {
                if (MessageBox.Show("Avsluta processen " + pf.Name + " (PID " + pf.Pid + ")?", "Bekräfta", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    try { Process.GetProcessById(pf.Pid).Kill(); _audit.Append("process", "KILL", pf.Name, "Avslutad (PID " + pf.Pid + ")"); } catch { }
                }
            }
            await RunScanAsync(true);
        }

        private Control BuildNetworkPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 54, Padding = new Padding(8, 6, 8, 6) };

            _lblNetSummary = new Label
            {
                Location = new Point(8, 16),
                Size = new Size(520, 22),
                Text = "IPv4 + IPv6 TCP & UDP · LAN-exponering (0.0.0.0 / ::) · Omvända tunnlar · DoH/DoT-skydd"
            };
            bar.Controls.Add(_lblNetSummary);

            var btnFwOn = new RetroButton { Text = "Aktivera Nätverkslås + DoT (Admin)", Location = new Point(540, 10), Size = new Size(230, 30), BackColor = RetroColors.BtnBlush };
            btnFwOn.Click += async (s, e) =>
            {
                string extra = _policy.Settings.BlockPublicDohOnLockdown ? " --block-doh" : "";
                await Task.Run(() => LockdownEnforcer.RunElevatedSelf("--elevated-action block-all" + extra));
                await RunScanAsync(true);
            };
            var btnFwOff = new RetroButton { Text = "Ta bort Nätverkslås", Location = new Point(778, 10), Size = new Size(156, 30) };
            btnFwOff.Click += async (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Ta bort Nätverkslås", AdminGate.RemoveNetLock)) return;
                bool ok = await Task.Run(() => LockdownEnforcer.RunElevatedSelf("--elevated-action unblock-all"));
                _audit.Append("firewall", "ADMIN_NET_UNLOCK", "FIREWALL+HOSTS+DOT", ok ? "Nätverkslås borttaget." : "UAC avbröts eller misslyckades.");
                await RunScanAsync(true);
            };
            bar.Controls.Add(btnFwOn);
            bar.Controls.Add(btnFwOff);

            _gridNet = CreateRetroGrid();
            _gridNet.Columns.Add("Proto", "Protokoll");
            _gridNet.Columns.Add("Pid", "PID");
            _gridNet.Columns.Add("Proc", "Process");
            _gridNet.Columns.Add("Local", "Lokal adress");
            _gridNet.Columns.Add("Remote", "Fjärradress");
            _gridNet.Columns.Add("State", "Status");
            _gridNet.Columns.Add("Label", "Bedömning / Exponering");
            _gridNet.Columns.Add("Tags", "MITRE / OWASP");
            _gridNet.Columns.Add("Policy", "Policy");

            root.Controls.Add(_gridNet);
            root.Controls.Add(bar);
            return root;
        }

        private Control BuildModelsAndMcpPage()
        {
            var tabs = new TabControl { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 9f) };

            // Sub-tab 1: Static Model Scanner & Quarantine
            var tpModels = new TabPage("Statisk Modellskanner & Karantän") { BackColor = RetroColors.Bg };
            var barM = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };
            var btnScanFile = new RetroButton { Text = "Skanna valfri modellfil...", Location = new Point(8, 8), Size = new Size(178, 28) };
            btnScanFile.Click += (s, e) =>
            {
                using (var ofd = new OpenFileDialog
                {
                    Title = "Välj AI-modellfil för statisk kontroll (körs aldrig)",
                    Filter = "AI-modeller|*.pkl;*.pickle;*.pt;*.pth;*.ckpt;*.bin;*.gguf;*.safetensors;*.onnx;*.h5;*.keras|Alla filer|*.*"
                })
                {
                    if (ofd.ShowDialog() == DialogResult.OK)
                    {
                        var f = _modelScanner.InspectFile(ofd.FileName);
                        _lastReport.Models.RemoveAll(x => x.FilePath.Equals(f.FilePath, StringComparison.OrdinalIgnoreCase));
                        _lastReport.Models.Insert(0, f);
                        lock (_manualModels)
                        {
                            _manualModels.RemoveAll(x => string.Equals(x.FilePath, f.FilePath, StringComparison.OrdinalIgnoreCase));
                            _manualModels.Add(f);
                        }
                        try { _threatLogger.LogNew(_lastReport, _audit); } catch { }
                        PopulateModelsGrid();
                        _audit.Append("model", "MANUAL_MODEL_SCAN", f.FileName, f.Format + " | Risk=" + f.RiskScore + " | " + f.Details);
                        MessageBox.Show("Fil: " + f.FileName + "\nFormat: " + f.Format + "\nRisk: " + f.RiskLevel.ToUpperInvariant() + " (" + f.RiskScore + ")\nMITRE/OWASP: " + f.MitreAtlas + " / " + f.OwaspTag + "\n\n" + f.Details,
                            "Statisk Modellskanner (0% exekvering)", MessageBoxButtons.OK, f.RiskScore >= 70 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                    }
                }
            };
            var btnQuarantine = new RetroButton { Text = "Sätt vald fil i Karantän", Location = new Point(194, 8), Size = new Size(170, 28), BackColor = RetroColors.BtnBlush };
            btnQuarantine.Click += async (s, e) =>
            {
                if (_gridModels.SelectedRows.Count == 0) return;
                var mf = _gridModels.SelectedRows[0].Tag as ModelScanFinding;
                if (mf == null || !File.Exists(mf.FilePath)) return;
                if (MessageBox.Show("Flytta '" + mf.FileName + "' till säker karantän (kan återställas)?\n\n" + mf.FilePath,
                    "Bekräfta Karantän", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
                {
                    try
                    {
                        var rec = _modelScanner.QuarantineFile(mf.FilePath, mf.Details, _audit);
                        MessageBox.Show("Filen flyttades till karantän:\n" + rec.QuarantinedPath + "\nSHA-256: " + rec.Sha256, "Karantän klar", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        await RunScanAsync(true);
                    }
                    catch (Exception ex) { MessageBox.Show("Kunde ej flytta till karantän: " + ex.Message, AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Error); }
                }
            };
            var btnRestoreQ = new RetroButton { Text = "Visa / Återställ Karantän", Location = new Point(372, 8), Size = new Size(176, 28) };
            btnRestoreQ.Click += async (s, e) =>
            {
                var qList = _modelScanner.ListQuarantined();
                if (qList.Count == 0)
                {
                    MessageBox.Show("Karantänen är tom.", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                var latest = qList[qList.Count - 1];
                if (MessageBox.Show("Karantän innehåller " + qList.Count + " fil(er).\nSenaste: " + latest.FileName + "\nUrsprung: " + latest.OriginalPath + "\nSHA-256: " + latest.Sha256 + "\n\nVill du återställa den senaste filen?",
                    "Karantänhantering", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    if (!RequireAdminAuthIfEnabled("Återställ fil från karantän", AdminGate.RestoreQuarantine)) return;
                    bool ok = _modelScanner.RestoreQuarantinedFile(latest.Id, _audit);
                    MessageBox.Show(ok ? "Filen återställdes." : "Kunde ej återställa filen (målfilen kanske redan finns).", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    await RunScanAsync(true);
                }
            };
            barM.Controls.Add(btnScanFile);
            barM.Controls.Add(btnQuarantine);
            barM.Controls.Add(btnRestoreQ);

            _gridModels = CreateRetroGrid();
            _gridModels.Columns.Add("Name", "Modellfil");
            _gridModels.Columns.Add("Fmt", "Format");
            _gridModels.Columns.Add("Risk", "Risk");
            _gridModels.Columns.Add("Tags", "MITRE / OWASP");
            _gridModels.Columns.Add("Details", "Statisk opkod-/headeranalys");
            _gridModels.Columns.Add("Path", "Sökväg");
            tpModels.Controls.Add(_gridModels);
            tpModels.Controls.Add(barM);

            // Sub-tab 2: MCP & Agent Auditor with Rug-Pull Pinning
            var tpMcp = new TabPage("MCP- & Agentgranskare (Rug-Pull-skydd)") { BackColor = RetroColors.Bg };
            var barMcp = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };
            var btnPinMcp = new RetroButton { Text = "Godkänn & Pinna vald MCP (SHA-256)", Location = new Point(8, 8), Size = new Size(248, 28) };
            btnPinMcp.Click += async (s, e) =>
            {
                if (_gridMcp.SelectedRows.Count == 0) return;
                var mf = _gridMcp.SelectedRows[0].Tag as McpAuditFinding;
                if (mf == null) return;
                if (!RequireAdminAuthIfEnabled("Godkänn och pinna MCP-server", AdminGate.PinMcp)) return;
                _mcpAuditor.ApprovePin(mf, _audit);
                MessageBox.Show("MCP-servern '" + mf.ServerName + "' är nu SHA-256-pinnad i mcp-pins.json.\nOm filen ändras i efterhand utlöses ett KRITISKT Rug-Pull-larm.",
                    "MCP-pinning sparad", MessageBoxButtons.OK, MessageBoxIcon.Information);
                await RunScanAsync(true);
            };
            var lblMcpHint = new Label { Text = "100% statisk analys — inga MCP-servrar startas någonsin under skanning.", Location = new Point(268, 14), AutoSize = true, ForeColor = RetroColors.TextMuted };
            barMcp.Controls.Add(btnPinMcp);
            barMcp.Controls.Add(lblMcpHint);

            _gridMcp = CreateRetroGrid();
            _gridMcp.Columns.Add("Srv", "MCP-server / Regelfil");
            _gridMcp.Columns.Add("Pin", "Pin-status");
            _gridMcp.Columns.Add("Risk", "Risk");
            _gridMcp.Columns.Add("Tags", "MITRE / OWASP");
            _gridMcp.Columns.Add("Cmd", "Kommando");
            _gridMcp.Columns.Add("Details", "Fynd (Unicode / Injektion / Rug-Pull)");
            _gridMcp.Columns.Add("Path", "Konfigfil");
            tpMcp.Controls.Add(_gridMcp);
            tpMcp.Controls.Add(barMcp);

            // Sub-tab 3: Shadow-AI & Masked API Keys
            var tpShadow = new TabPage("Shadow-AI & Maskerade API-nycklar") { BackColor = RetroColors.Bg };
            _gridShadow = CreateRetroGrid();
            _gridShadow.Columns.Add("Kind", "Typ");
            _gridShadow.Columns.Add("Title", "Fynd");
            _gridShadow.Columns.Add("Risk", "Risk");
            _gridShadow.Columns.Add("Location", "Plats");
            _gridShadow.Columns.Add("Details", "Detaljer (hemligheter maskerade)");
            tpShadow.Controls.Add(_gridShadow);

            tabs.TabPages.Add(tpModels);
            tabs.TabPages.Add(tpMcp);
            tabs.TabPages.Add(tpShadow);
            return tabs;
        }

        private Control BuildBehaviorPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var info = new BevelPanel { Dock = DockStyle.Top, Height = 44, Padding = new Padding(10, 10, 10, 6) };
            info.Controls.Add(new Label
            {
                Dock = DockStyle.Fill,
                Text = "Sigma-inspirerade beteenderegler: AI som startar PowerShell/cmd/mshta/curl, kodade kommandon (-enc), omdöpta systembinärer (PE OriginalFilename) samt valfri Security (4688) / Sysmon (Event ID 1)."
            });

            _gridBehavior = CreateRetroGrid();
            _gridBehavior.Columns.Add("Rule", "Regel-ID");
            _gridBehavior.Columns.Add("Name", "Beteenderegel");
            _gridBehavior.Columns.Add("Risk", "Risk");
            _gridBehavior.Columns.Add("Tags", "MITRE / OWASP");
            _gridBehavior.Columns.Add("Proc", "Process (PID)");
            _gridBehavior.Columns.Add("Parent", "Förälder");
            _gridBehavior.Columns.Add("Details", "Detaljer / Kommandorad");

            root.Controls.Add(_gridBehavior);
            root.Controls.Add(info);
            return root;
        }

        private Control BuildWindowsAiPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            _gridWinAi = CreateRetroGrid();
            _gridWinAi.Columns.Add("Comp", "Windows-AI-komponent");
            _gridWinAi.Columns.Add("Status", "Status");
            _gridWinAi.Columns.Add("Risk", "Risk");
            _gridWinAi.Columns.Add("Path", "Register / Sökväg");
            root.Controls.Add(_gridWinAi);
            return root;
        }

        private Control BuildRemotePage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            _gridRemote = CreateRetroGrid();
            _gridRemote.Columns.Add("Type", "Typ");
            _gridRemote.Columns.Add("Name", "Process / Resurs");
            _gridRemote.Columns.Add("Risk", "Risk");
            _gridRemote.Columns.Add("Details", "Detaljer");
            root.Controls.Add(_gridRemote);
            return root;
        }

        private Control BuildPersistencePage()
        {
            var tabs = new TabControl { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 9f) };

            var tpDeep = new TabPage("Djup Persistens (Run · Schemalagt · Tjänster · WMI · PowerShell)") { BackColor = RetroColors.Bg };
            _gridPersist = CreateRetroGrid();
            _gridPersist.Columns.Add("Source", "Källa");
            _gridPersist.Columns.Add("Name", "Namn");
            _gridPersist.Columns.Add("Risk", "Risk");
            _gridPersist.Columns.Add("New", "Ny sedan baslinje");
            _gridPersist.Columns.Add("Tags", "MITRE / OWASP");
            _gridPersist.Columns.Add("Why", "Bedömning");
            _gridPersist.Columns.Add("Cmd", "Kommando / Mål");
            tpDeep.Controls.Add(_gridPersist);

            var tpExt = new TabPage("Webbläsartillägg & Behörigheter (Alla Chrome/Edge/Brave-profiler)") { BackColor = RetroColors.Bg };
            _gridExtensions = CreateRetroGrid();
            _gridExtensions.Columns.Add("Browser", "Webbläsare");
            _gridExtensions.Columns.Add("Profile", "Profil");
            _gridExtensions.Columns.Add("Name", "Tillägg");
            _gridExtensions.Columns.Add("Ai", "AI-koppling");
            _gridExtensions.Columns.Add("Risk", "Risk");
            _gridExtensions.Columns.Add("Perms", "Högriskbehörigheter");
            _gridExtensions.Columns.Add("Tags", "MITRE / OWASP");
            tpExt.Controls.Add(_gridExtensions);

            tabs.TabPages.Add(tpDeep);
            tabs.TabPages.Add(tpExt);
            return tabs;
        }

        private Control BuildBaselinePage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };
            var btnSave = new RetroButton { Text = "Spara ny baslinje nu", Location = new Point(8, 8), Size = new Size(170, 28) };
            btnSave.Click += async (s, e) =>
            {
                if (!RequireAdminAuthIfEnabled("Spara ny systembaslinje", AdminGate.SaveBaseline)) return;
                if (!_slowScanDone) { MessageBox.Show("Vänta tills den första fullskanningen är klar.", AppMeta.Name); return; }
                _threatEngine.SaveBaseline(_lastReport, _audit, _persistAuditor);
                await RunScanAsync(true);
                MessageBox.Show("Ny systembaslinje sparad!", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
            };
            bar.Controls.Add(btnSave);

            _txtBaselineInfo = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.5f),
                BackColor = Color.White
            };

            root.Controls.Add(_txtBaselineInfo);
            root.Controls.Add(bar);
            return root;
        }

        private Control BuildRulesPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 54, Padding = new Padding(8, 6, 8, 6) };
            _lblRulesHeader = new Label { Location = new Point(8, 6), AutoSize = true, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), Text = "Sparade regler (overrides.json)" };
            _lblPolicyIntegrity = new Label { Location = new Point(8, 28), AutoSize = true, ForeColor = RetroColors.TextMuted, Text = "" };
            var btnDel = new RetroButton { Text = "Ta bort vald regel", Location = new Point(540, 12), Size = new Size(150, 28) };
            btnDel.Click += async (s, e) =>
            {
                if (_gridRules.SelectedRows.Count == 0) return;
                string id = _gridRules.SelectedRows[0].Cells[0].Value as string;
                if (!string.IsNullOrEmpty(id))
                {
                    if (!EnsurePolicyWritable(true)) return;
                    if (!RequireAdminAuthIfEnabled("Ta bort regel", AdminGate.DeleteRule)) return;
                    _policy.RemoveRule(id);
                    _audit.Append("policy", "REMOVE_OVERRIDE", id, "Regel borttagen.");
                    await RunScanAsync(true);
                }
            };
            bar.Controls.Add(_lblRulesHeader);
            bar.Controls.Add(_lblPolicyIntegrity);
            bar.Controls.Add(btnDel);
            _btnAcceptPolicy = new RetroButton { Text = "Godkänn ändrad policy", Location = new Point(698, 12), Size = new Size(180, 28), BackColor = RetroColors.BadgeYellow, Visible = _policy.TamperDetected };
            _btnAcceptPolicy.Click += async (s, e) =>
            {
                if (!_policy.TamperDetected || !EnsurePolicyWritable(true) || !EnsurePolicyWritable(false)) return;
                if (MessageBox.Show("Policyfilerna har ändrats utanför programmet.\n\nHar du granskat reglerna och vill godkänna nuvarande innehåll?", "Godkänn ändrad policy", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                if (!RequireAdminAuthIfEnabled("Godkänn ändrad policy", AdminGate.ChangeSettings)) return;
                _policy.AcceptCurrentState();
                _audit.Append("policy", "POLICY_TAMPER_ACCEPTED", "POLICY", "Användaren godkände nuvarande policyinnehåll.");
                _btnAcceptPolicy.Visible = false;
                await RunScanAsync(true);
            };
            bar.Controls.Add(_btnAcceptPolicy);

            _gridRules = CreateRetroGrid();
            _gridRules.Columns.Add("Id", "Regel-ID");
            _gridRules.Columns.Add("Saved", "Sparad regel (overrides.json)");
            _gridRules.Columns.Add("Effective", "Effektiv status just nu");

            root.Controls.Add(_gridRules);
            root.Controls.Add(bar);
            return root;
        }

        private Control BuildLogPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };

            var btnVerify = new RetroButton { Text = "Verifiera SHA-256-kedja", Location = new Point(8, 8), Size = new Size(176, 28) };
            btnVerify.Click += (s, e) => UpdateAuditView(true);

            var btnCsv = new RetroButton { Text = "Exportera CSV", Location = new Point(192, 8), Size = new Size(116, 28) };
            btnCsv.Click += (s, e) =>
            {
                using (var sfd = new SaveFileDialog { Filter = "CSV|*.csv", FileName = "hashago-ai-siem-log.csv" })
                    if (sfd.ShowDialog() == DialogResult.OK) { _audit.ExportCsv(sfd.FileName); MessageBox.Show("Exporterad till " + sfd.FileName); }
            };

            var btnJson = new RetroButton { Text = "Exportera JSON", Location = new Point(316, 8), Size = new Size(120, 28) };
            btnJson.Click += (s, e) =>
            {
                using (var sfd = new SaveFileDialog { Filter = "JSON|*.json", FileName = "hashago-ai-siem-log.json" })
                    if (sfd.ShowDialog() == DialogResult.OK) { _audit.ExportJson(sfd.FileName); MessageBox.Show("Exporterad till " + sfd.FileName); }
            };

            _lblLogVerify = new Label { Location = new Point(450, 14), AutoSize = true, Font = new Font("Segoe UI", 9f, FontStyle.Bold) };
            bar.Controls.Add(btnVerify);
            bar.Controls.Add(btnCsv);
            bar.Controls.Add(btnJson);
            bar.Controls.Add(_lblLogVerify);

            _gridLog = CreateRetroGrid();
            _gridLog.Columns.Add("Seq", "#");
            _gridLog.Columns.Add("Time", "Tid (lokal)");
            _gridLog.Columns.Add("Kind", "Kategori");
            _gridLog.Columns.Add("Action", "Åtgärd");
            _gridLog.Columns.Add("Target", "Mål");
            _gridLog.Columns.Add("Details", "Detaljer");
            _gridLog.Columns.Add("Hash", "SHA-256");

            root.Controls.Add(_gridLog);
            root.Controls.Add(bar);
            return root;
        }

        private Control BuildMultiDevicePage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var top = new BevelPanel { Dock = DockStyle.Top, Height = 86, Padding = new Padding(12) };
            top.Controls.Add(new Label
            {
                Text = "Skydda andra enheter (Android · Router/DNS · Linux · Windows)",
                Location = new Point(12, 10),
                AutoSize = true,
                Font = new Font("Segoe UI", 11f, FontStyle.Bold)
            });
            top.Controls.Add(new Label
            {
                Text = "Exporterar färdiga, 100% lokala blocklistor och brandväggsskript med SHA-256-kontrollsummor till Skrivbordet.",
                Location = new Point(12, 34),
                AutoSize = true,
                ForeColor = RetroColors.TextMuted
            });
            var btnExp = new RetroButton
            {
                Text = "Exportera allt till Skrivbordet nu",
                Location = new Point(12, 52),
                Size = new Size(240, 28),
                BackColor = RetroColors.BadgeMint,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold)
            };
            btnExp.Click += (s, e) => RunMultiDeviceExport();
            top.Controls.Add(btnExp);

            _txtExportStatus = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.2f),
                BackColor = Color.White,
                Text =
@"EXPORTPAKETET INNEHÅLLER 11 VERIFIERADE FILER:
  1. hosts-ai-blocklist.txt            — Windows / macOS / Linux / Android NetGuard
  2. adguard-home-rules.txt            — AdGuard Home (||domän^)
  3. pihole-domains.txt                — Pi-hole Exact Deny
  4. dnsmasq-ai-block.conf             — OpenWrt / dnsmasq
  5. unbound-ai-block.conf             — OPNsense / pfSense / Unbound
  6. rpz-ai-block.zone                 — BIND9 / DNS Response Policy Zone (RPZ)
  7. technitium-blocklist.txt          — Technitium DNS Server
  8. linux-nftables-ai-block.sh        — Linux nftables (med --undo)
  9. windows-firewall-ai-lockdown.ps1  — Windows Firewall + DoT 853 + valfri -BlockDoh (med -Undo)
 10. GUIDE-ANDRA-ENHETER.txt           — Svensk steg-för-steg-guide (inkl. Android RethinkDNS & NetGuard)
 11. CHECKSUMS.sha256                  — SHA-256-kontrollsummor för samtliga exporterade filer

Klicka på 'Exportera allt till Skrivbordet nu' för att skapa en tidsstämplad exportmapp."
            };

            root.Controls.Add(_txtExportStatus);
            root.Controls.Add(top);
            return root;
        }

        private void RunMultiDeviceExport()
        {
            try
            {
                var res = MultiDeviceExporter.ExportAll(_sigs, null, _audit);
                string msg = "EXPORT KLAR (" + res.GeneratedFiles.Count + " filer + CHECKSUMS.sha256)\r\n" +
                             "Mapp: " + res.OutputFolder + "\r\n" +
                             "AI-domäner: " + res.DomainCount + " st\r\n\r\n" +
                             "Filer:\r\n  • " + string.Join("\r\n  • ", res.GeneratedFiles) + "\r\n  • CHECKSUMS.sha256";
                if (_txtExportStatus != null) _txtExportStatus.Text = msg;
                MessageBox.Show("Exporterade " + res.GeneratedFiles.Count + " filer + CHECKSUMS.sha256 till:\n" + res.OutputFolder,
                    "Export för andra enheter klar", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Export misslyckades: " + ex.Message, AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private Control BuildSettingsPage()
        {
            var root = new BevelPanel { Padding = new Padding(16), AutoScroll = true };
            int y = 14;
            root.Controls.Add(new Label { Text = "Inställningar & Skyddsnivå (v" + AppMeta.Version + ")", Location = new Point(16, y), AutoSize = true, Font = new Font("Segoe UI", 11.5f, FontStyle.Bold) });
            y += 34;

            _chkAutoBlock = new CheckBox { Text = "Auto-blockera AI-processer klassade som 'osäker'", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.AutoBlockOsaker };
            y += 28;
            _chkTerminateLock = new CheckBox { Text = "Avsluta (Kill) AI-processer vid Total AI-låsning i stället för att pausa (Suspend)", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.TerminateOnLockdown };
            y += 28;
            _chkBlockDoh = new CheckBox { Text = "Blockera kända publika DoH-resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9 m.fl. på 443) vid Total AI-låsning", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.BlockPublicDohOnLockdown };
            y += 28;
            _chkBlockAiIps = new CheckBox { Text = "Blockera upplösta IP-adresser för stora AI-domäner i Windows-brandväggen vid Total AI-låsning", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.BlockResolvedAiIpsOnLockdown };
            y += 28;
            _chkEventLogBehavior = new CheckBox { Text = "Aktivera Windows Security (4688) / Sysmon (Event ID 1) för Sigma-beteenderegler", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.EnableEventLogBehaviorCheck };
            y += 28;
            _chkStartWin = new CheckBox { Text = "Starta HashaGO-AI Manager automatiskt med Windows", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.StartWithWindows };
            y += 28;
            _chkToastOsaker = new CheckBox { Text = "Visa systemfältsnotis vid osäkra fynd", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.ToastOsaker };
            y += 28;
            _chkToastHigh = new CheckBox { Text = "Visa systemfältsnotis vid högrisk-/kritiska larm", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.ToastHighRisk };
            y += 28;
            _chkShowHud = new CheckBox { Text = "Visa inbyggd Systemmonitor (HUD) automatiskt vid start", Location = new Point(16, y), AutoSize = true, Checked = _policy.Settings.ShowSysMonHud };
            y += 34;

            root.Controls.Add(new Label { Text = "Skanningsintervall (sekunder):", Location = new Point(16, y + 3), AutoSize = true });
            _numPoll = new NumericUpDown { Location = new Point(215, y), Width = 70, Minimum = 2, Maximum = 60, Value = Math.Max(2, Math.Min(60, _policy.Settings.PollSecs)) };
            y += 42;

            var btnSave = new RetroButton { Text = "Spara inställningar", Location = new Point(16, y), Size = new Size(170, 34), BackColor = RetroColors.BadgeMint, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
            btnSave.Click += (s, e) =>
            {
                if (!EnsurePolicyWritable(false) || !RequireAdminAuthIfEnabled("Ändra inställningar", AdminGate.ChangeSettings))
                {
                    ResetSettingsControls();
                    return;
                }
                _policy.Settings.AutoBlockOsaker = _chkAutoBlock.Checked;
                _policy.Settings.TerminateOnLockdown = _chkTerminateLock.Checked;
                _policy.Settings.BlockPublicDohOnLockdown = _chkBlockDoh.Checked;
                _policy.Settings.BlockResolvedAiIpsOnLockdown = _chkBlockAiIps.Checked;
                _policy.Settings.EnableEventLogBehaviorCheck = _chkEventLogBehavior.Checked;
                _policy.Settings.StartWithWindows = _chkStartWin.Checked;
                _policy.Settings.ToastOsaker = _chkToastOsaker.Checked;
                _policy.Settings.ToastHighRisk = _chkToastHigh.Checked;
                _policy.Settings.ShowSysMonHud = _chkShowHud.Checked;
                _policy.Settings.PollSecs = (int)_numPoll.Value;
                _policy.Save();
                ApplySysMonHudVisibility(_policy.Settings.ShowSysMonHud);
                _pollTimer.Interval = _policy.Settings.PollSecs * 1000;
                ApplyStartupRegistry(_policy.Settings.StartWithWindows);
                _audit.Append("settings", "SAVE_SETTINGS", "SETTINGS", "Inställningar uppdaterade (DoH=" + _policy.Settings.BlockPublicDohOnLockdown + ", AiIPs=" + _policy.Settings.BlockResolvedAiIpsOnLockdown + ")");
                MessageBox.Show(_policy.TamperDetected ? "Inställningar sparade. Varningen om att policyn ändrats utanför programmet kvarstår tills du godkänner ändringen på sidan Regler." : "Inställningar sparade och SHA-256-signerade i policy.sha256!", AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
            };

            root.Controls.Add(_chkAutoBlock);
            root.Controls.Add(_chkTerminateLock);
            root.Controls.Add(_chkBlockDoh);
            root.Controls.Add(_chkBlockAiIps);
            root.Controls.Add(_chkEventLogBehavior);
            root.Controls.Add(_chkStartWin);
            root.Controls.Add(_chkToastOsaker);
            root.Controls.Add(_chkToastHigh);
            root.Controls.Add(_chkShowHud);
            root.Controls.Add(_numPoll);
            root.Controls.Add(btnSave);
            return root;
        }

        private static void ApplyStartupRegistry(bool enable)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (k == null) return;
                    if (enable) k.SetValue("HashaGO-AI Manager", "\"" + Process.GetCurrentProcess().MainModule.FileName + "\"");
                    else k.DeleteValue("HashaGO-AI Manager", false);
                }
            }
            catch { }
        }

        private Control BuildChangelogPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            _txtChangelog = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.2f),
                BackColor = Color.White,
                Text = ChangelogData.GetFullSwedishChangelog()
            };
            root.Controls.Add(_txtChangelog);
            return root;
        }

        private Control BuildAboutPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(8, 6, 8, 6) };
            var btnVerifySelf = new RetroButton { Text = "Verifiera programintegritet (SHA-256)", Location = new Point(8, 8), Size = new Size(256, 28), BackColor = RetroColors.BadgeMint };
            btnVerifySelf.Click += (s, e) => RunSelfIntegrityPopup();
            bar.Controls.Add(btnVerifySelf);

            _txtAbout = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.3f),
                BackColor = Color.White,
                Text =
                    AppMeta.Name + " v" + AppMeta.Version + "\r\n" +
                    "Regeldatabas: " + AppMeta.RulesVersion + " · Byggdatum: " + AppMeta.BuildDate + "\r\n" +
                    AppMeta.Edition + "\r\n" +
                    AppMeta.Telemetry + "\r\n\r\n" +
                    "DATAMAPP: " + _baseDir + "\r\n\r\n" +
                    "RAMVERK & SÄKERHETSINSPIRATION (100% lokal egenimplementation):\r\n" +
                    "• MITRE ATLAS (2026.12) — AI-hotmatris (AML.T0010, AML.T0040, AML.T0044, AML.T0048, AML.T0051, AML.T0136)\r\n" +
                    "• OWASP Top 10 för LLM, Agentic Applications (2026) & MCP Top 10\r\n" +
                    "• Statisk modellinspektion utan exekvering (Pickle opkoder, GGUF CVE-2024-34359, Safetensors, ONNX, Keras)\r\n" +
                    "• Lokal MCP-granskning & SHA-256 Rug-Pull-pinning (mcp-pins.json)\r\n" +
                    "• DoH/DoT-tålig nätverksblockering, IPv4/IPv6 TCP/UDP, omvända tunnlar & Sigma-beteenderegler\r\n" +
                    "• Export för Android (RethinkDNS / NetGuard), Router/DNS (AdGuard/Pi-hole/Unbound/dnsmasq/RPZ/Technitium) & Linux"
            };
            root.Controls.Add(_txtAbout);
            root.Controls.Add(bar);
            return root;
        }

        private async void RunSelfIntegrityPopup()
        {
            if (_integrityBusy) return;
            _integrityBusy = true;
            IntegrityCheckResult res;
            try
            {
                res = await Task.Run(() => SelfIntegrityChecker.Verify(_baseDir, _audit, _policy, _mcpAuditor));
            }
            catch (Exception ex)
            {
                if (!_exiting) MessageBox.Show("Kunde inte verifiera programintegriteten: " + ex.Message, AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            finally { _integrityBusy = false; }
            if (_exiting) return;
            _lastReport.SelfIntegrity = res;
            var sb = new StringBuilder();
            sb.AppendLine(res.Summary);
            sb.AppendLine();
            foreach (var item in res.Items)
            {
                sb.AppendLine((item.Valid ? "[OK] " : "[AVVIKELSE] ") + item.Name);
                sb.AppendLine("   Status:  " + item.Status);
                if (!string.IsNullOrEmpty(item.Sha256))
                    sb.AppendLine("   SHA-256: " + item.Sha256);
            }
            _audit.Append("integrity", "VERIFY_SELF_INTEGRITY", AppMeta.Name, res.Summary);
            MessageBox.Show(sb.ToString(), "Programintegritet — HashaGO-AI Manager v" + AppMeta.Version,
                MessageBoxButtons.OK, res.AllValid ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private async Task ToggleTotalLockdownAsync(bool activate, bool bypassPin = false, string remoteFrom = null, bool fromSiem = false)
        {
            bool remote = remoteFrom != null;
            if (_lockdownBusy) return;
            if (!activate && !bypassPin && !RequireAdminAuthIfEnabled("Avsluta Total AI-låsning", AdminGate.UnlockLockdown)) return;
            if (_lockdownBusy) return;
            _lockdownBusy = true;
            string prevText = _btnLockdown != null ? _btnLockdown.Text : "";
            try
            {
                if (_btnLockdown != null)
                {
                    _btnLockdown.Enabled = false;
                    _btnLockdown.Text = activate ? "Aktiverar..." : "Avslutar...";
                }
                UseWaitCursor = false;
                if (_lblStatusRight != null) _lblStatusRight.Text = activate ? "Aktiverar Total AI-låsning..." : "Avslutar Total AI-låsning...";

                var findings = _lastReport.Processes;
                LockdownResult res;
                // v2.1.1: all lockdown work (processes, firewall, DNS, hosts, UAC) runs off the UI thread.
                if (activate)
                    res = await Task.Run(() => _enforcer.ActivateTotalLockdown(findings, true));
                else
                    res = await Task.Run(() => _enforcer.DeactivateTotalLockdown(true));

                // v2.2.0: flip HUD AI LEDs immediately (zero delay) before showing confirmation dialog
                SyncHudAiState();
                SiemLockdownChanged(activate, fromSiem);

                if (fromSiem)
                {
                    string title = activate ? "Automatisk åtgärd: Total AI-låsning AKTIVERAD" : "Total AI-låsning AVSLUTAD";
                    _audit.Append("response", "AR_LOCKDOWN_APPLIED", remoteFrom, res.Summary);
                    _stickyStatus = DateTime.Now.ToString("HH:mm:ss") + " " + title + " (" + remoteFrom + ")";
                    SetStatusRight(_stickyStatus);
                    ShowBalloon(6000, title, remoteFrom + ": " + res.Summary, activate ? ToolTipIcon.Warning : ToolTipIcon.Info);
                }
                else if (remote)
                {
                    // Fjärrorder får aldrig blockera med en modal dialog.
                    string title = activate ? "Fjärrorder: Total AI-låsning AKTIVERAD" : "Fjärrorder: Total AI-låsning AVSLUTAD";
                    _audit.Append("cluster", "REMOTE_ORDER_APPLIED", remoteFrom, res.Summary);
                    _stickyStatus = DateTime.Now.ToString("HH:mm:ss") + " " + title + " (" + remoteFrom + ")" + (res.CleanupIncomplete ? " · regler kvarstår" : "");
                    SetStatusRight(_stickyStatus);
                    ShowBalloon(6000, title, "Från " + remoteFrom + ": " + res.Summary, activate || res.CleanupIncomplete ? ToolTipIcon.Warning : ToolTipIcon.Info);
                }
                else
                {
                    MessageBox.Show(res.Summary, activate ? "Total AI-låsning AKTIVERAD" : "Total AI-låsning AVSLUTAD",
                        MessageBoxButtons.OK, activate ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                string msg = "Kunde inte " + (activate ? "aktivera" : "avsluta") + " Total AI-låsning: " + ex.Message;
                if (fromSiem)
                {
                    try { _audit.Append("response", "AR_LOCKDOWN_FAILED", remoteFrom, msg); } catch { }
                    SetStatusRight(msg);
                }
                else if (remote)
                {
                    try { _audit.Append("cluster", "REMOTE_ORDER_FAILED", remoteFrom, msg); } catch { }
                    _stickyStatus = msg;
                    SetStatusRight(msg);
                    ShowBalloon(6000, "Fjärrorder misslyckades", msg, ToolTipIcon.Error);
                }
                else MessageBox.Show(msg, AppMeta.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                if (_btnLockdown != null)
                {
                    _btnLockdown.Enabled = true;
                    _btnLockdown.Text = prevText;
                }
                _lockdownBusy = false;
            }
            await RunScanAsync(true);
        }

        private void SetStatusRight(string text)
        {
            if (_lblStatusRight != null && !_exiting) _lblStatusRight.Text = text;
        }

        private void ShowBalloon(int ms, string title, string text, ToolTipIcon icon)
        {
            if (_trayIcon == null || _exiting) return;
            try
            {
                title = string.IsNullOrEmpty(title) ? AppMeta.Name : title;
                text = string.IsNullOrEmpty(text) ? title : text;
                if (title.Length > 63) title = title.Substring(0, 60) + "...";
                if (text.Length > 255) text = text.Substring(0, 252) + "...";
                _trayIcon.ShowBalloonTip(ms, title, text, icon);
            }
            catch { }
        }

        /// <summary>Kör ett skanningssteg; vid fel loggas felet en gång och föregående resultat behålls.</summary>
        private T SafeScan<T>(string source, Func<T> scan, T fallback)
        {
            try
            {
                T v = scan();
                return v == null ? fallback : v;
            }
            catch (Exception ex)
            {
                _threatLogger.LogErrorOnce(_audit, source, ex.Message);
                return fallback;
            }
        }

        private void LogScanErrors(string source, List<string> errors)
        {
            if (errors == null) return;
            foreach (var e in new List<string>(errors)) _threatLogger.LogErrorOnce(_audit, source, e);
        }

        private async Task RunScanAsync(bool fullSlowScan)
        {
            if (_exiting) return;
            bool wantFull = fullSlowScan;
            while (!_exiting)
            {
                int slowEvery = _policy.Settings.SlowEvery > 0 ? _policy.Settings.SlowEvery : 12;
                bool doFull;
                if (!_scheduler.TryBegin(wantFull, slowEvery, out doFull))
                {
                    if (wantFull && _stickyStatus == null) SetStatusRight("Fullskanning köad – startar när pågående skanning är klar.");
                    return;
                }
                if (!_slowScanDone) doFull = true;
                bool full = doFull;
                bool manual = wantFull;
                try
                {
                    if (full && manual && _stickyStatus == null) SetStatusRight("Fullskanning pågår...");
                    var prev = _lastReport;
                    var fresh = new List<ThreatEvent>();
                    var report = await Task.Run(() =>
                    {
                        var r = new ScanReport
                        {
                            ScannedAt = DateTime.Now,
                            IsAdmin = LockdownEnforcer.IsElevated()
                        };
                        r.Processes = _procGuard.ScanProcesses();
                        if (!string.IsNullOrEmpty(_procGuard.LastError)) _threatLogger.LogErrorOnce(_audit, "Processer", _procGuard.LastError);
                        var all = _procGuard.AllProcesses;
                        if (all == null || all.Count == 0) all = r.Processes;
                        _enforcer.EnforceOngoingLockdown(r.Processes);
                        r.Network = SafeScan("Nätverk", () => _netGuard.ScanTcpConnections(all), prev.Network);
                        r.Privacy = SafeScan("Kamera/mikrofon", () => _shadowScanner.ScanCameraMicUsage(), prev.Privacy);
                        r.BehaviorAlerts = SafeScan("Beteenderegler", () => _behaviorRules.EvaluateAll(all, false), new List<BehaviorAlert>());
                        if (!_policy.Settings.EnableEventLogBehaviorCheck) _eventLogAlerts = new List<BehaviorAlert>();
                        else if (full) _eventLogAlerts = SafeScan("Händelselogg", () => _behaviorRules.EvaluateAll(null, true), _eventLogAlerts);
                        r.BehaviorAlerts.AddRange(_eventLogAlerts);

                        if (full)
                        {
                            r.ShadowAi = SafeScan("Skugg-AI", () => _shadowScanner.ScanShadowAi(), prev.ShadowAi);
                            var models = new List<ModelScanFinding>(SafeScan("Modeller", () => _modelScanner.ScanDefaultModelLocations(), prev.Models));
                            lock (_manualModels)
                            {
                                _manualModels.RemoveAll(x => string.IsNullOrEmpty(x.FilePath) || !File.Exists(x.FilePath));
                                foreach (var mm in _manualModels)
                                    if (!models.Any(x => string.Equals(x.FilePath, mm.FilePath, StringComparison.OrdinalIgnoreCase))) models.Insert(0, mm);
                            }
                            r.Models = models;
                            r.McpConfigs = SafeScan("MCP", () => _mcpAuditor.ScanAll(), prev.McpConfigs);
                            r.WindowsAi = SafeScan("Windows-AI", () => _shadowScanner.ScanWindowsAi(), prev.WindowsAi);
                            r.Persistence = SafeScan("Persistens", () => _threatEngine.ScanWithBaseline(_persistAuditor, _audit, Application.ExecutablePath), prev.Persistence);
                            r.Extensions = SafeScan("Webbläsartillägg", () => _persistAuditor.ScanAllBrowserExtensions(), prev.Extensions);
                            r.SelfIntegrity = SafeScan("Programintegritet", () => SelfIntegrityChecker.Verify(_baseDir, _audit, _policy, _mcpAuditor), prev.SelfIntegrity);
                            // Skanningsfel (oläsbara filer/nycklar m.m.) skrivs en gång var till revisionsloggen.
                            try
                            {
                                if (_modelScanner.LastResult != null) _modelScanner.LastResult.LogErrors(_threatLogger, _audit);
                                LogScanErrors("ModelScanner", _modelScanner.LastScanErrors);
                                LogScanErrors("MCP", _mcpAuditor.LastScanErrors);
                                LogScanErrors("Persistens", _persistAuditor.LastScanErrors);
                            }
                            catch (Exception lex) { _threatLogger.LogErrorOnce(_audit, "Skanningsfel", lex.Message); }
                            _slowScanDone = true;
                        }
                        else
                        {
                            r.ShadowAi = prev.ShadowAi;
                            r.Models = prev.Models;
                            r.McpConfigs = prev.McpConfigs;
                            r.WindowsAi = prev.WindowsAi;
                            r.Persistence = prev.Persistence;
                            r.Extensions = prev.Extensions;
                            r.SelfIntegrity = prev.SelfIntegrity;
                        }

                        r.FirewallLockdownActive = _enforcer.IsFirewallLockdownActive();
                        r.HostsLockdownActive = _enforcer.IsHostsLockdownActive();
                        r.DotBlocked = _enforcer.IsDotBlocked();
                        r.DohBlocked = _enforcer.IsDohBlocked();
                        r.FimAlerts = SafeScan("Filintegritet", () => SiemActiveFim(), new List<RuleAlert>());
                        _threatEngine.Analyze(r, _policy.TotalLockdownActive);

                        // Nya hotfynd skrivs en gång var till den hash-kedjade loggen (och därmed Syslog/SIEM).
                        fresh = SafeScan("Hotloggning", () => _threatLogger.LogNew(r, _audit), fresh);
                        try { SiemOnScan(r, full); } catch (Exception sex) { _threatLogger.LogErrorOnce(_audit, "SIEM", sex.Message); }
                        r.AuditVerify = VerifyChainSafe();
                        r.AuditEntries = SafeScan("Loggläsning", () => _audit.ReadAll(250), prev.AuditEntries ?? new List<AuditEntry>());
                        return r;
                    });

                    if (_exiting) return;
                    _lastReport = report;
                    _lastVerify = report.AuditVerify;
                    _lastAuditEntries = report.AuditEntries;
                    if (full && manual)
                    {
                        SetStatusRight(_stickyStatus ?? ("Fullskanning klar " + DateTime.Now.ToString("HH:mm:ss") + " · F5 uppdaterar"));
                        _stickyStatus = null;
                    }
                    ProcessPendingRemoteOrder();
                    UpdateUi();
                    NotifyNewThreats(fresh);
                }
                catch (Exception ex)
                {
                    _threatLogger.LogErrorOnce(_audit, "Skanning", ex.Message);
                    SetStatusRight("Skanningsfel: " + ex.Message);
                }
                finally
                {
                    wantFull = _scheduler.End();
                }
                if (!wantFull) return;
            }
        }

        private static string ThreatLabel(string action)
        {
            switch (action)
            {
                case "THREAT_TUNNEL": return "Tunnel";
                case "THREAT_SIEM": return "SIEM-larm";
                case "THREAT_FIM": return "Filändring";
                case "THREAT_REMOTE": return "Fjärråtkomst";
                case "THREAT_PROCESS": return "Process";
                case "THREAT_BEHAVIOR": return "Beteendelarm";
                case "THREAT_EXPOSED_PORT": return "Exponerad port";
                case "THREAT_MODEL": return "Modellfil";
                case "THREAT_MCP": return "MCP";
                case "THREAT_PERSISTENCE": return "Autostart";
                case "THREAT_EXTENSION": return "Tillägg";
                default: return "Osäker process";
            }
        }

        private void NotifyNewThreats(List<ThreatEvent> fresh)
        {
            var list = ThreatLogger.SelectForToast(fresh, _policy.Settings).OrderByDescending(e => e.HighRisk).ToList();
            if (list.Count == 0) return;
            int high = list.Count(e => e.HighRisk);
            string title = high > 0
                ? "HashaGO: " + high + (high == 1 ? " nytt högriskfynd" : " nya högriskfynd")
                : "HashaGO: " + list.Count + (list.Count == 1 ? " nytt osäkert fynd" : " nya osäkra fynd");
            var lines = list.Take(3).Select(e =>
            {
                string l = ThreatLabel(e.Action) + ": " + e.Target;
                return l.Length > 70 ? l.Substring(0, 67) + "..." : l;
            }).ToList();
            if (list.Count > 3) lines.Add("… och " + (list.Count - 3) + " till.");
            ShowBalloon(6000, title, string.Join("\n", lines), high > 0 ? ToolTipIcon.Warning : ToolTipIcon.Info);
        }

        private string GetPolicyWarning()
        {
            var parts = new List<string>();
            if (!string.IsNullOrEmpty(_policy.LoadWarning)) parts.Add(_policy.LoadWarning);
            else if (_policy.RulesReadOnly || _policy.SettingsReadOnly) parts.Add("Programmet kör i skrivskyddat läge för policyfiler.");
            if (_policy.TamperDetected) parts.Add("Policyfilerna (inställningar eller regler) har ändrats utanför programmet. Granska dem och godkänn ändringen på sidan Regler.");
            return parts.Count == 0 ? null : string.Join("\n", parts);
        }

        private void ApplyPolicyWarningToStatus()
        {
            string w = GetPolicyWarning();
            if (w == null) { _lblStatusLeft.ForeColor = RetroColors.TextDark; return; }
            string tag = _policy.RulesReadOnly || _policy.SettingsReadOnly ? "VARNING: POLICYFIL KUNDE INTE LÄSAS (SKRIVSKYDDAT)" : "VARNING: POLICY ÄNDRAD UTANFÖR APPEN";
            _lblStatusLeft.ForeColor = RetroColors.LockdownRed;
            _lblStatusLeft.Text = tag + " · " + _lblStatusLeft.Text;
        }

        private void ShowPolicyWarningOnce()
        {
            if (_loadWarningShown) return;
            _loadWarningShown = true;
            string w = GetPolicyWarning();
            if (w == null) return;
            MessageBox.Show(this, w.Replace("\n", "\n\n"), "Varning – policyfiler", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        private bool EnsurePolicyWritable(bool rules)
        {
            if (rules ? !_policy.RulesReadOnly : !_policy.SettingsReadOnly) return true;
            MessageBox.Show((rules ? "Reglerna" : "Inställningarna") + " är skrivskyddade eftersom filen inte kunde läsas vid start.\n\n" + _policy.LoadWarning,
                "Skrivskyddat läge", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return false;
        }

        private void ResetSettingsControls()
        {
            var st = _policy.Settings;
            _chkAutoBlock.Checked = st.AutoBlockOsaker;
            _chkTerminateLock.Checked = st.TerminateOnLockdown;
            _chkBlockDoh.Checked = st.BlockPublicDohOnLockdown;
            _chkBlockAiIps.Checked = st.BlockResolvedAiIpsOnLockdown;
            _chkEventLogBehavior.Checked = st.EnableEventLogBehaviorCheck;
            _chkStartWin.Checked = st.StartWithWindows;
            _chkToastOsaker.Checked = st.ToastOsaker;
            _chkToastHigh.Checked = st.ToastHighRisk;
            _chkShowHud.Checked = st.ShowSysMonHud;
            _numPoll.Value = Math.Max(2, Math.Min(60, st.PollSecs));
        }

        private void InitSysMonHud()
        {
            try
            {
                _sysMonHud = new SysMonHudForm(
                    _baseDir,
                    () => RestoreFromTray(),
                    async act => await ToggleTotalLockdownAsync(act),
                    () =>
                    {
                        _policy.Settings.ShowSysMonHud = false;
                        _policy.Save();
                        ApplySysMonHudVisibility(false);
                    });
                SyncHudAiState();
                ApplySysMonHudVisibility(_policy.Settings.ShowSysMonHud);
            }
            catch { }
        }

        private void ToggleSysMonHud()
        {
            bool next = !(_sysMonHud != null && _sysMonHud.Visible);
            _policy.Settings.ShowSysMonHud = next;
            _policy.Save();
            ApplySysMonHudVisibility(next);
        }

        private void ApplySysMonHudVisibility(bool show)
        {
            if (_sysMonHud != null && !_sysMonHud.IsDisposed)
            {
                if (show) { if (!_sysMonHud.Visible) _sysMonHud.Show(); }
                else { if (_sysMonHud.Visible) _sysMonHud.Hide(); }
            }
            if (_btnHudToggle != null)
            {
                _btnHudToggle.Text = show ? "HUD: PÅ" : "HUD: AV";
                _btnHudToggle.BackColor = show ? RetroColors.BadgeMint : RetroColors.PanelBg;
            }
            if (_chkShowHud != null) _chkShowHud.Checked = show;
            if (_miTrayHud != null) _miTrayHud.Checked = show;
        }

        private void SyncHudAiState()
        {
            if (_sysMonHud == null || _sysMonHud.IsDisposed) return;
            try
            {
                bool locked = _policy.TotalLockdownActive;
                bool portOpen = !locked && AiActivityEvaluator.IsLocalLlmPortOpen();
                var snap = AiActivityEvaluator.Compute(
                    locked,
                    _lastReport != null ? _lastReport.Processes : null,
                    _lastReport != null ? _lastReport.Network : null,
                    _policy,
                    portOpen);
                _sysMonHud.UpdateAiState(snap);
            }
            catch { }
        }

        private void UpdateUi()
        {
            SyncHudAiState();
            bool locked = _policy.TotalLockdownActive;
            int allowCount = _policy.Overrides.Values.Count(v => v.Allowlisted && !v.Blocked);

            int totalItems = DashboardFilters.Count(_lastReport, DashboardFilters.Poster);
            int trov = DashboardFilters.Count(_lastReport, DashboardFilters.Trovardiga);
            int okand = DashboardFilters.Count(_lastReport, DashboardFilters.Okanda);
            int osak = DashboardFilters.Count(_lastReport, DashboardFilters.Osakra);
            int hog = DashboardFilters.Count(_lastReport, DashboardFilters.Hogrisk);
            int fjarr = DashboardFilters.Count(_lastReport, DashboardFilters.Fjarr);

            if (locked)
            {
                _lblSubtitle.Text = "TOTAL AI-LÅSNING AKTIV · ALL AI BLOCKERAD (även tillåten AI) · " + AppMeta.Edition;
                _lblSubtitle.ForeColor = RetroColors.LockdownRed;
                _lblPolicyBadge.Text = "TOTAL LÅSNING";
                _lblPolicyBadge.BackColor = RetroColors.LockdownRed;
                _lblPolicyBadge.ForeColor = Color.White;
                _lblFackBadge.Text = "Fack: LÅST";
                _lblFackBadge.BackColor = RetroColors.LockdownRed;
                _lblFackBadge.ForeColor = Color.White;

                _bannerPanel.BackColor = RetroColors.LockdownBanner;
                _lblBanner.ForeColor = Color.White;
                _lblBanner.Font = BannerFontBold;
                _lblBanner.Text = "TOTAL AI-LÅSNING AKTIV — ALL AI ÄR TILLFÄLLIGT BLOCKERAD (inklusive alla " + allowCount + " tillåtna/vitlistade AI-poster). Sparade regler ligger säkert bevarade och återställs automatiskt vid Återställ.";

                _btnLockdown.Text = "AVSLUTA LÅSNING";
                _btnLockdown.BackColor = RetroColors.LockdownRed;
                _btnLockdown.ForeColor = Color.White;
                _lblCrtTitle.Text = "TOTAL AI-LÅSNING AKTIV · v" + AppMeta.Version;
                _lblCrtTitle.ForeColor = RetroColors.LockdownRed;
            }
            else
            {
                _lblSubtitle.Text = "Övervakar · Policy: Tillåt allt · " + AppMeta.Edition;
                _lblSubtitle.ForeColor = RetroColors.TextMuted;
                _lblPolicyBadge.Text = "TILLÅT ALLT";
                _lblPolicyBadge.BackColor = Color.White;
                _lblPolicyBadge.ForeColor = RetroColors.TextDark;
                bool needsLook = osak > 0 || hog > 0 || _lastReport.Alerts.Count > 0;
                _lblFackBadge.Text = needsLook ? "Fack: Behöver titt" : "Fack: Rent";
                _lblFackBadge.BackColor = needsLook ? RetroColors.BadgeYellow : RetroColors.BadgeMint;
                _lblFackBadge.ForeColor = RetroColors.TextDark;

                _bannerPanel.BackColor = RetroColors.Bg;
                _lblBanner.ForeColor = RetroColors.TextDark;
                _lblBanner.Font = BannerFontRegular;
                _lblBanner.Text = "Standardpolicy: Tillåt allt. Appen upptäcker, klassar, loggar kryptografiskt och varnar för hot. 'Blockera all AI' blockerar tillfälligt ALL AI — inklusive tillåten AI.";

                _btnLockdown.Text = "Blockera all AI";
                _btnLockdown.BackColor = RetroColors.BtnBlush;
                _btnLockdown.ForeColor = RetroColors.TextDark;
                _lblCrtTitle.Text = "SYS_INIT OK · v" + AppMeta.Version;
                _lblCrtTitle.ForeColor = RetroColors.TextDark;
            }

            var vr = _lastVerify ?? new AuditVerifyResult { Valid = true, Message = "Verifiering pågår..." };
            string polWarn = GetPolicyWarning();
            bool integOk = _lastReport.SelfIntegrity == null || _lastReport.SelfIntegrity.AllValid;
            if (polWarn != null && !locked) { _lblCrtTitle.Text = "VARNING · POLICY · v" + AppMeta.Version; _lblCrtTitle.ForeColor = RetroColors.LockdownRed; }
            _txtCrt.Text =
                (polWarn != null ? "!! VARNING:   " + polWarn.Replace("\n", "\r\n!! VARNING:   ") + "\r\n" : "") +
                "Version:      " + AppMeta.Name + " v" + AppMeta.Version + " · Regler " + AppMeta.RulesVersion + " (" + (_lastReport.IsAdmin ? "Admin" : "Standardanvändare") + ")\r\n" +
                "Policy:       " + (locked ? "TOTAL AI-LÅSNING (ALL AI BLOCKERAD inkl. vitlistad)" : "Tillåt allt · Djupförsvar aktivt") + "\r\n" +
                "Tillåten AI:  " + allowCount + " sparade regler" + (locked ? " [TILLFÄLLIGT ÖVERSTYRDA]" : " [AKTIVA]") + "\r\n" +
                "Nätverkslås:  Brandvägg=" + (_lastReport.FirewallLockdownActive ? "AKTIV" : "AV") + " · DoT(853)=" + (_lastReport.DotBlocked ? "SPÄRRAD" : "AV") + " · DoH=" + (_lastReport.DohBlocked ? "SPÄRRAD" : "AV") + " · Hosts=" + (_lastReport.HostsLockdownActive ? "AKTIV" : "AV") + "\r\n" +
                "Djupförsvar:  Modeller=" + _lastReport.Models.Count + " · MCP=" + _lastReport.McpConfigs.Count + " · Sigma=" + _lastReport.BehaviorAlerts.Count + " · Tillägg=" + _lastReport.Extensions.Count + "\r\n" +
                "Integritet:   " + (integOk && vr.Valid ? "INTAKT (" + vr.TotalEntries + " SHA-256 SIEM-poster)" : "VARNING — kör Verifiera programintegritet") + "\r\n" +
                "Senast skann: " + _lastReport.ScannedAt.ToString("HH:mm:ss") + " · Kamera=" + _lastReport.ActiveCameraUsers + " · Mikrofon=" + _lastReport.ActiveMicUsers;

            _cardPoster.SetValue(totalItems);
            _cardTrovardiga.SetValue(trov, Color.FromArgb(13, 100, 50));
            _cardOkanda.SetValue(okand);
            _cardOsakra.SetValue(osak, osak > 0 ? RetroColors.LockdownRed : RetroColors.TextDark);
            _cardHogrisk.SetValue(hog, hog > 0 ? RetroColors.LockdownRed : RetroColors.TextDark);
            _cardFjarr.SetValue(fjarr, fjarr > 0 ? Color.DarkOrange : RetroColors.TextDark);

            _lstAlerts.Items.Clear();
            if (_lastReport.Alerts.Count == 0)
            {
                _lstAlerts.Items.Add("• Inga aktiva högrisk- eller kritiska larm i denna avläsning.");
            }
            else
            {
                foreach (var al in _lastReport.Alerts)
                {
                    string tags = (!string.IsNullOrEmpty(al.MitreAtlas) ? al.MitreAtlas : "") +
                                  (!string.IsNullOrEmpty(al.OwaspTag) ? " / " + al.OwaspTag : "");
                    _lstAlerts.Items.Add("[" + al.Severity + " · " + tags + "] " + al.Title + " — " + al.Details);
                }
            }

            PopulateProcessGrid();
            PopulateNetworkGrid();
            PopulateModelsGrid();
            PopulateMcpGrid();
            PopulateShadowGrid();
            PopulateBehaviorGrid();
            PopulateWinAiGrid();
            PopulateRemoteGrid();
            PopulatePersistGrid();
            PopulateExtensionsGrid();
            PopulateRulesGrid();
            UpdateAuditView(false);
            PopulateBaselineView();
            if (_cardFilterKey != null && _activeTab == "Filterlista") PopulateFilterGrid();

            _lblPolicyIntegrity.Text = "Policyintegritet: " + _policy.PolicyIntegrityStatus + (_policy.RulesReadOnly ? " · SKRIVSKYDDAT" : "");
            if (_btnAcceptPolicy != null) _btnAcceptPolicy.Visible = _policy.TamperDetected;
            _lblStatusLeft.Text = totalItems + " poster · " + osak + " osäkra · " + _lastReport.Models.Count + " modeller · " + _lastReport.McpConfigs.Count + " MCP · " + _lastReport.BehaviorAlerts.Count + " Sigma · Integritet: " + (integOk && vr.Valid ? "INTAKT" : "VARNING");
            ApplyPolicyWarningToStatus();
            _trayIcon.Text = AppMeta.Name + " v" + AppMeta.Version + (locked ? " [TOTAL LÅSNING]" : " [Övervakar]");
        }

        private void PopulateProcessGrid()
        {
            string q = (_txtSearchProcs != null ? _txtSearchProcs.Text : "").Trim().ToLowerInvariant();
            _gridProcs.Rows.Clear();
            foreach (var pf in _lastReport.Processes)
            {
                if (!string.IsNullOrEmpty(q) &&
                    !pf.Name.ToLowerInvariant().Contains(q) &&
                    !(pf.ExePath ?? "").ToLowerInvariant().Contains(q) &&
                    !(pf.Category ?? "").ToLowerInvariant().Contains(q))
                    continue;

                string shortHash = string.IsNullOrEmpty(pf.Sha256) ? "-" : pf.Sha256.Substring(0, Math.Min(14, pf.Sha256.Length)) + "...";
                int idx = _gridProcs.Rows.Add(
                    pf.Pid,
                    pf.Name + (pf.IsSuspended ? " [PAUSAD]" : ""),
                    pf.Category,
                    pf.IsSigned ? ("✓ " + pf.Publisher) : "✗ Osignerad",
                    pf.RiskLevel.ToUpperInvariant() + " (" + pf.RiskScore + ")",
                    pf.Decision != null ? pf.Decision.SwedishLabel : "",
                    pf.ParentName + " (" + pf.ParentPid + ")",
                    shortHash
                );
                _gridProcs.Rows[idx].Tag = pf;
                if (pf.Decision != null && pf.Decision.IsBlocked)
                    _gridProcs.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 224, 224);
            }
        }

        private void PopulateNetworkGrid()
        {
            _gridNet.Rows.Clear();
            foreach (var n in _lastReport.Network)
            {
                int idx = _gridNet.Rows.Add(
                    n.Protocol ?? "TCP4",
                    n.Pid, n.ProcessName,
                    n.LocalAddress + ":" + n.LocalPort,
                    n.RemoteAddress + ":" + n.RemotePort,
                    n.State, n.EndpointLabel,
                    (n.MitreAtlas ?? "") + " / " + (n.OwaspTag ?? ""),
                    n.Decision != null ? n.Decision.SwedishLabel : ""
                );
                if (n.IsTunnel || n.IsLanExposed || (n.Decision != null && n.Decision.IsBlocked))
                    _gridNet.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 224, 224);
            }
        }

        private void PopulateModelsGrid()
        {
            _gridModels.Rows.Clear();
            foreach (var m in _lastReport.Models)
            {
                int idx = _gridModels.Rows.Add(
                    m.FileName, m.Format,
                    m.RiskLevel.ToUpperInvariant() + " (" + m.RiskScore + ")",
                    (m.MitreAtlas ?? "") + " / " + (m.OwaspTag ?? ""),
                    m.Details, m.FilePath
                );
                _gridModels.Rows[idx].Tag = m;
                if (m.RiskScore >= 70)
                    _gridModels.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 215, 215);
            }
        }

        private void PopulateMcpGrid()
        {
            _gridMcp.Rows.Clear();
            foreach (var m in _lastReport.McpConfigs)
            {
                int idx = _gridMcp.Rows.Add(
                    m.ServerName, m.PinStatus,
                    m.RiskLevel.ToUpperInvariant() + " (" + m.RiskScore + ")",
                    (m.MitreAtlas ?? "") + " / " + (m.OwaspTag ?? ""),
                    m.Command, m.Details, m.ConfigPath
                );
                _gridMcp.Rows[idx].Tag = m;
                if (m.IsRugPull || m.RiskScore >= 70)
                    _gridMcp.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 210, 210);
            }
        }

        private void PopulateShadowGrid()
        {
            _gridShadow.Rows.Clear();
            foreach (var s in _lastReport.ShadowAi)
                _gridShadow.Rows.Add(s.Kind, s.Title, s.RiskLevel.ToUpperInvariant() + " (" + s.RiskScore + ")", s.Location, s.Details);
        }

        private void PopulateBehaviorGrid()
        {
            _gridBehavior.Rows.Clear();
            foreach (var b in _lastReport.BehaviorAlerts)
            {
                int idx = _gridBehavior.Rows.Add(
                    b.RuleId, b.RuleName,
                    b.RiskLevel.ToUpperInvariant() + " (" + b.RiskScore + ")",
                    (b.MitreAtlas ?? "") + " / " + (b.OwaspTag ?? ""),
                    b.ProcessName + " (" + b.Pid + ")",
                    b.ParentName, b.Details + (string.IsNullOrEmpty(b.CommandLine) ? "" : " | " + b.CommandLine)
                );
                _gridBehavior.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 220, 220);
            }
        }

        private void PopulateWinAiGrid()
        {
            _gridWinAi.Rows.Clear();
            foreach (var w in _lastReport.WindowsAi)
                _gridWinAi.Rows.Add(w.Component, w.Status, w.RiskLevel.ToUpperInvariant(), w.RegistryOrPath);
        }

        private void PopulateRemoteGrid()
        {
            _gridRemote.Rows.Clear();
            foreach (var p in _lastReport.Processes.Where(x => x.IsRemoteAccess))
                _gridRemote.Rows.Add("Fjärrprocess", p.Name + " (PID " + p.Pid + ")", p.RiskLevel.ToUpperInvariant(), p.ExePath);
            foreach (var n in _lastReport.Network.Where(x => x.IsTunnel))
                _gridRemote.Rows.Add("Omvänd Tunnel", n.ProcessName + " (" + n.Protocol + " :" + n.LocalPort + ")", "KRITISK", n.EndpointLabel);
            foreach (var c in _lastReport.Privacy.ActiveCameraApps)
                _gridRemote.Rows.Add("Kamera AKTIV", c, "HÖG", "Windows ConsentStore aktiv kamerasession");
            foreach (var m in _lastReport.Privacy.ActiveMicApps)
                _gridRemote.Rows.Add("Mikrofon AKTIV", m, "HÖG", "Windows ConsentStore aktiv mikrofonsession");
        }

        private void PopulatePersistGrid()
        {
            _gridPersist.Rows.Clear();
            foreach (var per in _lastReport.Persistence)
            {
                int idx = _gridPersist.Rows.Add(
                    per.Source, per.Name, per.RiskLevel.ToUpperInvariant() + " (" + per.RiskScore + ")",
                    per.IsNewSinceBaseline ? "JA (NY)" : "Nej",
                    (per.MitreAtlas ?? "") + " / " + (per.OwaspTag ?? ""),
                    per.Reason ?? "",
                    per.Command
                );
                if (per.IsNewSinceBaseline || per.RiskScore >= 70)
                    _gridPersist.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 226, 210);
            }
        }

        private void PopulateExtensionsGrid()
        {
            _gridExtensions.Rows.Clear();
            foreach (var ext in _lastReport.Extensions)
            {
                int idx = _gridExtensions.Rows.Add(
                    ext.Browser, ext.Profile, ext.Name,
                    ext.IsAiRelated ? "JA (AI)" : "Behörighetsrisk",
                    ext.RiskLevel.ToUpperInvariant() + " (" + ext.RiskScore + ")",
                    ext.HighRiskPermissions,
                    (ext.MitreAtlas ?? "") + " / " + (ext.OwaspTag ?? "")
                );
                if (ext.RiskScore >= 75)
                    _gridExtensions.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 226, 210);
            }
        }

        private void PopulateRulesGrid()
        {
            _gridRules.Rows.Clear();
            foreach (var kv in _policy.Overrides)
            {
                string saved = kv.Value.Blocked ? "BLOCKERAD" : (kv.Value.Allowlisted ? "TILLÅTEN (Vitlistad)" : "Övervakad");
                var dec = _policy.Evaluate(kv.Key, true, false, kv.Value.Verdict ?? "okänd");
                int idx = _gridRules.Rows.Add(kv.Key, saved, dec.SwedishLabel);
                if (dec.OverriddenAllowlist)
                    _gridRules.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 215, 215);
            }
        }

        private AuditVerifyResult VerifyChainSafe()
        {
            try { return _audit.VerifyChain(); }
            catch (Exception ex) { return new AuditVerifyResult { Valid = false, Message = "Kunde inte verifiera loggkedjan: " + ex.Message }; }
        }

        private async void UpdateAuditView(bool showPopup)
        {
            AuditVerifyResult vr = _lastVerify;
            if (showPopup)
            {
                if (_auditVerifyBusy) return;
                _auditVerifyBusy = true;
                _lblLogVerify.Text = "Verifierar loggkedjan...";
                try
                {
                    var data = await Task.Run(() => Tuple.Create(VerifyChainSafe(), SafeScan("Loggläsning", () => _audit.ReadAll(250), new List<AuditEntry>())));
                    vr = _lastVerify = data.Item1;
                    _lastAuditEntries = data.Item2;
                }
                catch (Exception ex) { vr = new AuditVerifyResult { Valid = false, Message = ex.Message }; }
                finally { _auditVerifyBusy = false; }
                if (_exiting) return;
            }
            if (vr == null) return;
            _lblLogVerify.Text = vr.Valid ? ("✓ " + vr.Message) : ("✗ " + vr.Message);
            _lblLogVerify.ForeColor = vr.Valid ? Color.FromArgb(13, 100, 50) : RetroColors.LockdownRed;

            var entries = _lastAuditEntries ?? new List<AuditEntry>();
            _gridLog.Rows.Clear();
            for (int i = entries.Count - 1; i >= 0; i--)
            {
                var e = entries[i];
                if (e == null) continue;
                string h = e.entry_hash != null && e.entry_hash.Length > 14 ? e.entry_hash.Substring(0, 14) + "..." : e.entry_hash;
                _gridLog.Rows.Add(e.seq, e.ts_local, e.kind, e.action, e.target, e.details, h);
            }
            if (showPopup)
                MessageBox.Show(vr.Message, "Kryptografisk Loggintegritet", MessageBoxButtons.OK, vr.Valid ? MessageBoxIcon.Information : MessageBoxIcon.Error);
        }

        private void PopulateBaselineView()
        {
            var b = _threatEngine.CurrentBaseline;
            if (b == null)
            {
                _txtBaselineInfo.Text = "Ingen baslinje finns ännu. Den skapas automatiskt vid den första fullskanningen.\r\nDärefter flaggas alla nya Run-nycklar, autostartfiler och tjänster.";
                return;
            }
            _txtBaselineInfo.Text =
                "BASLINJE AKTIV\r\n" +
                "Skapad:         " + b.CreatedAt + "\r\n" +
                "Ursprung:       " + (b.Origin ?? "Äldre format") + "\r\n" +
                "Processer:      " + b.ProcessIds.Count + " st\r\n" +
                "Persistens:     " + b.PersistenceIds.Count + " st\r\n" +
                "Shadow-AI/MCP:  " + b.ShadowAiIds.Count + " st\r\n\r\n" +
                "Nya persistensposter sedan baslinjen: " + _lastReport.Persistence.Count(x => x.IsNewSinceBaseline) + "\r\n" +
                string.Join("", _lastReport.Persistence.Where(x => x.IsNewSinceBaseline).Take(50).Select(x => "  • [" + x.RiskScore + "] " + x.Source + ": " + x.Name + "\r\n").ToArray()) +
                "\r\nKlicka på 'Spara ny baslinje nu' för att godta nuvarande tillstånd.";
        }

        private void WireCard(MetricCard card, string key)
        {
            if (card == null) return;
            string k = key;
            card.MakeClickable("Klicka för att öppna listan: " + DashboardFilters.DisplayName(k));
            card.CardClicked += (s, e) => OpenCardFilter(k);
        }

        private Control BuildFilterPage()
        {
            var root = new Panel { BackColor = RetroColors.Bg };
            var bar = new BevelPanel { Dock = DockStyle.Top, Height = 48, Padding = new Padding(8, 6, 8, 6) };

            var btnAll = new RetroButton
            {
                Text = "Visa alla",
                Size = new Size(110, 30),
                Location = new Point(8, 9),
                Font = new Font("Segoe UI", 9f, FontStyle.Bold)
            };
            btnAll.Click += (s, e) => { _cardFilterKey = null; SwitchTab("Översikt"); };
            bar.Controls.Add(btnAll);

            var btnBack = new RetroButton
            {
                Text = "Tillbaka till Översikt",
                Size = new Size(160, 30),
                Location = new Point(124, 9)
            };
            btnBack.Click += (s, e) => { _cardFilterKey = null; SwitchTab("Översikt"); };
            bar.Controls.Add(btnBack);

            _lblFilterBanner = new Label
            {
                Text = "Filter aktivt",
                Location = new Point(296, 14),
                AutoSize = true,
                UseMnemonic = false,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = RetroColors.TealActive
            };
            bar.Controls.Add(_lblFilterBanner);

            _gridFilter = CreateRetroGrid();
            _gridFilter.Columns.Add("Type", "Typ");
            _gridFilter.Columns.Add("Name", "Namn");
            _gridFilter.Columns.Add("Category", "Kategori");
            _gridFilter.Columns.Add("Verdict", "Klassning");
            _gridFilter.Columns.Add("Risk", "Risk");
            _gridFilter.Columns.Add("Details", "Detaljer");
            _gridFilter.Columns["Type"].FillWeight = 60;
            _gridFilter.Columns["Name"].FillWeight = 120;
            _gridFilter.Columns["Category"].FillWeight = 80;
            _gridFilter.Columns["Verdict"].FillWeight = 60;
            _gridFilter.Columns["Risk"].FillWeight = 60;
            _gridFilter.Columns["Details"].FillWeight = 260;
            _gridFilter.CellDoubleClick += (s, e) =>
            {
                if (e.RowIndex < 0) return;
                var it = _gridFilter.Rows[e.RowIndex].Tag as DashboardItem;
                if (it != null && !string.IsNullOrEmpty(it.TargetTab) && it.TargetTab != "Översikt" && _pages.ContainsKey(it.TargetTab))
                    SwitchTab(it.TargetTab);
            };

            root.Controls.Add(_gridFilter);
            root.Controls.Add(bar);
            return root;
        }

        private void OpenCardFilter(string key)
        {
            _cardFilterKey = key;
            PopulateFilterGrid();
            SwitchTab("Filterlista");
            if (_navButtons.ContainsKey("Översikt"))
            {
                _navButtons["Översikt"].IsActiveTab = true;
                _navButtons["Översikt"].Invalidate();
            }
        }

        private void PopulateFilterGrid()
        {
            if (_gridFilter == null || _cardFilterKey == null) return;
            var items = DashboardFilters.Select(_lastReport, _cardFilterKey);
            _lblFilterBanner.Text = DashboardFilters.BannerText(_lastReport, _cardFilterKey, items.Count);
            _gridFilter.Rows.Clear();
            foreach (var it in items)
            {
                int idx = _gridFilter.Rows.Add(it.Type, it.Name, it.Category, it.Verdict, it.Risk, it.Details);
                _gridFilter.Rows[idx].Tag = it;
                if (it.Risk != null && (it.Risk.StartsWith("HÖG") || it.Risk.StartsWith("KRITISK") || it.Verdict == "osäker"))
                    _gridFilter.Rows[idx].DefaultCellStyle.BackColor = Color.FromArgb(255, 226, 210);
            }
            if (items.Count == 0)
            {
                int idx = _gridFilter.Rows.Add("", "Inga objekt i denna kategori just nu.", "", "", "", "");
                _gridFilter.Rows[idx].DefaultCellStyle.ForeColor = RetroColors.TextMuted;
            }
        }

        private static DataGridView CreateRetroGrid()
        {
            var g = new DataGridView
            {
                Dock = DockStyle.Fill,
                BackgroundColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                ReadOnly = true,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = false,
                RowHeadersVisible = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                Font = new Font("Segoe UI", 8.8f)
            };
            g.ColumnHeadersDefaultCellStyle.BackColor = RetroColors.Bg;
            g.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 8.8f, FontStyle.Bold);
            g.EnableHeadersVisualStyles = false;
            return g;
        }
    }
}
