using System;
using System.Drawing;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace HashaGoAiManager
{
    public static class PinManager
    {
        public const int Pbkdf2Iterations = 100000;

        public static string GenerateSaltHex()
        {
            byte[] salt = new byte[16];
            using (var rng = new RNGCryptoServiceProvider())
                rng.GetBytes(salt);
            return ToHex(salt);
        }

        /// <summary>Standard RFC 2898 PBKDF2-HMAC-SHA256 (100,000 iterations, 32-byte key).</summary>
        public static string DerivePinHashHex(string pin, string saltHex, int iterations)
        {
            byte[] password = Encoding.UTF8.GetBytes(pin ?? "");
            byte[] salt = FromHex(saltHex ?? "");
            byte[] derived = Pbkdf2Sha256(password, salt, iterations, 32);
            return ToHex(derived);
        }

        private static byte[] Pbkdf2Sha256(byte[] password, byte[] salt, int iterations, int dkLen)
        {
            using (var hmac = new HMACSHA256(password))
            {
                int hLen = 32;
                int blocks = (dkLen + hLen - 1) / hLen;
                byte[] dk = new byte[dkLen];
                byte[] saltBlock = new byte[salt.Length + 4];
                Buffer.BlockCopy(salt, 0, saltBlock, 0, salt.Length);

                for (int block = 1; block <= blocks; block++)
                {
                    saltBlock[salt.Length] = (byte)((block >> 24) & 0xFF);
                    saltBlock[salt.Length + 1] = (byte)((block >> 16) & 0xFF);
                    saltBlock[salt.Length + 2] = (byte)((block >> 8) & 0xFF);
                    saltBlock[salt.Length + 3] = (byte)(block & 0xFF);

                    byte[] u = hmac.ComputeHash(saltBlock);
                    byte[] t = new byte[hLen];
                    Buffer.BlockCopy(u, 0, t, 0, hLen);

                    for (int i = 1; i < iterations; i++)
                    {
                        u = hmac.ComputeHash(u);
                        for (int j = 0; j < hLen; j++) t[j] ^= u[j];
                    }

                    int offset = (block - 1) * hLen;
                    int copyLen = Math.Min(hLen, dkLen - offset);
                    Buffer.BlockCopy(t, 0, dk, offset, copyLen);
                }
                return dk;
            }
        }

        public static void SetPrimaryPin(AppSettings settings, string pin)
        {
            if (string.IsNullOrWhiteSpace(pin) || pin.Length < 4)
                throw new ArgumentException("Admin-PIN måste vara minst 4 tecken.");
            settings.AdminPinSalt = GenerateSaltHex();
            settings.AdminPinHash = DerivePinHashHex(pin, settings.AdminPinSalt, Pbkdf2Iterations);
            settings.AdminPinEnabled = true;
        }

        public static void SetSecondaryPin(AppSettings settings, string secondaryPin, string primaryPinForCheck)
        {
            if (string.IsNullOrWhiteSpace(secondaryPin) || secondaryPin.Length < 4)
                throw new ArgumentException("Tvåmans-PIN (Admin 2) måste vara minst 4 tecken.");
            if (!string.IsNullOrEmpty(primaryPinForCheck) && secondaryPin == primaryPinForCheck)
                throw new ArgumentException("Tvåmanslås kräver två olika PIN-koder (Admin 1 och Admin 2 får inte vara identiska).");
            settings.SecondAdminPinSalt = GenerateSaltHex();
            settings.SecondAdminPinHash = DerivePinHashHex(secondaryPin, settings.SecondAdminPinSalt, Pbkdf2Iterations);
            settings.FourEyesEnabled = true;
        }

        public static void ClearPins(AppSettings settings)
        {
            settings.AdminPinEnabled = false;
            settings.AdminPinSalt = "";
            settings.AdminPinHash = "";
            settings.FourEyesEnabled = false;
            settings.SecondAdminPinSalt = "";
            settings.SecondAdminPinHash = "";
        }

        public static bool VerifyPrimaryPin(AppSettings settings, string pin)
        {
            if (settings == null || !settings.AdminPinEnabled) return true;
            if (string.IsNullOrEmpty(settings.AdminPinSalt) || string.IsNullOrEmpty(settings.AdminPinHash)) return false;
            string actual = DerivePinHashHex(pin ?? "", settings.AdminPinSalt, Pbkdf2Iterations);
            return ClusterCrypto.ConstantTimeEquals(actual, settings.AdminPinHash);
        }

        public static bool VerifySecondaryPin(AppSettings settings, string pin)
        {
            if (settings == null || !settings.FourEyesEnabled) return true;
            if (string.IsNullOrEmpty(settings.SecondAdminPinSalt) || string.IsNullOrEmpty(settings.SecondAdminPinHash)) return false;
            string actual = DerivePinHashHex(pin ?? "", settings.SecondAdminPinSalt, Pbkdf2Iterations);
            return ClusterCrypto.ConstantTimeEquals(actual, settings.SecondAdminPinHash);
        }

        public static bool VerifyAuthorization(AppSettings settings, string primaryPin, string secondaryPin)
        {
            if (settings == null || !settings.AdminPinEnabled) return true;
            if (!VerifyPrimaryPin(settings, primaryPin)) return false;
            if (settings.FourEyesEnabled)
            {
                if (string.IsNullOrEmpty(secondaryPin) || secondaryPin == primaryPin) return false;
                if (!VerifySecondaryPin(settings, secondaryPin)) return false;
            }
            return true;
        }

        private static string ToHex(byte[] bytes)
        {
            var sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }

        private static byte[] FromHex(string hex)
        {
            if (string.IsNullOrEmpty(hex) || hex.Length % 2 != 0) return new byte[0];
            byte[] res = new byte[hex.Length / 2];
            for (int i = 0; i < res.Length; i++)
                res[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return res;
        }
    }

    public class PinPromptDialog : Form
    {
        private readonly TextBox _txtPin1;
        private readonly TextBox _txtPin2;
        private readonly bool _requireFourEyes;

        public string PrimaryPin { get { return _txtPin1.Text; } }
        public string SecondaryPin { get { return _txtPin2 != null ? _txtPin2.Text : ""; } }

        public PinPromptDialog(string operationTitle, bool requireFourEyes)
        {
            _requireFourEyes = requireFourEyes;
            Text = requireFourEyes ? "Tvåmanslås (4-ögonprincipen) — HashaGO NetShield" : "Admin-PIN krävs — HashaGO NetShield";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = false;
            MinimizeBox = false;
            BackColor = RetroColors.Bg;
            Font = new Font("Segoe UI", 9f);
            ClientSize = new Size(410, requireFourEyes ? 225 : 165);

            var panel = new BevelPanel { Dock = DockStyle.Fill, Padding = new Padding(12) };
            Controls.Add(panel);

            var lblInfo = new Label
            {
                Text = "Åtgärd: " + operationTitle + (requireFourEyes ? "\nKräver godkännande av två separata administratörer." : "\nAnge administratörs-PIN för att fortsätta."),
                Location = new Point(12, 10),
                Size = new Size(380, 38),
                ForeColor = RetroColors.TextDark
            };
            panel.Controls.Add(lblInfo);

            var lbl1 = new Label { Text = "Admin 1 PIN:", Location = new Point(12, 58), Size = new Size(110, 22) };
            _txtPin1 = new TextBox { Location = new Point(128, 56), Size = new Size(256, 24), PasswordChar = '*' };
            panel.Controls.Add(lbl1);
            panel.Controls.Add(_txtPin1);

            int btnY = 104;
            if (requireFourEyes)
            {
                var lbl2 = new Label { Text = "Admin 2 PIN:", Location = new Point(12, 94), Size = new Size(110, 22) };
                _txtPin2 = new TextBox { Location = new Point(128, 92), Size = new Size(256, 24), PasswordChar = '*' };
                panel.Controls.Add(lbl2);
                panel.Controls.Add(_txtPin2);
                btnY = 148;
            }

            var btnOk = new RetroButton
            {
                Text = "Godkänn",
                Location = new Point(204, btnY),
                Size = new Size(88, 30),
                BackColor = RetroColors.TealActive,
                ForeColor = Color.White,
                DialogResult = DialogResult.OK
            };
            var btnCancel = new RetroButton
            {
                Text = "Avbryt",
                Location = new Point(298, btnY),
                Size = new Size(86, 30),
                DialogResult = DialogResult.Cancel
            };
            panel.Controls.Add(btnOk);
            panel.Controls.Add(btnCancel);
            AcceptButton = btnOk;
            CancelButton = btnCancel;
        }
    }

    public static class SyslogForwarder
    {
        /// <summary>Formats an AuditEntry as an RFC 5424 Syslog message (facility=security/4, severity=notice/5 or warning/4).</summary>
        public static string FormatRfc5424(AuditEntry entry, string hostname, string appName)
        {
            if (entry == null) return "";
            int facility = 4; // auth/security
            int severity = 5; // notice
            string act = (entry.action ?? "").ToUpperInvariant();
            if (act.Contains("LOCKDOWN") || act.Contains("BLOCK") || act.Contains("REJECT") || act.Contains("QUARANTINE"))
                severity = 4; // warning
            if (act.StartsWith("THREAT_")) severity = (act == "THREAT_TUNNEL" || act == "THREAT_BEHAVIOR" || act == "THREAT_MODEL") ? 3 : 4;
            int pri = facility * 8 + severity;

            string ts = string.IsNullOrWhiteSpace(entry.ts_utc) ? DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ") : entry.ts_utc;
            string host = string.IsNullOrWhiteSpace(hostname) ? Environment.MachineName : hostname.Replace(" ", "_");
            string app = string.IsNullOrWhiteSpace(appName) ? "HashaGO-AI-Manager" : appName.Replace(" ", "_");
            string msgId = string.IsNullOrWhiteSpace(entry.action) ? "-" : SanitizeToken(entry.action);

            string sd = string.Format(
                "[hashago@32473 seq=\"{0}\" kind=\"{1}\" action=\"{2}\" hash=\"{3}\"]",
                entry.seq,
                EscapeSdValue(entry.kind),
                EscapeSdValue(entry.action),
                EscapeSdValue(entry.entry_hash));

            string msg = (entry.target ?? "") + " | " + (entry.details ?? "");
            return string.Format("<{0}>1 {1} {2} {3} - {4} {5} {6}", pri, ts, host, app, msgId, sd, msg.Replace("\r", " ").Replace("\n", " "));
        }

        public static void SendAsync(AuditEntry entry, AppSettings settings)
        {
            if (entry == null || settings == null || !settings.SyslogEnabled) return;
            if (string.IsNullOrWhiteSpace(settings.SyslogHost) || settings.SyslogPort <= 0) return;

            string host = settings.SyslogHost.Trim();
            int port = settings.SyslogPort;
            string proto = (settings.SyslogProtocol ?? "UDP").Trim().ToUpperInvariant();
            string packet = FormatRfc5424(entry, Environment.MachineName, "HashaGO-AI-Manager");

            ThreadPool.QueueUserWorkItem(_ =>
            {
                string ignored;
                SendPacket(host, port, proto, packet, out ignored);
            });
        }

        public static bool SendTestMessage(AppSettings settings, out string statusMessage)
        {
            if (settings == null || string.IsNullOrWhiteSpace(settings.SyslogHost))
            {
                statusMessage = "Ange Syslog/SIEM-värd (IP eller värdnamn) först.";
                return false;
            }
            int port = settings.SyslogPort > 0 ? settings.SyslogPort : 514;
            string proto = string.IsNullOrWhiteSpace(settings.SyslogProtocol) ? "UDP" : settings.SyslogProtocol.Trim().ToUpperInvariant();

            var testEntry = new AuditEntry
            {
                seq = 0,
                ts_utc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"),
                kind = "siem_test",
                action = "SYSLOG_TEST",
                target = Environment.MachineName,
                details = "Testmeddelande från HashaGO-AI Manager v" + AppMeta.Version + " NetShield (RFC 5424)",
                entry_hash = "test"
            };
            string packet = FormatRfc5424(testEntry, Environment.MachineName, "HashaGO-AI-Manager");
            string err;
            bool ok = SendPacket(settings.SyslogHost.Trim(), port, proto, packet, out err);
            statusMessage = ok
                ? ("Skickade RFC 5424 testpaket via " + proto + " till " + settings.SyslogHost.Trim() + ":" + port)
                : ("Kunde inte skicka till " + settings.SyslogHost.Trim() + ":" + port + " (" + proto + "): " + err);
            return ok;
        }

        private static bool SendPacket(string host, int port, string proto, string packet, out string error)
        {
            error = "";
            try
            {
                byte[] bytes = Encoding.UTF8.GetBytes(packet + (proto == "TCP" ? "\n" : ""));
                if (proto == "TCP")
                {
                    using (var client = new TcpClient())
                    {
                        client.SendTimeout = 1500;
                        IAsyncResult ar = client.BeginConnect(host, port, null, null);
                        if (!ar.AsyncWaitHandle.WaitOne(1500, false))
                        {
                            error = "TCP timeout (1500ms)";
                            return false;
                        }
                        client.EndConnect(ar);
                        using (var ns = client.GetStream())
                            ns.Write(bytes, 0, bytes.Length);
                    }
                    return true;
                }
                else
                {
                    using (var udp = new UdpClient())
                    {
                        udp.Send(bytes, bytes.Length, host, port);
                    }
                    return true;
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static string SanitizeToken(string s)
        {
            var sb = new StringBuilder();
            foreach (char c in s)
            {
                if (c >= 33 && c <= 126) sb.Append(c);
                else sb.Append('_');
            }
            return sb.Length > 0 ? sb.ToString() : "-";
        }

        private static string EscapeSdValue(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("]", "\\]");
        }
    }
}
