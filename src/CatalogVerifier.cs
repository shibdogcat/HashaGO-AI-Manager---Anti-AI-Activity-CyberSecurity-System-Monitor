using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HashaGoAiManager
{
    /// <summary>v3.1.1: kontrollerar katalogsignerade filer (de flesta Windows-komponenter saknar inbäddad signatur).</summary>
    public static class CatalogVerifier
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public IntPtr pcwszCatalogFilePath;
            public IntPtr pcwszMemberTag;
            public IntPtr pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pCatalog;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);
        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);
        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);
        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);
        [DllImport("wintrust.dll")]
        private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);
        [DllImport("wintrust.dll")]
        private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref WINTRUST_DATA data);

        private static readonly Guid ActionVerify = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");

        /// <summary>Returnerar true om filens innehåll finns i en giltigt signerad säkerhetskatalog.</summary>
        public static bool Verify(string filePath, out string publisher)
        {
            publisher = "";
            if (!SiemUtil.IsWindows || string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return false;
            try
            {
                string full = Path.GetFullPath(filePath);
                return VerifyWith(full, "SHA256", out publisher) || VerifyWith(full, "SHA1", out publisher);
            }
            catch { publisher = ""; return false; }
        }

        private static bool VerifyWith(string path, string alg, out string publisher)
        {
            publisher = "";
            IntPtr admin;
            if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, alg, IntPtr.Zero, 0) || admin == IntPtr.Zero) return false;
            IntPtr cat = IntPtr.Zero;
            try
            {
                using (var fs = SafeFile.OpenShared(path))
                {
                    IntPtr h = fs.SafeFileHandle.DangerousGetHandle();
                    uint len = 64;
                    var hash = new byte[64];
                    if (!CryptCATAdminCalcHashFromFileHandle2(admin, h, ref len, hash, 0) || len == 0 || len > 64) return false;
                    Array.Resize(ref hash, (int)len);
                    var sb = new StringBuilder();
                    foreach (byte b in hash) sb.Append(b.ToString("X2"));
                    string tag = sb.ToString();
                    IntPtr prev = IntPtr.Zero;
                    for (int i = 0; i < 5; i++)
                    {
                        // Enum frigör den tidigare kontexten själv.
                        cat = CryptCATAdminEnumCatalogFromHash(admin, hash, len, 0, ref prev);
                        if (cat == IntPtr.Zero) break;
                        prev = cat;
                        var info = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO)) };
                        if (!CryptCATCatalogInfoFromContext(cat, ref info, 0) || string.IsNullOrEmpty(info.wszCatalogFile)) continue;
                        if (Trust(info.wszCatalogFile, tag, path, h, hash, admin))
                        {
                            try
                            {
                                var c = new X509Certificate2(X509Certificate.CreateFromSignedFile(info.wszCatalogFile));
                                publisher = c.GetNameInfo(X509NameType.SimpleName, false) ?? c.Subject;
                            }
                            catch { publisher = "Verifierad katalogsignatur"; }
                            return true;
                        }
                    }
                    GC.KeepAlive(fs);
                }
            }
            finally
            {
                if (cat != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                CryptCATAdminReleaseContext(admin, 0);
            }
            return false;
        }

        private static bool Trust(string catalog, string tag, string path, IntPtr hFile, byte[] hash, IntPtr admin)
        {
            IntPtr pCat = Marshal.StringToHGlobalUni(catalog), pTag = Marshal.StringToHGlobalUni(tag), pPath = Marshal.StringToHGlobalUni(path);
            IntPtr pHash = Marshal.AllocHGlobal(hash.Length), pInfo = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)));
            try
            {
                Marshal.Copy(hash, 0, pHash, hash.Length);
                var ci = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)),
                    pcwszCatalogFilePath = pCat, pcwszMemberTag = pTag, pcwszMemberFilePath = pPath,
                    hMemberFile = hFile, pbCalculatedFileHash = pHash, cbCalculatedFileHash = (uint)hash.Length, hCatAdmin = admin
                };
                Marshal.StructureToPtr(ci, pInfo, false);
                var d = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    dwUIChoice = 2, fdwRevocationChecks = 0, dwUnionChoice = 2, pCatalog = pInfo, dwStateAction = 1,
                    dwProvFlags = 0x00000010 | 0x00001000
                };
                var noUi = new IntPtr(-1);
                uint res = WinVerifyTrust(noUi, ActionVerify, ref d);
                d.dwStateAction = 2;
                WinVerifyTrust(noUi, ActionVerify, ref d);
                return res == 0;
            }
            finally
            {
                Marshal.FreeHGlobal(pCat); Marshal.FreeHGlobal(pTag); Marshal.FreeHGlobal(pPath);
                Marshal.FreeHGlobal(pHash); Marshal.FreeHGlobal(pInfo);
            }
        }

        private static readonly ConcurrentDictionary<string, string> Cache = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Cachad kontroll (inbäddad eller katalog). Returnerar utgivaren eller null om filen är osignerad.</summary>
        public static string CachedSigner(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
                var fi = new FileInfo(path);
                string key = path + "|" + fi.LastWriteTimeUtc.Ticks + "|" + fi.Length;
                string v;
                if (!Cache.TryGetValue(key, out v))
                {
                    string pub;
                    v = NativeProcessOps.VerifyAuthenticode(path, out pub) ? (string.IsNullOrEmpty(pub) ? "Verifierad signatur" : pub) : "";
                    if (Cache.Count > 4000) Cache.Clear();
                    Cache[key] = v;
                }
                return v.Length == 0 ? null : v;
            }
            catch { return null; }
        }

        /// <summary>Exakt jämförelse. "Microsoft Windows Hardware Compatibility Publisher" signerar tredjepartsdrivrutiner och godtas inte.</summary>
        public static bool IsMicrosoftSigner(string signer)
        {
            return string.Equals(signer, "Microsoft Windows", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(signer, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(signer, "Microsoft Windows Publisher", StringComparison.OrdinalIgnoreCase);
        }
    }
}
