using System;
using System.Collections.Generic;

namespace HashaGoAiManager
{
    /// <summary>Maps values stored by earlier Swedish versions to the English terms used since v3.2.0.</summary>
    public static class LegacyTerms
    {
        private static readonly Dictionary<string, string> Table = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "kritisk", "critical" },
            { "h\u00f6g", "high" },
            { "medel", "medium" },
            { "l\u00e5g", "low" },
            { "trov\u00e4rdig", "trusted" },
            { "ok\u00e4nd", "unknown" },
            { "os\u00e4ker", "unsafe" },
            { "ren", "clean" },
            { "Autostart", "Startup" },
            { "Autostart (Anv\u00e4ndare)", "Startup (User)" },
            { "Autostart (Alla anv\u00e4ndare)", "Startup (All users)" },
            { "Schemalagd aktivitet", "Scheduled task" },
            { "Windows-tj\u00e4nst", "Windows service" },
            { "PowerShell-profil", "PowerShell profile" },
            { "WMI-prenumeration", "WMI subscription" },
            { "Sparad manuellt", "Saved manually" },
            { "Migrerad fr\u00e5n \u00e4ldre baseline.json", "Migrated from legacy baseline.json" },
            { "Uppgraderad fr\u00e5n v3.1.0", "Upgraded from v3.1.0" },
            { "Skapad automatiskt vid f\u00f6rsta skanningen", "Automatically created on first scan" },
            { "Blockera l\u00f6senordsgissning", "Block password guessing" },
            { "Pausa misst\u00e4nkt process", "Suspend suspicious process" },
            { "Karant\u00e4n f\u00f6r misst\u00e4nkt autostartfil", "Quarantine suspicious startup file" },
            { "Total AI-l\u00e5sning", "Total AI lockdown" },
            { "Notifiera", "Notify" },
            { "Autostartmapp", "Startup folder" },
            { "HashaGO-installation", "HashaGO installation" },
            { "HashaGO-policyfil", "HashaGO policy file" },
            { "hosts-fil", "hosts file" },
            { "Egen mapp", "Custom folder" },
        };

        public static string Map(string value)
        {
            string en;
            if (value == null || !Table.TryGetValue(value, out en)) return value;
            if (value.Length > 1 && value == value.ToUpperInvariant()) return en.ToUpperInvariant();
            if (value == value.ToLowerInvariant()) return en.ToLowerInvariant();
            if (char.IsUpper(value[0]) && char.IsLower(en[0])) return char.ToUpperInvariant(en[0]) + en.Substring(1);
            return en;
        }

        /// <summary>Maps the source prefix of a "source::name" baseline key.</summary>
        public static string MapBaselineKey(string key)
        {
            if (key == null) return key;
            int i = key.IndexOf("::", StringComparison.Ordinal);
            if (i <= 0) return key;
            return Map(key.Substring(0, i)).ToLowerInvariant() + key.Substring(i);
        }

        /// <summary>Maps the source part of a "pers|source|name|command" threat key.</summary>
        public static string MapSeenKey(string key)
        {
            if (key == null || !key.StartsWith("pers|", StringComparison.Ordinal)) return key;
            int i = key.IndexOf('|', 5);
            if (i < 0) return key;
            string rest = key.Substring(i);
            if (rest.EndsWith(" tecken)", StringComparison.Ordinal)) rest = rest.Substring(0, rest.Length - 8) + " characters)";
            return "pers|" + Map(key.Substring(5, i - 5)) + rest;
        }
    }
}
