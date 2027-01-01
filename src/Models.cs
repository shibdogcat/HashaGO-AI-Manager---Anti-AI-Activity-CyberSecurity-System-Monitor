using System;
using System.Collections.Generic;

namespace HashaGoAiManager
{
    public static class AppMeta
    {
        public const string Name = "HashaGO AI-Manager";
        public const string Version = "3.2.3";
        public const string RulesVersion = "2027.01.01-r2";
        public const string BuildDate = "2027-01-01";
        public const string Edition = "Free Anti-AI CyberSecurity System Monitor";
        public const string Tagline = "Free Anti-AI CyberSecurity System Monitor";
        public const string ProductLine = "HashaGO AI-Manager \u2014 Free to fork and completely open source!";
        public const string PreviewLabel = "v" + Version + " (developer preview)";
        public const string PreviewNote = "A ground-zero codebase and UI framework for the community to build on. Fork it and add your own tools and features.";
        public const string Credit = "A tribute to my shiba inu Hashago";
        public const string Signature = "/shibdog";
        public const string Telemetry = "0% telemetry · 100% local operation";
    }

    public enum EffectiveStatus
    {
        Monitored,
        Allowlisted,
        BlockedExplicit,
        BlockedAuto,
        BlockedByTotalLockdown,
        SelfProtected
    }

    public class OverrideEntry
    {
        public string Verdict { get; set; }
        public bool Allowlisted { get; set; }
        public bool Blocked { get; set; }
        public string AllowedSha256 { get; set; }
    }

    public class PolicyDecision
    {
        public EffectiveStatus Status { get; set; }
        public bool IsBlocked { get; set; }
        public bool OverriddenAllowlist { get; set; }
        public string SwedishLabel { get; set; }
        public string Reason { get; set; }
    }

    public class AppSettings
    {
        public int Schema { get; set; }
        public string Policy { get; set; }
        public bool AutoBlockOsaker { get; set; }
        public int PollSecs { get; set; }
        public int SlowEvery { get; set; } // number of turns between depth scans
        public bool StartWithWindows { get; set; }
        public bool ToastOsaker { get; set; }
        public bool ToastHighRisk { get; set; }
        public bool TotalLockdownActive { get; set; }
        public bool TerminateOnLockdown { get; set; }
        public bool BlockPublicDohOnLockdown { get; set; }
        public bool BlockResolvedAiIpsOnLockdown { get; set; }
        public bool EnableEventLogBehaviorCheck { get; set; }
        public bool ShowSysMonHud { get; set; }
        // v3.0.0 NetShield Cluster, Admin-PIN/4-Eyes & SIEM/Syslog
        public string ClusterMode { get; set; }
        public int ClusterPort { get; set; }
        public string ClusterControllerHost { get; set; }
        public string ClusterSharedSecret { get; set; }
        public string ClusterNodeId { get; set; }
        public bool AdminPinEnabled { get; set; }
        public string AdminPinSalt { get; set; }
        public string AdminPinHash { get; set; }
        public bool FourEyesEnabled { get; set; }
        public string SecondAdminPinSalt { get; set; }
        public string SecondAdminPinHash { get; set; }
        public bool SyslogEnabled { get; set; }
        public string SyslogHost { get; set; }
        public int SyslogPort { get; set; }
        public string SyslogProtocol { get; set; }
        public List<string> CleanerBackgroundApps { get; set; }
        // v3.2.3 MCP Gate
        public string McpGateMode { get; set; }
        public bool McpGateEgressDenyPending { get; set; }
        public bool McpGateWizardShown { get; set; }

        public AppSettings()
        {
            Schema = 5;
            Policy = "allow_all";
            AutoBlockOsaker = false;
            PollSecs = 5;
            SlowEvery = 12;
            StartWithWindows = false;
            ToastOsaker = true;
            ToastHighRisk = true;
            TotalLockdownActive = false;
            TerminateOnLockdown = false;
            BlockPublicDohOnLockdown = false;
            BlockResolvedAiIpsOnLockdown = true;
            EnableEventLogBehaviorCheck = true;
            ShowSysMonHud = true;
            ClusterMode = "Standalone";
            ClusterPort = 19443;
            ClusterControllerHost = "127.0.0.1";
            ClusterSharedSecret = "";
            ClusterNodeId = "";
            AdminPinEnabled = false;
            AdminPinSalt = "";
            AdminPinHash = "";
            FourEyesEnabled = false;
            SecondAdminPinSalt = "";
            SecondAdminPinHash = "";
            SyslogEnabled = false;
            SyslogHost = "";
            SyslogPort = 514;
            SyslogProtocol = "UDP";
            McpGateMode = "alert_only";
            McpGateEgressDenyPending = true;
            McpGateWizardShown = false;
        }
    }

    public class ProcessFinding
    {
        public string Id { get; set; }
        public int Pid { get; set; }
        public int ParentPid { get; set; }
        public string ParentName { get; set; }
        public string Name { get; set; }
        public string ExePath { get; set; }
        public string CommandLine { get; set; }
        public string Category { get; set; }
        public bool IsAi { get; set; }
        public bool IsRemoteAccess { get; set; }
        public bool IsSelfProtected { get; set; }
        public bool IsSigned { get; set; }
        public string Publisher { get; set; }
        public string Sha256 { get; set; }
        public int RiskScore { get; set; }
        public string RiskLevel { get; set; }
        public string Verdict { get; set; }
        public string Reason { get; set; }
        public bool IsSuspended { get; set; }
        public bool HashChangedSinceAllow { get; set; }
        public PolicyDecision Decision { get; set; }
        public bool IsConfirmedAi { get; set; } // confirmed AI hit (required for termination on lockdown)
        public bool IsTunnel { get; set; }
        public long StartTicks { get; set; }
    }

    public class NetworkFinding
    {
        public string Id { get; set; }
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string Protocol { get; set; }
        public string LocalAddress { get; set; }
        public int LocalPort { get; set; }
        public string RemoteAddress { get; set; }
        public int RemotePort { get; set; }
        public string State { get; set; }
        public string EndpointLabel { get; set; }
        public bool IsAiRelated { get; set; }
        public bool IsLanExposed { get; set; }
        public bool IsTunnel { get; set; }
        public int RiskScore { get; set; }
        public string RiskLevel { get; set; }
        public string Verdict { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }
        public PolicyDecision Decision { get; set; }
    }

    public class ShadowAiFinding
    {
        public string Id { get; set; }
        public string Kind { get; set; }
        public string Title { get; set; }
        public string Location { get; set; }
        public string Details { get; set; }
        public int RiskScore { get; set; }
        public string RiskLevel { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }
    }

    public class ModelScanFinding
    {
        public string Id { get; set; }
        public string FilePath { get; set; }
        public string FileName { get; set; }
        public string Format { get; set; }
        public long SizeBytes { get; set; }
        public string Sha256 { get; set; }
        public int RiskScore { get; set; }
        public string RiskLevel { get; set; }
        public string Verdict { get; set; }
        public string Details { get; set; }
        public List<string> DangerousItems { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }
        public bool IsQuarantined { get; set; }

        public ModelScanFinding()
        {
            DangerousItems = new List<string>();
        }
    }

    public class QuarantineRecord
    {
        public string Id { get; set; }
        public string OriginalPath { get; set; }
        public string QuarantinedPath { get; set; }
        public string FileName { get; set; }
        public string Sha256 { get; set; }
        public string Reason { get; set; }
        public string QuarantinedAtUtc { get; set; }
    }

    public class McpAuditFinding
    {
        public string Id { get; set; }
        public string ServerName { get; set; }
        public string ConfigPath { get; set; }
        public string Command { get; set; }
        public string Args { get; set; }
        public string Sha256 { get; set; }
        public string PinStatus { get; set; }
        public bool IsRugPull { get; set; }
        public int RiskScore { get; set; }
        public string RiskLevel { get; set; }
        public string Details { get; set; }
        public List<string> Flags { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }

        public McpAuditFinding()
        {
            Flags = new List<string>();
        }
    }

    public class BehaviorAlert
    {
        public string RuleId { get; set; }
        public string RuleName { get; set; }
        public string Source { get; set; }
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string ParentName { get; set; }
        public string CommandLine { get; set; }
        public string Details { get; set; }
        public int RiskScore { get; set; }
        public string RiskLevel { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }
    }

    public class ExtensionAuditFinding
    {
        public string Browser { get; set; }
        public string Profile { get; set; }
        public string ExtensionId { get; set; }
        public string Name { get; set; }
        public bool IsAiRelated { get; set; }
        public string HighRiskPermissions { get; set; }
        public int RiskScore { get; set; }
        public string RiskLevel { get; set; }
        public string ManifestPath { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }
    }

    public class WindowsAiFinding
    {
        public string Id { get; set; }
        public string Component { get; set; }
        public string Status { get; set; }
        public string RegistryOrPath { get; set; }
        public string RiskLevel { get; set; }
    }

    public class PersistenceFinding
    {
        public string Id { get; set; }
        public string Source { get; set; }
        public string Name { get; set; }
        public string Command { get; set; }
        public bool IsAiOrSuspicious { get; set; }
        public bool IsNewSinceBaseline { get; set; }
        public string RiskLevel { get; set; }
    }

    public class PersistenceItem
    {
        public string Source { get; set; }
        public string Name { get; set; }
        public string Command { get; set; }
        public bool IsNewSinceBaseline { get; set; }
        public bool IsAiRelated { get; set; }
        public string Reason { get; set; }
        public int RiskScore { get; set; }
        public string RiskLevel { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }
    }

    public class HardwarePrivacyState
    {
        public List<string> ActiveCameraApps { get; set; }
        public List<string> ActiveMicApps { get; set; }

        public HardwarePrivacyState()
        {
            ActiveCameraApps = new List<string>();
            ActiveMicApps = new List<string>();
        }
    }

    public class ThreatAlert
    {
        public DateTime Timestamp { get; set; }
        public string Severity { get; set; }
        public string Category { get; set; }
        public string Title { get; set; }
        public string Details { get; set; }
        public string MitreAtlas { get; set; }
        public string OwaspTag { get; set; }
        public int Score { get; set; }
        public string SourceProcessName { get; set; }
        public int SourcePid { get; set; }
    }

    public class IntegrityItem
    {
        public string Name { get; set; }
        public string Path { get; set; }
        public bool Valid { get; set; }
        public string Status { get; set; }
        public string Sha256 { get; set; }
    }

    public class IntegrityCheckResult
    {
        public bool AllValid { get; set; }
        public string Summary { get; set; }
        public List<IntegrityItem> Items { get; set; }

        public IntegrityCheckResult()
        {
            Items = new List<IntegrityItem>();
        }
    }

    public class AuditVerifyResult
    {
        public bool Valid { get; set; }
        public int TotalEntries { get; set; }
        public int FirstInvalidIndex { get; set; }
        public string Message { get; set; }
    }

    public class BaselineSnapshot
    {
        public string CreatedAt { get; set; }
        public List<string> ProcessIds { get; set; }
        public List<string> PersistenceIds { get; set; }
        public List<string> ShadowAiIds { get; set; }
        /// <summary>3 = v3.1.1 with full autostart source coverage.</summary>
        public int Format { get; set; }
        public string Origin { get; set; }
        /// <summary>Sources to be filled with current status at the next successful scan.</summary>
        public List<string> PendingSources { get; set; }

        public BaselineSnapshot()
        {
            ProcessIds = new List<string>();
            PersistenceIds = new List<string>();
            ShadowAiIds = new List<string>();
        }
    }

    public class ScanReport
    {
        public DateTime ScannedAt { get; set; }
        public bool IsAdmin { get; set; }
        public List<ProcessFinding> Processes { get; set; }
        public List<NetworkFinding> Network { get; set; }
        public List<ShadowAiFinding> ShadowAi { get; set; }
        public List<ModelScanFinding> Models { get; set; }
        public List<McpAuditFinding> McpConfigs { get; set; }
        public List<McpServerEntry> McpGateEntries { get; set; }
        public List<BehaviorAlert> BehaviorAlerts { get; set; }
        public List<ExtensionAuditFinding> Extensions { get; set; }
        public List<WindowsAiFinding> WindowsAi { get; set; }
        public List<PersistenceItem> Persistence { get; set; }
        public List<ThreatAlert> Alerts { get; set; }
        public HardwarePrivacyState Privacy { get; set; }
        public IntegrityCheckResult SelfIntegrity { get; set; }
        public int ActiveCameraUsers { get; set; }
        public int ActiveMicUsers { get; set; }
        public int OverallRiskScore { get; set; }
        public bool FirewallLockdownActive { get; set; }
        public bool HostsLockdownActive { get; set; }
        public bool DotBlocked { get; set; }
        public bool DohBlocked { get; set; }
        public AuditVerifyResult AuditVerify { get; set; }
        public List<AuditEntry> AuditEntries { get; set; }
        /// <summary>Current serious file changes from file integrity.</summary>
        public List<RuleAlert> FimAlerts { get; set; }

        public ScanReport()
        {
            Processes = new List<ProcessFinding>();
            Network = new List<NetworkFinding>();
            ShadowAi = new List<ShadowAiFinding>();
            Models = new List<ModelScanFinding>();
            McpConfigs = new List<McpAuditFinding>();
            McpGateEntries = new List<McpServerEntry>();
            BehaviorAlerts = new List<BehaviorAlert>();
            Extensions = new List<ExtensionAuditFinding>();
            WindowsAi = new List<WindowsAiFinding>();
            Persistence = new List<PersistenceItem>();
            Alerts = new List<ThreatAlert>();
            FimAlerts = new List<RuleAlert>();
            Privacy = new HardwarePrivacyState();
        }
    }
}
