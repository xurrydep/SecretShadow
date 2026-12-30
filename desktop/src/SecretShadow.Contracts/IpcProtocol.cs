namespace SecretShadow.Contracts;

/// <summary>
/// Constants of the engine IPC protocol. Must stay in sync with
/// <c>engine/crates/ss_ipc/src/protocol.rs</c>.
/// </summary>
public static class IpcProtocol
{
    /// <summary>Protocol version sent in the <c>v</c> field.</summary>
    public const int Version = 1;

    /// <summary>Default local pipe name of the engine.</summary>
    public const string DefaultPipeName = @"\\.\pipe\SecretShadow.Engine";

    /// <summary>Maximum size of one JSON line in both directions.</summary>
    public const int MaxMessageBytes = 1024 * 1024;

    /// <summary>Command names accepted by the engine.</summary>
    public static class Commands
    {
        public const string Ping = "ping";
        public const string GetStatus = "get_status";
        public const string ListEvents = "list_events";
        public const string AnalyzePath = "analyze_path";
        public const string GetFileAnalysis = "get_file_analysis";
        public const string ListFileAnalyses = "list_file_analyses";
        public const string GetRiskSummary = "get_risk_summary";
        public const string GetFileRisk = "get_file_risk";
        public const string ListRiskAssessments = "list_risk_assessments";
        public const string ListCorrelationCases = "list_correlation_cases";
        public const string GetProcessSummary = "get_process_summary";
        public const string ListProcesses = "list_processes";
        public const string ListProcessEvents = "list_process_events";
        public const string QuarantineFile = "quarantine_file";
        public const string RestoreQuarantine = "restore_quarantine";
        public const string ListQuarantine = "list_quarantine";
        public const string GetQuarantinePolicy = "get_quarantine_policy";
    }

    /// <summary>Stable error codes returned in <c>error.code</c>.</summary>
    public static class ErrorCodes
    {
        public const string InvalidRequest = "invalid_request";
        public const string UnsupportedVersion = "unsupported_version";
        public const string MessageTooLarge = "message_too_large";
        public const string UnknownCommand = "unknown_command";
        public const string AccessDenied = "access_denied";
        public const string ServerBusy = "server_busy";
        public const string ServerShuttingDown = "server_shutting_down";
        public const string InternalError = "internal_error";
        /// A requested file analysis is not stored.
        public const string NotFound = "not_found";
        /// The engine is shutting down or the operation was rejected.
        public const string Busy = "busy";
    }
}
