using System.Text.Json;

namespace SecretShadow.Contracts;

/// <summary>Request sent to the engine over the named pipe.</summary>
public sealed record EngineRequest
{
    /// <summary>Protocol version; defaults to <see cref="IpcProtocol.Version"/>.</summary>
    public int V { get; init; } = IpcProtocol.Version;

    /// <summary>Client generated correlation id; filled by <c>EngineClient</c> when omitted.</summary>
    public string? Id { get; init; }

    public required string Command { get; init; }

    public JsonElement? Payload { get; init; }
}

/// <summary>Response returned by the engine. <see cref="Ok"/> is false on errors.</summary>
public sealed class EngineResponse
{
    public int V { get; init; }
    public string? Id { get; init; }
    public bool Ok { get; init; }
    public JsonElement? Payload { get; init; }
    public EngineError? Error { get; init; }
}

/// <summary>Error body of a failed response.</summary>
public sealed class EngineError
{
    public string Code { get; init; } = "";
    public string Message { get; init; } = "";
}

/// <summary>Server-pushed event envelope (reserved for Stage 3+ real-time streams).</summary>
public sealed class EngineEventEnvelope
{
    public int V { get; init; }
    public string Event { get; init; } = "";
    public string? Topic { get; init; }
    public JsonElement Payload { get; init; }
    public string EmittedAt { get; init; } = "";
}

// ---------------------------------------------------------------------------
// Command payloads (mirror the serde structs in ss_service::handler)
// ---------------------------------------------------------------------------

public sealed class EnginePingResult
{
    public bool Pong { get; init; }
    public string EngineVersion { get; init; } = "";
    public int ProtocolVersion { get; init; }
    public string ServerTime { get; init; } = "";
    public int? ClientPid { get; init; }
    public long? ConnectionId { get; init; }
}

public sealed class EngineStatus
{
    public string State { get; init; } = "";
    public string EngineVersion { get; init; } = "";
    public int ProtocolVersion { get; init; }
    public string StartedAt { get; init; } = "";
    public long UptimeSecs { get; init; }
    public string Mode { get; init; } = "";
    public DatabaseStatus Database { get; init; } = new();
    public IpcStatus Ipc { get; init; } = new();
    public ClientStatus Client { get; init; } = new();
}

public sealed class DatabaseStatus
{
    public long SchemaVersion { get; init; }
    public long LatestSchemaVersion { get; init; }
    public long EventCount { get; init; }
    public long SizeBytes { get; init; }
}

public sealed class IpcStatus
{
    public string PipeName { get; init; } = "";
    public int ActiveConnections { get; init; }
    public long TotalConnections { get; init; }
}

public sealed class ClientStatus
{
    public int? Pid { get; init; }
    public bool Elevated { get; init; }
}

public sealed class EventRecord
{
    public long Id { get; init; }
    public string OccurredAt { get; init; } = "";
    public string Category { get; init; } = "";
    public string Severity { get; init; } = "";
    public string Source { get; init; } = "";
    public string Summary { get; init; } = "";
    public JsonElement Details { get; init; }
}

public sealed class EventPage
{
    public long Total { get; init; }
    public int Limit { get; init; }
    public int Offset { get; init; }
    public IReadOnlyList<EventRecord> Items { get; init; } = [];
}

/// <summary>Payload of the <c>list_events</c> command. Null members are omitted on the wire.</summary>
public sealed class ListEventsRequest
{
    public int? Limit { get; init; }
    public int? Offset { get; init; }
    public string? Category { get; init; }

    /// <summary>One of <c>info</c>, <c>low</c>, <c>medium</c>, <c>high</c>, <c>critical</c>.</summary>
    public string? MinSeverity { get; init; }
}

// ---------------------------------------------------------------------------
// Stage 3 file analysis commands and DTOs
// (mirror ss_file_analyzer::FileAnalysisReport, ss_core::Finding,
//  ss_db::files records and ss_service::handler payloads)
// ---------------------------------------------------------------------------

/// <summary>Payload of the <c>analyze_path</c> command.</summary>
public sealed class AnalyzePathRequest
{
    public required string Path { get; init; }
}

/// <summary>Payload of the <c>get_file_analysis</c> command.</summary>
public sealed class GetFileAnalysisRequest
{
    public long? AnalysisId { get; init; }
    public string? Path { get; init; }
}

/// <summary>Payload of the <c>list_file_analyses</c> command.</summary>
public sealed class ListFileAnalysesRequest
{
    public int? Limit { get; init; }
    public int? Offset { get; init; }

    /// <summary>One of <c>info</c>, <c>low</c>, <c>medium</c>, <c>high</c>, <c>critical</c>.</summary>
    public string? MinSeverity { get; init; }
}

/// <summary>Hash digests of an analyzed file (ss_hash::FileHashes).</summary>
public sealed class FileHashes
{
    public string Sha256 { get; init; } = "";
    public string? Sha512 { get; init; }
    public string? Blake3 { get; init; }
    public long SizeBytes { get; init; }
    public string HashStatus { get; init; } = "";
}

/// <summary>Authenticode signature result (ss_signature::SignatureInfo).</summary>
public sealed class SignatureInfo
{
    /// <c>valid</c>, <c>not_signed</c>, <c>invalid</c>, <c>untrusted</c>, <c>unverified</c>.
    public string Status { get; init; } = "";
    public string? Signer { get; init; }
    /// Raw HRESULT as <c>0x........</c> for diagnostics (never shown as a verdict).
    public string? TrustStatus { get; init; }
    public bool OfflineChain { get; init; }
}

/// <summary>An explainable finding (ss_core::Finding). Never a verdict.</summary>
public sealed class Finding
{
    public string RuleId { get; init; } = "";
    public string Title { get; init; } = "";
    public string Explanation { get; init; } = "";
    public string Severity { get; init; } = "";
    public string Analyzer { get; init; } = "";
    public string? Evidence { get; init; }
}

/// <summary>Full analysis result for one path (ss_file_analyzer::FileAnalysisReport).</summary>
public sealed class FileAnalysisReport
{
    public string FileName { get; init; } = "";
    public long SizeBytes { get; init; }
    public string? Extension { get; init; }
    public string RealType { get; init; } = "";
    public string MimeType { get; init; } = "";
    /// 0 = unknown, 1 = identity only, 2 = static heuristics.
    public byte SupportLevel { get; init; }
    /// <c>analyzed</c> or <c>too_large</c>.
    public string Status { get; init; } = "";
    public FileHashes? Hashes { get; init; }
    public double? Entropy { get; init; }
    public SignatureInfo? Signature { get; init; }
    public List<Finding> Findings { get; init; } = [];
    public JsonElement Details { get; init; }
    public long DurationMs { get; init; }
}

/// <summary>Hash of a stored file (ss_db::files::FileHashRecord).</summary>
public sealed class FileHashRecord
{
    public string Sha256 { get; init; } = "";
    public string? Sha512 { get; init; }
    public string? Blake3 { get; init; }
    public string HashStatus { get; init; } = "";
    public string ComputedAt { get; init; } = "";
}

/// <summary>Offline-only signature info of a stored analysis.</summary>
public sealed class StoredSignature
{
    public string Status { get; init; } = "";
    public string Signer { get; init; } = "";
    public bool OfflineChain { get; init; }
}

/// <summary>A stored file analysis with its file context.</summary>
public sealed class FileAnalysisRecord
{
    public long AnalysisId { get; init; }
    public long FileId { get; init; }
    public string CanonicalPath { get; init; } = "";
    public string FileName { get; init; } = "";
    public long? SizeBytes { get; init; }
    public string AnalyzedAt { get; init; } = "";
    public string? RealType { get; init; }
    public string? Extension { get; init; }
    public string? MimeType { get; init; }
    public byte? SupportLevel { get; init; }
    public string Status { get; init; } = "";
    public string MaxSeverity { get; init; } = "";
    public string? SignatureStatus { get; init; }
    public string? Signer { get; init; }
    public double? Entropy { get; init; }
    public long? DurationMs { get; init; }
    public List<Finding> Findings { get; init; } = [];
    public JsonElement Details { get; init; }
    public FileHashRecord? Hashes { get; init; }
}

/// <summary>A stored analysis summary (list_file_analyses items).</summary>
public sealed class FileAnalysisSummary
{
    public long AnalysisId { get; init; }
    public long FileId { get; init; }
    public string CanonicalPath { get; init; } = "";
    public string FileName { get; init; } = "";
    public long? SizeBytes { get; init; }
    public string? RealType { get; init; }
    public string? Extension { get; init; }
    public byte? SupportLevel { get; init; }
    public string Status { get; init; } = "";
    public string MaxSeverity { get; init; } = "";
    public long FindingCount { get; init; }
    public string AnalyzedAt { get; init; } = "";
}

/// <summary>Paginated file analysis list (list_file_analyses response).</summary>
public sealed class FileAnalysisPage
{
    public long Total { get; init; }
    public int Limit { get; init; }
    public int Offset { get; init; }
    public List<FileAnalysisSummary> Items { get; init; } = [];
}

// ---------------------------------------------------------------------------
// Stage 4 correlation and explainable risk DTOs
// ---------------------------------------------------------------------------

/// <summary>Payload of the <c>get_file_risk</c> command.</summary>
public sealed class GetFileRiskRequest
{
    public long? AnalysisId { get; init; }
    public string? Path { get; init; }
}

/// <summary>Payload of <c>list_risk_assessments</c> and <c>list_correlation_cases</c>.</summary>
public sealed class RiskPageRequest
{
    public int? Limit { get; init; }
    public int? Offset { get; init; }
    public byte? MinScore { get; init; }
}

/// <summary>One explainable contribution to a risk score.</summary>
public sealed class RiskFactor
{
    public string RuleId { get; init; } = "";
    public string Title { get; init; } = "";
    public string Explanation { get; init; } = "";
    public byte Points { get; init; }
    public string? Evidence { get; init; }
}

/// <summary>One explainable correlation indicator inside a case.</summary>
public sealed class CorrelationFinding
{
    public string RuleId { get; init; } = "";
    public string Severity { get; init; } = "";
    public string Title { get; init; } = "";
    public string Explanation { get; init; } = "";
    public string? Evidence { get; init; }
}

/// <summary>A stored, explainable risk assessment (get_file_risk response).</summary>
public sealed class RiskAssessment
{
    public long AssessmentId { get; init; }
    public long AnalysisId { get; init; }
    public long FileId { get; init; }
    public string CanonicalPath { get; init; } = "";
    public string FileName { get; init; } = "";
    public string AssessedAt { get; init; } = "";
    public byte Score { get; init; }
    public string Level { get; init; } = "";
    public List<RiskFactor> Factors { get; init; } = [];
    public string Rationale { get; init; } = "";
    public byte CaseBonus { get; init; }
}

/// <summary>A stored correlation case.</summary>
public sealed class CorrelationCase
{
    public string CaseId { get; init; } = "";
    public string CanonicalPath { get; init; } = "";
    public string FileName { get; init; } = "";
    public string FirstSeenAt { get; init; } = "";
    public string LastSeenAt { get; init; } = "";
    public int EventCount { get; init; }
    public int AnalysisCount { get; init; }
    public byte RiskBonus { get; init; }
    public byte TotalRiskScore { get; init; }
    public List<string> RuleIds { get; init; } = [];
    public List<CorrelationFinding> Findings { get; init; } = [];
}

/// <summary>Aggregate risk counters (get_risk_summary response).</summary>
public sealed class RiskSummary
{
    public long AssessmentCount { get; init; }
    public double AvgScore { get; init; }
    public byte MaxScore { get; init; }
    public Dictionary<string, long> LevelCounts { get; init; } = [];
    public long CaseCount { get; init; }
    public long HighRiskCases { get; init; }
}

/// <summary>Paginated risk assessments (list_risk_assessments response).</summary>
public sealed class RiskAssessmentPage
{
    public long Total { get; init; }
    public int Limit { get; init; }
    public int Offset { get; init; }
    public List<RiskAssessment> Items { get; init; } = [];
}

/// <summary>Paginated correlation cases (list_correlation_cases response).</summary>
public sealed class CorrelationCasePage
{
    public long Total { get; init; }
    public int Limit { get; init; }
    public int Offset { get; init; }
    public List<CorrelationCase> Items { get; init; } = [];
}

// ---------------------------------------------------------------------------
// Stage 5 user-mode process/session DTOs
// ---------------------------------------------------------------------------

/// <summary>Payload of the <c>list_processes</c> command.</summary>
public sealed class ProcessListRequest
{
    public int? Limit { get; init; }
    public int? Offset { get; init; }
    public long? SessionId { get; init; }
    public bool? ActiveOnly { get; init; }
}

/// <summary>Payload of the <c>list_process_events</c> command.</summary>
public sealed class ProcessEventListRequest
{
    public int? Limit { get; init; }
    public int? Offset { get; init; }
    public string? EventType { get; init; }
}

/// <summary>Metadata for one observed user-mode process.</summary>
public sealed class ProcessInfo
{
    public int Pid { get; init; }
    public int? Ppid { get; init; }
    public string? ImagePath { get; init; }
    public string? UserSid { get; init; }
    public string? Integrity { get; init; }
    public long? SessionId { get; init; }
    public string? SessionUser { get; init; }
    public string StartTime { get; init; } = "";
    public bool Elevated { get; init; }
}

/// <summary>Aggregate process/session counters (get_process_summary response).</summary>
public sealed class ProcessSummary
{
    public long ProcessCount { get; init; }
    public long ActiveCount { get; init; }
    public long SessionCount { get; init; }
    public long ElevatedCount { get; init; }
    public long EventCount { get; init; }
}

/// <summary>Paginated process list (list_processes response).</summary>
public sealed class ProcessPage
{
    public long Total { get; init; }
    public int Limit { get; init; }
    public int Offset { get; init; }
    public List<ProcessInfo> Items { get; init; } = [];
}

/// <summary>A stored process lifecycle event.</summary>
public sealed class ProcessEventRecord
{
    public long EventId { get; init; }
    public long ProcUid { get; init; }
    public int Pid { get; init; }
    public string EventType { get; init; } = "";
    public string OccurredAt { get; init; } = "";
    public string? ImagePath { get; init; }
    public long? SessionId { get; init; }
    public JsonElement Details { get; init; }
}

/// <summary>Paginated process events (list_process_events response).</summary>
public sealed class ProcessEventPage
{
    public long Total { get; init; }
    public int Limit { get; init; }
    public int Offset { get; init; }
    public List<ProcessEventRecord> Items { get; init; } = [];
}

/// <summary>Payload of the <c>quarantine_file</c> command.</summary>
public sealed class QuarantineFileRequest
{
    public required string Path { get; init; }
    public string? Reason { get; init; }
}

/// <summary>Payload of the <c>restore_quarantine</c> command.</summary>
public sealed class RestoreQuarantineRequest
{
    public long QuarantineId { get; init; }
}

/// <summary>Payload of the <c>list_quarantine</c> command.</summary>
public sealed class ListQuarantineRequest
{
    public int? Limit { get; init; }
    public int? Offset { get; init; }
}

/// <summary>A stored quarantine item (engine response).</summary>
public sealed class QuarantineItem
{
    public long QId { get; init; }
    public string OriginalPath { get; init; } = "";
    public string QuarantinePath { get; init; } = "";
    public string FileHashSha256 { get; init; } = "";
    public string QuarantinedAt { get; init; } = "";
    public string Reason { get; init; } = "";
    public long? RiskId { get; init; }
    public string? RestoredAt { get; init; }
    public string IntegrityHash { get; init; } = "";
}

/// <summary>Paginated quarantine list (list_quarantine response).</summary>
public sealed class QuarantinePage
{
    public long Total { get; init; }
    public int Limit { get; init; }
    public int Offset { get; init; }
    public List<QuarantineItem> Items { get; init; } = [];
}

/// <summary>Quarantine policy (get_quarantine_policy response).</summary>
public sealed class QuarantinePolicy
{
    public bool AutoQuarantine { get; init; }
    public bool RequireConfirmation { get; init; }
    public string QuarantineDirName { get; init; } = "quarantine";
    public string DefaultAction { get; init; } = "move_to_quarantine";
}
