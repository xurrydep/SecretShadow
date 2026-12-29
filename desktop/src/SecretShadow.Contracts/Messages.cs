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
