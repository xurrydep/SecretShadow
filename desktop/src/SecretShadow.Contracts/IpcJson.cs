using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretShadow.Contracts;

/// <summary>Shared JSON settings for the IPC wire format (camelCase, nulls omitted).</summary>
public static class IpcJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };
}
