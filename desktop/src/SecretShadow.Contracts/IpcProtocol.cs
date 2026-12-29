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
    }
}
