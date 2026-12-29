namespace SecretShadow.Client;

/// <summary>Base type for all errors raised by <see cref="EngineClient"/>.</summary>
public abstract class EngineClientException : Exception
{
    protected EngineClientException(string message)
        : base(message)
    {
    }

    protected EngineClientException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The engine could not be reached, or the connection was lost.</summary>
public sealed class EngineConnectionException : EngineClientException
{
    public EngineConnectionException(string message)
        : base(message)
    {
    }

    public EngineConnectionException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The engine sent something that does not follow the IPC protocol.</summary>
public sealed class EngineProtocolException : EngineClientException
{
    public EngineProtocolException(string message)
        : base(message)
    {
    }

    public EngineProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The engine answered with <c>ok: false</c>. <see cref="Code"/> is a stable error code.</summary>
public sealed class EngineRemoteException : EngineClientException
{
    public EngineRemoteException(string code, string message)
        : base($"{code}: {message}")
    {
        Code = code;
        RemoteMessage = message;
    }

    public string Code { get; }

    public string RemoteMessage { get; }
}

/// <summary>The engine did not answer within the request timeout.</summary>
public sealed class EngineRequestTimeoutException : EngineClientException
{
    public EngineRequestTimeoutException(string message)
        : base(message)
    {
    }
}
