using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using SecretShadow.Contracts;

namespace SecretShadow.Client;

/// <summary>
/// Asynchronous named pipe client for the SecretShadow engine.
///
/// * One connection can carry many requests; responses are matched to requests
///   by the echoed <c>id</c>.
/// * Incoming messages without an <c>ok</c> field are treated as server-pushed
///   events and surfaced through <see cref="EventReceived"/>.
/// * Incoming line size is bounded by <c>maxMessageBytes</c>.
/// </summary>
public sealed class EngineClient : IAsyncDisposable
{
    private const string PipePrefix = @"\\.\pipe\";
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly string _pipeName;
    private readonly int _maxMessageBytes;
    private readonly TimeSpan _defaultTimeout;
    private readonly ConcurrentDictionary<string, TaskCompletionSource<EngineResponse>> _pending = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly object _stateLock = new();

    private NamedPipeClientStream? _pipe;
    private StreamWriter? _writer;
    private CancellationTokenSource? _readLoopCts;
    private Task? _readLoop;
    private bool _disposed;

    /// <summary>Creates a client. Does not connect until <see cref="ConnectAsync"/> is called.</summary>
    /// <param name="pipeName">Full pipe name (<c>\\.\pipe\Name</c>) or plain pipe name.</param>
    /// <param name="maxMessageBytes">Maximum accepted response line size.</param>
    /// <param name="defaultTimeout">Default per-request timeout.</param>
    public EngineClient(
        string pipeName = IpcProtocol.DefaultPipeName,
        int maxMessageBytes = IpcProtocol.MaxMessageBytes,
        TimeSpan? defaultTimeout = null)
    {
        _pipeName = NormalizePipeName(pipeName);
        if (maxMessageBytes < 256)
        {
            throw new ArgumentOutOfRangeException(nameof(maxMessageBytes), "maxMessageBytes must be at least 256.");
        }

        _maxMessageBytes = maxMessageBytes;
        _defaultTimeout = defaultTimeout ?? TimeSpan.FromSeconds(10);
        if (_defaultTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(defaultTimeout), "timeout must be positive.");
        }
    }

    /// <summary>Raised on the reader loop when the engine pushes an event envelope.</summary>
    public event EventHandler<EngineEventEnvelope>? EventReceived;

    /// <summary>Full local pipe name (always starts with <c>\\.\pipe\</c>).</summary>
    public string PipeName => PipePrefix + _pipeName;

    /// <summary>True while the pipe is connected and the reader loop is running.</summary>
    public bool IsConnected
    {
        get
        {
            lock (_stateLock)
            {
                return !_disposed
                    && _pipe is { IsConnected: true }
                    && _readLoop is { IsCompleted: false };
            }
        }
    }

    /// <summary>Connects to the engine pipe, bounded by <paramref name="timeout"/>.</summary>
    /// <exception cref="EngineConnectionException">The engine is not reachable.</exception>
    public async Task ConnectAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        lock (_stateLock)
        {
            if (_pipe is not null)
            {
                throw new InvalidOperationException("EngineClient is already connected.");
            }
        }

        if (timeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "timeout must be positive.");
        }

        var pipe = new NamedPipeClientStream(
            ".",
            _pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.WriteThrough);

        try
        {
            var timeoutMs = (int)Math.Clamp(timeout.TotalMilliseconds, 1, int.MaxValue);
            await pipe.ConnectAsync(timeoutMs, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw new EngineConnectionException(
                $"Engine pipe '{PipeName}' did not accept the connection within {timeout.TotalMilliseconds:0} ms.", ex);
        }
        catch (OperationCanceledException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        catch (Exception ex)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw new EngineConnectionException($"Could not connect to engine pipe '{PipeName}': {ex.Message}", ex);
        }

        var cts = new CancellationTokenSource();
        lock (_stateLock)
        {
            if (_disposed)
            {
                cts.Dispose();
                pipe.Dispose();
                throw new ObjectDisposedException(nameof(EngineClient));
            }

            _pipe = pipe;
            _writer = new StreamWriter(pipe, Utf8NoBom, bufferSize: 4096, leaveOpen: true)
            {
                AutoFlush = false,
                NewLine = "\n",
            };
            _readLoopCts = cts;
            _readLoop = Task.Run(() => ReadLoopAsync(pipe, cts.Token), CancellationToken.None);
        }
    }

    /// <summary>Sends a request and waits for the matching response (possibly <c>ok: false</c>).</summary>
    public async Task<EngineResponse> SendAsync(
        EngineRequest request,
        CancellationToken cancellationToken = default,
        TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(request.Command))
        {
            throw new ArgumentException("Command must not be empty.", nameof(request));
        }

        var effectiveRequest = request.Id is null
            ? request with { Id = Guid.NewGuid().ToString("N") }
            : request;
        var id = effectiveRequest.Id!;

        var line = JsonSerializer.Serialize(effectiveRequest, IpcJson.Options);
        var lineBytes = Utf8NoBom.GetByteCount(line);
        if (lineBytes > _maxMessageBytes)
        {
            throw new EngineProtocolException(
                $"Request is {lineBytes} bytes which exceeds the {_maxMessageBytes} byte limit.");
        }

        var waiter = new TaskCompletionSource<EngineResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!_pending.TryAdd(id, waiter))
        {
            throw new InvalidOperationException("Duplicate request id.");
        }

        try
        {
            await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                StreamWriter? writer;
                lock (_stateLock)
                {
                    writer = _writer;
                }

                if (writer is null || !IsConnected)
                {
                    throw new EngineConnectionException("Not connected to the engine.");
                }

                await writer.WriteLineAsync(line.AsMemory(), cancellationToken).ConfigureAwait(false);
                await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (IOException ex)
            {
                throw new EngineConnectionException("The connection to the engine was lost while sending.", ex);
            }
            catch (ObjectDisposedException ex)
            {
                throw new EngineConnectionException("The connection to the engine was closed.", ex);
            }
            finally
            {
                _writeLock.Release();
            }

            var requestTimeout = timeout ?? _defaultTimeout;
            if (requestTimeout <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(timeout), "timeout must be positive.");
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(requestTimeout);
            try
            {
                return await waiter.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new EngineRequestTimeoutException(
                    $"Engine did not answer '{effectiveRequest.Command}' within {requestTimeout.TotalMilliseconds:0} ms.");
            }
        }
        finally
        {
            _pending.TryRemove(id, out _);
        }
    }

    /// <summary>Sends <c>ping</c> and returns the parsed result.</summary>
    public async Task<EnginePingResult> PingAsync(CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.Ping },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<EnginePingResult>(response, IpcProtocol.Commands.Ping);
    }

    /// <summary>Sends <c>get_status</c> and returns the parsed result.</summary>
    public async Task<EngineStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.GetStatus },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<EngineStatus>(response, IpcProtocol.Commands.GetStatus);
    }

    /// <summary>Sends <c>list_events</c> and returns one page of events (newest first).</summary>
    public async Task<EventPage> ListEventsAsync(
        ListEventsRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        JsonElement? payload = request is null
            ? null
            : JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.ListEvents, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<EventPage>(response, IpcProtocol.Commands.ListEvents);
    }

    /// <summary>Sends <c>analyze_path</c> and returns the analysis report.</summary>
    public async Task<FileAnalysisReport> AnalyzePathAsync(
        AnalyzePathRequest request,
        CancellationToken cancellationToken = default)
    {
        var payload = JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.AnalyzePath, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<FileAnalysisReport>(response, IpcProtocol.Commands.AnalyzePath);
    }

    /// <summary>Sends <c>get_file_analysis</c> and returns the stored analysis.</summary>
    public async Task<FileAnalysisRecord> GetFileAnalysisAsync(
        GetFileAnalysisRequest request,
        CancellationToken cancellationToken = default)
    {
        var payload = JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.GetFileAnalysis, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<FileAnalysisRecord>(response, IpcProtocol.Commands.GetFileAnalysis);
    }

    /// <summary>Sends <c>list_file_analyses</c> and returns one page of analyses.</summary>
    public async Task<FileAnalysisPage> ListFileAnalysesAsync(
        ListFileAnalysesRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        JsonElement? payload = request is null
            ? null
            : JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.ListFileAnalyses, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<FileAnalysisPage>(response, IpcProtocol.Commands.ListFileAnalyses);
    }

    /// <summary>Sends <c>get_risk_summary</c> and returns aggregate risk counters.</summary>
    public async Task<RiskSummary> GetRiskSummaryAsync(CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.GetRiskSummary },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<RiskSummary>(response, IpcProtocol.Commands.GetRiskSummary);
    }

    /// <summary>Sends <c>get_file_risk</c> and returns the latest stored assessment.</summary>
    public async Task<RiskAssessment> GetFileRiskAsync(
        GetFileRiskRequest request,
        CancellationToken cancellationToken = default)
    {
        var payload = JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.GetFileRisk, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<RiskAssessment>(response, IpcProtocol.Commands.GetFileRisk);
    }

    /// <summary>Sends <c>list_risk_assessments</c> and returns one page of assessments.</summary>
    public async Task<RiskAssessmentPage> ListRiskAssessmentsAsync(
        RiskPageRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        JsonElement? payload = request is null
            ? null
            : JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.ListRiskAssessments, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<RiskAssessmentPage>(response, IpcProtocol.Commands.ListRiskAssessments);
    }

    /// <summary>Sends <c>list_correlation_cases</c> and returns one page of cases.</summary>
    public async Task<CorrelationCasePage> ListCorrelationCasesAsync(
        RiskPageRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        JsonElement? payload = request is null
            ? null
            : JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.ListCorrelationCases, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<CorrelationCasePage>(response, IpcProtocol.Commands.ListCorrelationCases);
    }

    /// <summary>Sends <c>get_process_summary</c> and returns process/session counters.</summary>
    public async Task<ProcessSummary> GetProcessSummaryAsync(CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.GetProcessSummary },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<ProcessSummary>(response, IpcProtocol.Commands.GetProcessSummary);
    }

    /// <summary>Sends <c>list_processes</c> and returns one page of observed processes.</summary>
    public async Task<ProcessPage> ListProcessesAsync(
        ProcessListRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        JsonElement? payload = request is null
            ? null
            : JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.ListProcesses, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<ProcessPage>(response, IpcProtocol.Commands.ListProcesses);
    }

    /// <summary>Sends <c>list_process_events</c> and returns one page of lifecycle events.</summary>
    public async Task<ProcessEventPage> ListProcessEventsAsync(
        ProcessEventListRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        JsonElement? payload = request is null
            ? null
            : JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.ListProcessEvents, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<ProcessEventPage>(response, IpcProtocol.Commands.ListProcessEvents);
    }

    /// <summary>Sends <c>quarantine_file</c> and returns the created quarantine item.</summary>
    public async Task<QuarantineItem> QuarantineFileAsync(
        QuarantineFileRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var payload = JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.QuarantineFile, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<QuarantineItem>(response, IpcProtocol.Commands.QuarantineFile);
    }

    /// <summary>Sends <c>restore_quarantine</c> and returns the restored item.</summary>
    public async Task<QuarantineItem> RestoreQuarantineAsync(
        RestoreQuarantineRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var payload = JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.RestoreQuarantine, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<QuarantineItem>(response, IpcProtocol.Commands.RestoreQuarantine);
    }

    /// <summary>Sends <c>list_quarantine</c> and returns one page of quarantine items.</summary>
    public async Task<QuarantinePage> ListQuarantineAsync(
        ListQuarantineRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        JsonElement? payload = request is null
            ? null
            : JsonSerializer.SerializeToElement(request, IpcJson.Options);
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.ListQuarantine, Payload = payload },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<QuarantinePage>(response, IpcProtocol.Commands.ListQuarantine);
    }

    public async Task<QuarantinePolicy> GetQuarantinePolicyAsync(CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(
            new EngineRequest { Command = IpcProtocol.Commands.GetQuarantinePolicy },
            cancellationToken).ConfigureAwait(false);
        return ReadPayload<QuarantinePolicy>(response, IpcProtocol.Commands.GetQuarantinePolicy);
    }

    /// <summary>Closes the connection and fails any pending requests.</summary>
    public async ValueTask DisposeAsync()
    {
        CancellationTokenSource? cts;
        NamedPipeClientStream? pipe;
        Task? readLoop;
        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            cts = _readLoopCts;
            pipe = _pipe;
            readLoop = _readLoop;
            _pipe = null;
            _writer = null;
            _readLoopCts = null;
            _readLoop = null;
        }

        cts?.Cancel();
        try
        {
            if (pipe is not null)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
            }
        }
        catch (IOException)
        {
            // Closing an already broken pipe is not an error for disposal.
        }

        if (readLoop is not null)
        {
            try
            {
                await readLoop.ConfigureAwait(false);
            }
            catch (Exception)
            {
                // The read loop reports failures through pending requests.
            }
        }

        cts?.Dispose();
        FailPending(new ObjectDisposedException(nameof(EngineClient)));
    }

    private static T ReadPayload<T>(EngineResponse response, string command)
    {
        if (!response.Ok)
        {
            throw new EngineRemoteException(
                response.Error?.Code ?? "unknown_error",
                response.Error?.Message ?? "engine returned an unspecified error");
        }

        if (response.Payload is null)
        {
            throw new EngineProtocolException($"Response to '{command}' has no payload.");
        }

        try
        {
            var result = response.Payload.Value.Deserialize<T>(IpcJson.Options);
            return result ?? throw new EngineProtocolException($"Response payload to '{command}' was null.");
        }
        catch (JsonException ex)
        {
            throw new EngineProtocolException($"Response payload to '{command}' is malformed: {ex.Message}", ex);
        }
    }

    private async Task ReadLoopAsync(NamedPipeClientStream pipe, CancellationToken cancellationToken)
    {
        Exception? failure = null;
        var buffer = new byte[8192];
        using var line = new MemoryStream(1024);
        try
        {
            while (true)
            {
                var read = await pipe.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break; // server closed the pipe
                }

                for (var i = 0; i < read; i++)
                {
                    var b = buffer[i];
                    if (b == (byte)'\n')
                    {
                        ProcessLine(line, cancellationToken);
                        line.SetLength(0);
                        continue;
                    }

                    line.WriteByte(b);
                    if (line.Length > _maxMessageBytes)
                    {
                        throw new EngineProtocolException(
                            $"Engine sent a message larger than {_maxMessageBytes} bytes.");
                    }
                }
            }

            if (line.Length > 0)
            {
                ProcessLine(line, cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Disposal or shutdown: not an error for pending requests beyond the disconnect below.
        }
        catch (Exception ex)
        {
            failure = ex;
        }
        finally
        {
            lock (_stateLock)
            {
                if (ReferenceEquals(_pipe, pipe))
                {
                    _pipe = null;
                    _writer = null;
                }
            }

            try
            {
                pipe.Dispose();
            }
            catch (Exception)
            {
                // Best-effort cleanup of a broken pipe.
            }

            Exception pendingError = failure switch
            {
                EngineProtocolException protocol => protocol,
                _ when cancellationToken.IsCancellationRequested => new EngineConnectionException("Engine connection closed."),
                not null => new EngineConnectionException($"Engine connection lost: {failure.Message}", failure),
                _ => new EngineConnectionException("Engine closed the connection."),
            };
            FailPending(pendingError);
        }
    }

    private void ProcessLine(MemoryStream line, CancellationToken cancellationToken)
    {
        if (line.Length == 0)
        {
            return;
        }

        var json = Encoding.UTF8.GetString(line.GetBuffer(), 0, checked((int)line.Length));
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json);
        }
        catch (JsonException ex)
        {
            throw new EngineProtocolException($"Engine sent malformed JSON: {ex.Message}", ex);
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new EngineProtocolException("Engine message is not a JSON object.");
            }

            if (root.TryGetProperty("ok", out _))
            {
                EngineResponse? response;
                try
                {
                    response = root.Deserialize<EngineResponse>(IpcJson.Options);
                }
                catch (JsonException ex)
                {
                    throw new EngineProtocolException($"Engine sent a malformed response: {ex.Message}", ex);
                }

                if (response?.Id is null || !_pending.TryRemove(response.Id, out var waiter))
                {
                    // Unsolicited or duplicate response: nothing to correlate it with.
                    return;
                }

                waiter.TrySetResult(response);
                return;
            }

            if (root.TryGetProperty("event", out _))
            {
                EngineEventEnvelope? envelope;
                try
                {
                    envelope = root.Deserialize<EngineEventEnvelope>(IpcJson.Options);
                }
                catch (JsonException ex)
                {
                    throw new EngineProtocolException($"Engine sent a malformed event: {ex.Message}", ex);
                }

                if (envelope is not null && !cancellationToken.IsCancellationRequested)
                {
                    RaiseEvent(envelope);
                }

                return;
            }

            throw new EngineProtocolException("Engine message has neither 'ok' nor 'event'.");
        }
    }

    private void RaiseEvent(EngineEventEnvelope envelope)
    {
        var handlers = EventReceived;
        if (handlers is null)
        {
            return;
        }

        foreach (var handler in handlers.GetInvocationList())
        {
            try
            {
                ((EventHandler<EngineEventEnvelope>)handler)(this, envelope);
            }
            catch (Exception)
            {
                // A subscribers' exception must not kill the reader loop.
            }
        }
    }

    private void FailPending(Exception exception)
    {
        foreach (var key in _pending.Keys.ToArray())
        {
            if (_pending.TryRemove(key, out var waiter))
            {
                waiter.TrySetException(exception);
            }
        }
    }

    private static string NormalizePipeName(string pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName))
        {
            throw new ArgumentException("Pipe name must not be empty.", nameof(pipeName));
        }

        if (pipeName.StartsWith(PipePrefix, StringComparison.OrdinalIgnoreCase))
        {
            pipeName = pipeName[PipePrefix.Length..];
        }
        else if (pipeName.Contains('\\') || pipeName.Contains('/'))
        {
            throw new ArgumentException(
                "Pipe name must be a plain name or a local pipe path starting with \\\\.\\pipe\\.", nameof(pipeName));
        }

        if (pipeName.Length == 0 || pipeName.Contains('/') || pipeName.Contains('\\'))
        {
            throw new ArgumentException("Pipe name is not valid.", nameof(pipeName));
        }

        return pipeName;
    }
}

