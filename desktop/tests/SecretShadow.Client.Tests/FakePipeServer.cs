using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using SecretShadow.Contracts;

namespace SecretShadow.Client.Tests;

/// <summary>Writes messages to the connected test client.</summary>
internal sealed class FakePipeConnection
{
    private readonly StreamWriter _writer;

    public FakePipeConnection(StreamWriter writer)
    {
        _writer = writer;
    }

    /// <summary>Serializes <paramref name="message"/> with the IPC JSON settings and sends one line.</summary>
    public Task SendAsync(object message)
        => _writer.WriteLineAsync(JsonSerializer.Serialize(message, IpcJson.Options));

    /// <summary>Sends a raw pre-formatted JSON line (tests malformed / hand-shaped messages).</summary>
    public Task SendRawAsync(string json)
        => _writer.WriteLineAsync(json);

    /// <summary>Writes bytes without a trailing newline (tests oversized / malformed framing).</summary>
    public async Task SendRawBytesAsync(byte[] bytes)
    {
        await _writer.FlushAsync();
        await _writer.BaseStream.WriteAsync(bytes);
        await _writer.BaseStream.FlushAsync();
    }
}

/// <summary>
/// In-process named pipe server used to test <see cref="EngineClient"/> without
/// the Rust engine. Each accepted connection runs <c>onRequest</c> per line,
/// sequentially.
/// </summary>
internal sealed class FakePipeServer : IAsyncDisposable
{
    private readonly string _pipeName;
    private readonly Func<FakePipeConnection, string, Task> _onRequest;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;

    public FakePipeServer(Func<FakePipeConnection, string, Task> onRequest)
    {
        _pipeName = "SecretShadow.Tests." + Guid.NewGuid().ToString("N");
        _onRequest = onRequest;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public string FullPipeName => @"\\.\pipe\" + _pipeName;

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            NamedPipeServerStream server;
            try
            {
                server = new NamedPipeServerStream(
                    _pipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);
                await server.WaitForConnectionAsync(_cts.Token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (IOException)
            {
                break;
            }

            _ = Task.Run(() => HandleConnectionAsync(server));
        }
    }

    private async Task HandleConnectionAsync(NamedPipeServerStream server)
    {
        await using (server)
        {
            using var reader = new StreamReader(server, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
            using var writer = new StreamWriter(server, new UTF8Encoding(false), bufferSize: 4096, leaveOpen: true)
            {
                AutoFlush = true,
                NewLine = "\n",
            };
            var connection = new FakePipeConnection(writer);

            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    var line = await reader.ReadLineAsync(_cts.Token);
                    if (line is null)
                    {
                        break;
                    }

                    await _onRequest(connection, line);
                }
            }
            catch (OperationCanceledException)
            {
                // Test teardown.
            }
            catch (IOException)
            {
                // Client disconnected.
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();
        try
        {
            await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (Exception)
        {
            // Best-effort shutdown of the test server.
        }

        _cts.Dispose();
    }
}
