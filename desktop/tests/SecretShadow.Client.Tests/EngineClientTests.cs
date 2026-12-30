using System.Text.Json;
using SecretShadow.Contracts;

namespace SecretShadow.Client.Tests;

public class EngineClientTests
{
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(5);

    private static string RequestId(string line)
    {
        using var doc = JsonDocument.Parse(line);
        return doc.RootElement.GetProperty("id").GetString() ?? throw new InvalidOperationException("missing id");
    }

    private static string RequestCommand(string line)
    {
        using var doc = JsonDocument.Parse(line);
        return doc.RootElement.GetProperty("command").GetString() ?? "";
    }

    [Fact]
    public async Task PingAsync_sends_protocol_version_and_parses_result()
    {
        string? seenCommand = null;
        int seenVersion = 0;
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            using var doc = JsonDocument.Parse(line);
            seenCommand = doc.RootElement.GetProperty("command").GetString();
            seenVersion = doc.RootElement.GetProperty("v").GetInt32();
            var id = doc.RootElement.GetProperty("id").GetString();
            Assert.False(string.IsNullOrEmpty(id));
            await conn.SendAsync(new
            {
                v = 1,
                id,
                ok = true,
                payload = new
                {
                    pong = true,
                    engineVersion = "0.1.0",
                    protocolVersion = 1,
                    serverTime = "2026-12-30T10:00:00.000Z",
                    clientPid = 4321,
                    connectionId = 7,
                },
            });
        });

        await using var client = new EngineClient(server.FullPipeName);
        await client.ConnectAsync(TestTimeout);
        Assert.True(client.IsConnected);

        var result = await client.PingAsync().WaitAsync(TestTimeout);
        Assert.True(result.Pong);
        Assert.Equal("0.1.0", result.EngineVersion);
        Assert.Equal(1, result.ProtocolVersion);
        Assert.Equal("2026-12-30T10:00:00.000Z", result.ServerTime);
        Assert.Equal(4321, result.ClientPid);
        Assert.Equal(7, result.ConnectionId);
        Assert.Equal("ping", seenCommand);
        Assert.Equal(1, seenVersion);
    }

    [Fact]
    public async Task GetStatus_and_ListEvents_deserialize_rust_shaped_json()
    {
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            var id = RequestId(line);
            var command = RequestCommand(line);
            if (command == "get_status")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"state":"running","engineVersion":"0.1.0","protocolVersion":1,"startedAt":"2026-12-30T10:00:00.000Z","uptimeSecs":42,"mode":"service","database":{"schemaVersion":1,"latestSchemaVersion":1,"eventCount":3,"sizeBytes":24576},"ipc":{"pipeName":"\\\\.\\pipe\\SecretShadow.Engine","activeConnections":1,"totalConnections":2},"client":{"pid":1111,"elevated":false}}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }

            if (command == "list_events")
            {
                using var doc = JsonDocument.Parse(line);
                var payload = doc.RootElement.GetProperty("payload");
                Assert.Equal(10, payload.GetProperty("limit").GetInt32());
                Assert.Equal("high", payload.GetProperty("minSeverity").GetString());
                Assert.False(payload.TryGetProperty("offset", out _)); // null members are omitted
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"total":1,"limit":10,"offset":0,"items":[{"id":5,"occurredAt":"2026-12-30T10:00:01.000Z","category":"engine","severity":"high","source":"ss_service","summary":"Engine started","details":{"mode":"service","pipeName":"\\\\.\\pipe\\SecretShadow.Engine"}}]}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }

            await conn.SendAsync(new { v = 1, id, ok = false, error = new { code = "unknown_command", message = "nope" } });
        });

        await using var client = new EngineClient(server.FullPipeName);
        await client.ConnectAsync(TestTimeout);

        var status = await client.GetStatusAsync().WaitAsync(TestTimeout);
        Assert.Equal("running", status.State);
        Assert.Equal("0.1.0", status.EngineVersion);
        Assert.Equal(1, status.ProtocolVersion);
        Assert.Equal(42, status.UptimeSecs);
        Assert.Equal("service", status.Mode);
        Assert.Equal(1, status.Database.SchemaVersion);
        Assert.Equal(3, status.Database.EventCount);
        Assert.Equal(24576, status.Database.SizeBytes);
        Assert.Equal(@"\\.\pipe\SecretShadow.Engine", status.Ipc.PipeName);
        Assert.Equal(1, status.Ipc.ActiveConnections);
        Assert.Equal(2, status.Ipc.TotalConnections);
        Assert.Equal(1111, status.Client.Pid);
        Assert.False(status.Client.Elevated);

        var page = await client.ListEventsAsync(new ListEventsRequest { Limit = 10, MinSeverity = "high" }).WaitAsync(TestTimeout);
        Assert.Equal(1, page.Total);
        Assert.Equal(10, page.Limit);
        var item = Assert.Single(page.Items);
        Assert.Equal(5, item.Id);
        Assert.Equal("2026-12-30T10:00:01.000Z", item.OccurredAt);
        Assert.Equal("engine", item.Category);
        Assert.Equal("high", item.Severity);
        Assert.Equal("ss_service", item.Source);
        Assert.Equal("Engine started", item.Summary);
        Assert.Equal("service", item.Details.GetProperty("mode").GetString());
    }

    [Fact]
    public async Task Remote_error_is_mapped_to_EngineRemoteException()
    {
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            var id = RequestId(line);
            await conn.SendAsync(new
            {
                v = 1,
                id,
                ok = false,
                error = new { code = IpcProtocol.ErrorCodes.InvalidRequest, message = "invalid list_events payload: unknown field" },
            });
        });

        await using var client = new EngineClient(server.FullPipeName);
        await client.ConnectAsync(TestTimeout);

        // Raw SendAsync returns the failed response without throwing.
        var raw = await client.SendAsync(new EngineRequest { Command = IpcProtocol.Commands.ListEvents }).WaitAsync(TestTimeout);
        Assert.False(raw.Ok);
        Assert.Equal(IpcProtocol.ErrorCodes.InvalidRequest, raw.Error?.Code);

        // Typed wrappers translate ok=false into EngineRemoteException.
        var ex = await Assert.ThrowsAsync<EngineRemoteException>(
            () => client.ListEventsAsync(new ListEventsRequest { Limit = 5 }).WaitAsync(TestTimeout));
        Assert.Equal(IpcProtocol.ErrorCodes.InvalidRequest, ex.Code);
        Assert.Equal("invalid list_events payload: unknown field", ex.RemoteMessage);
    }

    [Fact]
    public async Task ConnectAsync_fails_fast_when_no_engine_is_listening()
    {
        var unusedPipe = @"\\.\pipe\SecretShadow.Tests.NoSuchEngine." + Guid.NewGuid().ToString("N");
        await using var client = new EngineClient(unusedPipe);

        var started = System.Diagnostics.Stopwatch.StartNew();
        await Assert.ThrowsAsync<EngineConnectionException>(
            () => client.ConnectAsync(TimeSpan.FromMilliseconds(300)));
        started.Stop();

        Assert.False(client.IsConnected);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(4), $"connect took {started.Elapsed}");
    }

    [Fact]
    public async Task Server_pushed_event_is_raised_and_requests_keep_working()
    {
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            var id = RequestId(line);
            var command = RequestCommand(line);
            if (command == "ping")
            {
                await conn.SendAsync(new { v = 1, id, ok = true, payload = new { pong = true } });
                await conn.SendAsync(new
                {
                    v = 1,
                    @event = "engine.event",
                    topic = "file",
                    payload = new { summary = "test event" },
                    emittedAt = "2026-12-30T10:00:05.000Z",
                });
                return;
            }

            await conn.SendAsync(new { v = 1, id, ok = true, payload = new { state = "running" } });
        });

        await using var client = new EngineClient(server.FullPipeName);
        var received = new TaskCompletionSource<EngineEventEnvelope>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.EventReceived += (_, envelope) => received.TrySetResult(envelope);

        await client.ConnectAsync(TestTimeout);
        var ping = await client.PingAsync().WaitAsync(TestTimeout);
        Assert.True(ping.Pong);

        var pushed = await received.Task.WaitAsync(TestTimeout);
        Assert.Equal("engine.event", pushed.Event);
        Assert.Equal("file", pushed.Topic);
        Assert.Equal("2026-12-30T10:00:05.000Z", pushed.EmittedAt);
        Assert.Equal("test event", pushed.Payload.GetProperty("summary").GetString());

        // The reader loop survived the pushed event and still correlates responses.
        var status = await client.GetStatusAsync().WaitAsync(TestTimeout);
        Assert.Equal("running", status.State);
    }

    [Fact]
    public async Task Message_without_ok_or_event_is_a_protocol_error()
    {
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            _ = line;
            await conn.SendRawAsync("""{"v":1,"hello":"world"}""");
        });

        await using var client = new EngineClient(server.FullPipeName);
        await client.ConnectAsync(TestTimeout);

        await Assert.ThrowsAsync<EngineProtocolException>(() => client.PingAsync().WaitAsync(TestTimeout));
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task Oversized_response_is_rejected()
    {
        var big = new string('a', 4096);
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            var id = RequestId(line);
            await conn.SendAsync(new { v = 1, id, ok = true, payload = new { data = big } });
        });

        await using var client = new EngineClient(server.FullPipeName, maxMessageBytes: 512);
        await client.ConnectAsync(TestTimeout);

        await Assert.ThrowsAsync<EngineProtocolException>(() => client.PingAsync().WaitAsync(TestTimeout));
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task DisposeAsync_fails_pending_requests_with_connection_exception()
    {
        var requestArrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = new FakePipeServer((conn, line) =>
        {
            _ = conn;
            _ = line;
            requestArrived.TrySetResult();
            return Task.CompletedTask; // never respond
        });

        var client = new EngineClient(server.FullPipeName, defaultTimeout: TimeSpan.FromSeconds(30));
        await client.ConnectAsync(TestTimeout);
        var pending = client.PingAsync();
        await requestArrived.Task.WaitAsync(TestTimeout);

        await client.DisposeAsync();

        var ex = await Assert.ThrowsAnyAsync<EngineClientException>(() => pending.WaitAsync(TestTimeout));
        Assert.IsType<EngineConnectionException>(ex);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task Request_timeout_raises_EngineRequestTimeoutException_and_connection_stays_usable()
    {
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            _ = conn;
            _ = line; // never respond
        });

        await using var client = new EngineClient(server.FullPipeName, defaultTimeout: TimeSpan.FromMilliseconds(200));
        await client.ConnectAsync(TestTimeout);

        await Assert.ThrowsAsync<EngineRequestTimeoutException>(() => client.PingAsync());
        Assert.True(client.IsConnected);
    }

    [Theory]
    [InlineData(@"\\.\pipe\MyPipe", @"\\.\pipe\MyPipe")]
    [InlineData("MyPipe", @"\\.\pipe\MyPipe")]
    public void Pipe_names_are_normalized_to_local_pipe_path(string input, string expected)
    {
        var client = new EngineClient(input);
        Assert.Equal(expected, client.PipeName);
    }

    [Theory]
    [InlineData(@"\\server\pipe\MyPipe")]
    [InlineData(@"\\.\pipe\bad\name")]
    [InlineData(@"\\.\pipe\")]
    [InlineData("")]
    [InlineData("bad/name")]
    public void Invalid_pipe_names_are_rejected(string input)
    {
        Assert.ThrowsAny<ArgumentException>(() => new EngineClient(input));
    }

    [Fact]
    public async Task Stage4_risk_commands_deserialize_rust_shaped_json()
    {
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            var id = RequestId(line);
            var command = RequestCommand(line);
            if (command == "get_risk_summary")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"assessmentCount":2,"avgScore":41.5,"maxScore":83,"levelCounts":{"info":0,"low":0,"medium":1,"high":1,"critical":0},"caseCount":1,"highRiskCases":1}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            if (command == "get_file_risk")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"assessmentId":7,"analysisId":3,"fileId":5,"canonicalPath":"C:\\Users\\exsel\\Downloads\\fatura.pdf.exe","fileName":"fatura.pdf.exe","assessedAt":"2026-12-30T10:00:01.000Z","score":83,"level":"critical","factors":[{"ruleId":"risk.double_extension","title":"Ã‡ift uzantÄ±lÄ± dosya adÄ±","explanation":"AÃ§Ä±klama","points":15}],"rationale":"Risk puanÄ± 83/100 (kritik).","caseBonus":8}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            if (command == "list_risk_assessments")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"total":1,"limit":25,"offset":0,"items":[{"assessmentId":7,"analysisId":3,"fileId":5,"canonicalPath":"C:\\Users\\exsel\\Downloads\\fatura.pdf.exe","fileName":"fatura.pdf.exe","assessedAt":"2026-12-30T10:00:01.000Z","score":83,"level":"critical","factors":[],"rationale":"Risk puanÄ± 83/100 (kritik).","caseBonus":8}]}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            if (command == "list_correlation_cases")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"total":1,"limit":25,"offset":0,"items":[{"caseId":"case-0000000000000001","canonicalPath":"C:\\Users\\exsel\\Downloads\\fatura.pdf.exe","fileName":"fatura.pdf.exe","firstSeenAt":"2026-12-30T10:00:00.000Z","lastSeenAt":"2026-12-30T10:01:00.000Z","eventCount":3,"analysisCount":2,"riskBonus":8,"totalRiskScore":91,"ruleIds":["corr.rapid_changes"],"findings":[{"ruleId":"corr.rapid_changes","severity":"medium","title":"KÄ±sa sÃ¼rede tekrarlanan dosya deÄŸiÅŸiklikleri","explanation":"AÃ§Ä±klama"}]}]}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            await conn.SendAsync(new { v = 1, id, ok = false, error = new { code = "unknown_command", message = command } });
        });

        await using var client = new EngineClient(server.FullPipeName);
        await client.ConnectAsync(TestTimeout);

        var summary = await client.GetRiskSummaryAsync().WaitAsync(TestTimeout);
        Assert.Equal(2, summary.AssessmentCount);
        Assert.Equal(83, summary.MaxScore);
        Assert.Equal(1, summary.HighRiskCases);
        Assert.Equal(1, summary.LevelCounts["high"]);

        var risk = await client.GetFileRiskAsync(new GetFileRiskRequest { Path = @"C:\Users\exsel\Downloads\fatura.pdf.exe" })
            .WaitAsync(TestTimeout);
        Assert.Equal(83, risk.Score);
        Assert.Equal("critical", risk.Level);
        Assert.Equal("risk.double_extension", Assert.Single(risk.Factors).RuleId);

        var assessments = await client.ListRiskAssessmentsAsync(new RiskPageRequest { Limit = 25, MinScore = 50 })
            .WaitAsync(TestTimeout);
        Assert.Equal(1, assessments.Total);
        Assert.Equal("fatura.pdf.exe", Assert.Single(assessments.Items).FileName);

        var cases = await client.ListCorrelationCasesAsync(new RiskPageRequest { Limit = 25 })
            .WaitAsync(TestTimeout);
        var item = Assert.Single(cases.Items);
        Assert.Equal(91, item.TotalRiskScore);
        Assert.Equal("corr.rapid_changes", Assert.Single(item.Findings).RuleId);
    }

    [Fact]
    public async Task Stage5_process_commands_deserialize_rust_shaped_json()
    {
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            var id = RequestId(line);
            var command = RequestCommand(line);
            if (command == "get_process_summary")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"processCount":42,"activeCount":40,"sessionCount":1,"elevatedCount":3,"eventCount":7}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            if (command == "list_processes")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"total":1,"limit":25,"offset":0,"items":[{"procUid":9,"pid":4242,"ppid":1,"imagePath":"C:\\Users\\exsel\\Downloads\\kurulum.exe","integrity":"high","sessionId":1,"sessionUser":"exsel","startTime":"2026-12-30T10:00:00.000Z","elevated":true}]}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            if (command == "list_process_events")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"total":1,"limit":25,"offset":0,"items":[{"eventId":3,"procUid":9,"pid":4242,"eventType":"created","occurredAt":"2026-12-30T10:00:00.000Z","imagePath":"C:\\Users\\exsel\\Downloads\\kurulum.exe","sessionId":1,"details":{"pid":4242}}]}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            await conn.SendAsync(new { v = 1, id, ok = false, error = new { code = "unknown_command", message = command } });
        });

        await using var client = new EngineClient(server.FullPipeName);
        await client.ConnectAsync(TestTimeout);

        var summary = await client.GetProcessSummaryAsync().WaitAsync(TestTimeout);
        Assert.Equal(42, summary.ProcessCount);
        Assert.Equal(3, summary.ElevatedCount);

        var processes = await client.ListProcessesAsync(new ProcessListRequest { Limit = 25, ActiveOnly = true })
            .WaitAsync(TestTimeout);
        var proc = Assert.Single(processes.Items);
        Assert.Equal(4242, proc.Pid);
        Assert.True(proc.Elevated);
        Assert.Equal("exsel", proc.SessionUser);

        var events = await client.ListProcessEventsAsync(new ProcessEventListRequest { EventType = "created" })
            .WaitAsync(TestTimeout);
        var ev = Assert.Single(events.Items);
        Assert.Equal("created", ev.EventType);
        Assert.Equal(4242, ev.Details.GetProperty("pid").GetInt32());
    }

    [Fact]
    public async Task Stage6_quarantine_commands_deserialize_rust_shaped_json()
    {
        await using var server = new FakePipeServer(async (conn, line) =>
        {
            var id = RequestId(line);
            var command = RequestCommand(line);
            if (command == "quarantine_file")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"qId":7,"originalPath":"C:\\Users\\exsel\\Downloads\\paket.exe","quarantinePath":"C:\\ProgramData\\SecretShadow\\quarantine\\paket.exe","fileHashSha256":"abc123","quarantinedAt":"2026-12-30T10:00:00.000Z","reason":"manual_quarantine","riskId":3,"restoredAt":null,"integrityHash":"abc123"}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            if (command == "restore_quarantine")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"qId":7,"originalPath":"C:\\Users\\exsel\\Downloads\\paket.exe","quarantinePath":"C:\\ProgramData\\SecretShadow\\quarantine\\paket.exe","fileHashSha256":"abc123","quarantinedAt":"2026-12-30T10:00:00.000Z","reason":"manual_quarantine","riskId":3,"restoredAt":"2026-12-30T10:05:00.000Z","integrityHash":"abc123"}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            if (command == "list_quarantine")
            {
                await conn.SendRawAsync("""
                    {"v":1,"id":"__ID__","ok":true,"payload":{"total":1,"limit":25,"offset":0,"items":[{"qId":7,"originalPath":"C:\\Users\\exsel\\Downloads\\paket.exe","quarantinePath":"C:\\ProgramData\\SecretShadow\\quarantine\\paket.exe","fileHashSha256":"abc123","quarantinedAt":"2026-12-30T10:00:00.000Z","reason":"manual_quarantine","riskId":3,"restoredAt":null,"integrityHash":"abc123"}]}}
                    """.Replace("__ID__", id, StringComparison.Ordinal));
                return;
            }
            await conn.SendAsync(new { v = 1, id, ok = false, error = new { code = "unknown_command", message = command } });
        });

        await using var client = new EngineClient(server.FullPipeName);
        await client.ConnectAsync(TestTimeout);

        var quarantined = await client.QuarantineFileAsync(new QuarantineFileRequest { Path = @"C:\Users\exsel\Downloads\paket.exe", Reason = "manual_quarantine" })
            .WaitAsync(TestTimeout);
        Assert.Equal(7, quarantined.QId);
        Assert.Equal("paket.exe", Path.GetFileName(quarantined.OriginalPath));
        Assert.Null(quarantined.RestoredAt);

        var page = await client.ListQuarantineAsync(new ListQuarantineRequest { Limit = 25 })
            .WaitAsync(TestTimeout);
        Assert.Equal(1, page.Total);
        Assert.Equal("manual_quarantine", Assert.Single(page.Items).Reason);

        var restored = await client.RestoreQuarantineAsync(new RestoreQuarantineRequest { QuarantineId = 7 })
            .WaitAsync(TestTimeout);
        Assert.Equal("2026-12-30T10:05:00.000Z", restored.RestoredAt);
    }
}

