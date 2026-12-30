using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json;
using System.IO;
using System.Windows.Media;
using SecretShadow.Client;
using SecretShadow.Contracts;
using SecretShadow.ServiceControl;

namespace SecretShadow.App.ViewModels;

/// <summary>Display row for one event in the recent-events list.</summary>
public sealed class EventRow
{
    public string Time { get; init; } = "";
    public string Severity { get; init; } = "";
    public string Source { get; init; } = "";
    public string Summary { get; init; } = "";
}

/// <summary>Display row for one explainable risk assessment.</summary>
public sealed class RiskRow
{
    public string Time { get; init; } = "";
    public string FileName { get; init; } = "";
    public string Path { get; init; } = "";
    public string Score { get; init; } = "";
    public string Level { get; init; } = "";
    public string Summary { get; init; } = "";
    public string Rationale { get; init; } = "";
    public string Details { get; init; } = "";
    public string ToolTip { get; init; } = "";
}

/// <summary>Display row for one user-mode process lifecycle event.</summary>
public sealed class ProcessEventRow
{
    public string Time { get; init; } = "";
    public string EventType { get; init; } = "";
    public string Pid { get; init; } = "";
    public string Session { get; init; } = "";
    public string ImagePath { get; init; } = "";
    public string ToolTip { get; init; } = "";
}

public sealed class QuarantineRow
{
    public long QuarantineId { get; init; }
    public string Time { get; init; } = "";
    public string FileName { get; init; } = "";
    public string OriginalPath { get; init; } = "";
    public string Reason { get; init; } = "";
    public string Status { get; init; } = "";
    public bool CanRestore { get; init; }
}
public sealed class CaseRow
{
    public string CaseId { get; init; } = "";
    public string Time { get; init; } = "";
    public string FileName { get; init; } = "";
    public string Path { get; init; } = "";
    public string Score { get; init; } = "";
    public string Events { get; init; } = "";
    public string RuleIds { get; init; } = "";
    public string Details { get; init; } = "";
}

/// <summary>
/// Engine shell view model: connects to the engine pipe and shows engine
/// status, explainable risk assessments, process/session counts and recent events.
/// </summary>
public sealed class MainViewModel : ObservableObject, IAsyncDisposable
{
    private static readonly Brush ConnectedBrush = Freeze(0x2E, 0xC4, 0x8F);
    private static readonly Brush DisconnectedBrush = Freeze(0xE5, 0x53, 0x53);

    private readonly string _configuredPipeName;
    private readonly EngineService _service;
    private EngineClient? _client;

    private bool _isBusy;
    private bool _isConnected;
    private string _connectionText = "Not connected";
    private Brush _statusAccent = DisconnectedBrush;
    private string _engineVersion = "-";
    private string _engineMode = "-";
    private string _uptimeText = "-";
    private string _pipeName;
    private string _schemaVersion = "-";
    private string _eventCount = "-";
    private string _databaseSize = "-";
    private string _serviceState = "Checking...";
    private string _eventsSummary = "No data yet.";
    private string _riskAverage = "-";
    private string _riskMax = "-";
    private string _assessmentCount = "-";
    private string _caseCount = "-";
    private string _riskSummaryText = "No risk data yet.";
    private string _activeProcesses = "-";
    private string _sessionCount = "-";
    private string _elevatedProcesses = "-";
    private string _processEventCount = "-";
    private string _processSummaryText = "No process data yet.";
    private string _quarantineCount = "-";
    private string _quarantineSummaryText = "No quarantine data.";
    private string _highRiskWarning = "";
    private string _errorMessage = "";

    public MainViewModel(string? pipeOverride = null, string serviceName = "SecretShadowEngine")
    {
        _configuredPipeName = string.IsNullOrWhiteSpace(pipeOverride)
            ? IpcProtocol.DefaultPipeName
            : pipeOverride;
        _pipeName = _configuredPipeName;
        _service = new EngineService(serviceName);
    }

    public ObservableCollection<EventRow> Events { get; } = [];
    public ObservableCollection<RiskRow> RiskRows { get; } = [];
    public ObservableCollection<ProcessEventRow> ProcessRows { get; } = [];
    public ObservableCollection<QuarantineRow> QuarantineRows { get; } = [];
    public ObservableCollection<CaseRow> CaseRows { get; } = [];
    public ObservableCollection<EventRow> TimelineRows { get; } = [];

    private RiskRow? _selectedRisk;
    public RiskRow? SelectedRisk
    {
        get => _selectedRisk;
        set
        {
            if (SetProperty(ref _selectedRisk, value))
            {
                SelectedRiskDetail = value is null
                    ? "Select a risk record."
                    : $"File: {value.FileName}\nPath: {value.Path}\nScore: {value.Score} ({value.Level})\nRationale: {value.Rationale}\nFactors:\n{value.Details}";
                RebuildTimeline();
            }
        }
    }

    private CaseRow? _selectedCase;
    public CaseRow? SelectedCase
    {
        get => _selectedCase;
        set
        {
            if (SetProperty(ref _selectedCase, value))
            {
                SelectedCaseDetail = value is null
                    ? "Select a case."
                    : $"Case: {value.CaseId}\nFile: {value.FileName}\nPath: {value.Path}\nScore: {value.Score}\nEvents/Analyses: {value.Events}\nRules: {value.RuleIds}\nFindings:\n{value.Details}";
            }
        }
    }

    private string _selectedRiskDetail = "Select a risk record.";
    public string SelectedRiskDetail { get => _selectedRiskDetail; private set => SetProperty(ref _selectedRiskDetail, value); }

    private string _selectedCaseDetail = "Select a case.";
    public string SelectedCaseDetail { get => _selectedCaseDetail; private set => SetProperty(ref _selectedCaseDetail, value); }

    private string _minScoreFilter = "0";
    public string MinScoreFilter
    {
        get => _minScoreFilter;
        set => SetProperty(ref _minScoreFilter, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                OnPropertyChanged(nameof(IsNotBusy));
            }
        }
    }

    public bool IsNotBusy => !IsBusy;

    public bool IsConnected
    {
        get => _isConnected;
        private set => SetProperty(ref _isConnected, value);
    }

    public string ConnectionText
    {
        get => _connectionText;
        private set => SetProperty(ref _connectionText, value);
    }

    public Brush StatusAccent
    {
        get => _statusAccent;
        private set => SetProperty(ref _statusAccent, value);
    }

    public string EngineVersion
    {
        get => _engineVersion;
        private set => SetProperty(ref _engineVersion, value);
    }

    public string EngineMode
    {
        get => _engineMode;
        private set => SetProperty(ref _engineMode, value);
    }

    public string UptimeText
    {
        get => _uptimeText;
        private set => SetProperty(ref _uptimeText, value);
    }

    public string PipeName
    {
        get => _pipeName;
        private set => SetProperty(ref _pipeName, value);
    }

    public string SchemaVersion
    {
        get => _schemaVersion;
        private set => SetProperty(ref _schemaVersion, value);
    }

    public string EventCount
    {
        get => _eventCount;
        private set => SetProperty(ref _eventCount, value);
    }

    public string DatabaseSize
    {
        get => _databaseSize;
        private set => SetProperty(ref _databaseSize, value);
    }

    public string ServiceState
    {
        get => _serviceState;
        private set => SetProperty(ref _serviceState, value);
    }

    public string EventsSummary
    {
        get => _eventsSummary;
        private set => SetProperty(ref _eventsSummary, value);
    }

    public string RiskAverage
    {
        get => _riskAverage;
        private set => SetProperty(ref _riskAverage, value);
    }

    public string RiskMax
    {
        get => _riskMax;
        private set => SetProperty(ref _riskMax, value);
    }

    public string AssessmentCount
    {
        get => _assessmentCount;
        private set => SetProperty(ref _assessmentCount, value);
    }

    public string CaseCount
    {
        get => _caseCount;
        private set => SetProperty(ref _caseCount, value);
    }

    public string RiskSummaryText
    {
        get => _riskSummaryText;
        private set => SetProperty(ref _riskSummaryText, value);
    }

    public string ActiveProcesses
    {
        get => _activeProcesses;
        private set => SetProperty(ref _activeProcesses, value);
    }

    public string SessionCount
    {
        get => _sessionCount;
        private set => SetProperty(ref _sessionCount, value);
    }

    public string ElevatedProcesses
    {
        get => _elevatedProcesses;
        private set => SetProperty(ref _elevatedProcesses, value);
    }

    public string ProcessEventCount
    {
        get => _processEventCount;
        private set => SetProperty(ref _processEventCount, value);
    }

    public string ProcessSummaryText
    {
        get => _processSummaryText;
        private set => SetProperty(ref _processSummaryText, value);
    }

    public string QuarantineCount
    {
        get => _quarantineCount;
        private set => SetProperty(ref _quarantineCount, value);
    }

    public string QuarantineSummaryText
    {
        get => _quarantineSummaryText;
        private set => SetProperty(ref _quarantineSummaryText, value);
    }

    public string HighRiskWarning
    {
        get => _highRiskWarning;
        private set => SetProperty(ref _highRiskWarning, value);
    }

    public string ErrorMessage
    {
        get => _errorMessage;
        private set => SetProperty(ref _errorMessage, value);
    }

    /// <summary>
    /// Connects (if needed), refreshes engine status and the newest events.
    /// Never throws: connection problems are shown in the UI.
    /// </summary>
    public async Task RefreshAsync()
    {
        if (IsBusy)
        {
            return;
        }

        IsBusy = true;
        ErrorMessage = "";
        try
        {
            UpdateServiceState();

            try
            {
                var status = await GetStatusAsync().ConfigureAwait(true);
                ApplyStatus(status);

                var page = await _client!.ListEventsAsync(new ListEventsRequest { Limit = 25 }).ConfigureAwait(true);
                ApplyEvents(page);

                try
                {
                    byte minScore = 0;
                    _ = byte.TryParse(MinScoreFilter?.Trim(), out minScore);
                    var risk = await _client.GetRiskSummaryAsync().ConfigureAwait(true);
                    var assessments = await _client
                        .ListRiskAssessmentsAsync(new RiskPageRequest { Limit = 15, MinScore = minScore == 0 ? null : minScore })
                        .ConfigureAwait(true);
                    var cases = await _client
                        .ListCorrelationCasesAsync(new RiskPageRequest { Limit = 10, MinScore = minScore == 0 ? null : minScore })
                        .ConfigureAwait(true);
                    ApplyRisk(risk, assessments);
                    ApplyCases(cases);
                }
                catch (EngineRemoteException)
                {
                    ApplyRiskUnavailable();
                }

                try
                {
                    var procSummary = await _client.GetProcessSummaryAsync().ConfigureAwait(true);
                    var procEvents = await _client
                        .ListProcessEventsAsync(new ProcessEventListRequest { Limit = 12 })
                        .ConfigureAwait(true);
                    ApplyProcess(procSummary, procEvents);
                }
                catch (EngineRemoteException)
                {
                    ApplyProcessUnavailable();
                }

                try
                {
                    var quarantine = await _client
                        .ListQuarantineAsync(new ListQuarantineRequest { Limit = 12 })
                        .ConfigureAwait(true);
                    QuarantinePolicy? policy = null;
                    try { policy = await _client.GetQuarantinePolicyAsync().ConfigureAwait(true); }
                    catch (EngineRemoteException) { /* eski motor */ }
                    ApplyQuarantine(quarantine, policy);
                }
                catch (EngineRemoteException)
                {
                    ApplyQuarantineUnavailable();
                }

                IsConnected = true;
                ConnectionText = "Connected";
                StatusAccent = ConnectedBrush;
            }
            catch (Exception ex) when (ex is EngineClientException or ArgumentException or InvalidOperationException or IOException or TimeoutException)
            {
                await ResetClientAsync().ConfigureAwait(true);
                ApplyDisconnected();
                ErrorMessage = BuildErrorHint(ex);
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await ResetClientAsync().ConfigureAwait(false);
    }

    private async Task<EngineStatus> GetStatusAsync()
    {
        if (_client is null || !_client.IsConnected)
        {
            await ResetClientAsync().ConfigureAwait(true);
            var client = new EngineClient(_configuredPipeName, defaultTimeout: TimeSpan.FromSeconds(5));
            client.EventReceived += OnEngineEvent;
            await client.ConnectAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(true);
            _client = client;
        }

        return await _client.GetStatusAsync().ConfigureAwait(true);
    }

    private async Task ResetClientAsync()
    {
        var client = _client;
        _client = null;
        if (client is not null)
        {
            client.EventReceived -= OnEngineEvent;
            await client.DisposeAsync().ConfigureAwait(false);
        }
    }

    private void OnEngineEvent(object? sender, EngineEventEnvelope envelope)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            _ = RefreshAsync();
            return;
        }
        dispatcher.BeginInvoke(new Action(() => _ = RefreshAsync()));
    }

    private void ApplyStatus(EngineStatus status)
    {
        EngineVersion = status.EngineVersion;
        EngineMode = status.Mode switch
        {
            "console" => "Console (dev)",
            "service" => "Windows service",
            _ => status.Mode,
        };
        UptimeText = FormatUptime(status.UptimeSecs);
        PipeName = status.Ipc.PipeName;
        SchemaVersion = status.Database.SchemaVersion == status.Database.LatestSchemaVersion
            ? $"v{status.Database.SchemaVersion}"
            : $"v{status.Database.SchemaVersion} (expected v{status.Database.LatestSchemaVersion})";
        EventCount = status.Database.EventCount.ToString("N0", CultureInfo.InvariantCulture);
        DatabaseSize = FormatBytes(status.Database.SizeBytes);
    }

    private void ApplyEvents(EventPage page)
    {
        Events.Clear();
        foreach (var item in page.Items)
        {
            Events.Add(new EventRow
            {
                Time = FormatTimestamp(item.OccurredAt),
                Severity = item.Severity,
                Source = item.Source,
                Summary = item.Summary,
            });
        }

        EventsSummary = page.Total == 0
            ? "No events yet."
            : $"Total {page.Total} events - showing newest {page.Items.Count}.";
    }

    private void ApplyRisk(RiskSummary summary, RiskAssessmentPage page)
    {
        RiskAverage = $"{summary.AvgScore:0.#}/100";
        RiskMax = $"{summary.MaxScore}/100";
        AssessmentCount = summary.AssessmentCount.ToString("N0", CultureInfo.InvariantCulture);
        CaseCount = summary.CaseCount.ToString("N0", CultureInfo.InvariantCulture);
        RiskSummaryText = summary.AssessmentCount == 0
            ? "No risk assessments yet."
            : $"{summary.AssessmentCount} assessments, {summary.CaseCount} correlation cases, {summary.HighRiskCases} high-risk cases - showing newest {page.Items.Count}.";

        var highRisk = (summary.LevelCounts.TryGetValue("high", out var h) ? h : 0)
            + (summary.LevelCounts.TryGetValue("critical", out var c) ? c : 0);
        HighRiskWarning = highRisk > 0
            ? $"{highRisk} high/critical risk file(s) detected. Quarantine requires explicit user confirmation."
            : "";

        RiskRows.Clear();
        foreach (var item in page.Items)
        {
            var factors = string.Join(
                Environment.NewLine,
                item.Factors.Select(f => $"{f.Title} (+{f.Points}): {f.Explanation}"));
            RiskRows.Add(new RiskRow
            {
                Time = FormatTimestamp(item.AssessedAt),
                FileName = item.FileName,
                Path = item.CanonicalPath,
                Score = $"{item.Score}/100",
                Level = item.Level,
                Summary = item.Rationale,
                Rationale = item.Rationale,
                Details = string.IsNullOrWhiteSpace(factors) ? item.Rationale : factors,
                ToolTip = string.IsNullOrWhiteSpace(factors) ? item.Rationale : factors,
            });
        }
    }

    private void ApplyRiskUnavailable()
    {
        RiskAverage = "-";
        RiskMax = "-";
        AssessmentCount = "-";
        CaseCount = "-";
        RiskSummaryText = "This engine version does not support risk commands.";
        RiskRows.Clear();
        CaseRows.Clear();
        SelectedRisk = null;
        SelectedCase = null;
        SelectedRiskDetail = "Engine not connected.";
        SelectedCaseDetail = "Engine not connected.";
    }

    private void ApplyCases(CorrelationCasePage page)
    {
        CaseRows.Clear();
        foreach (var item in page.Items)
        {
            var findings = string.Join(
                Environment.NewLine,
                item.Findings.Select(f => $"{f.Title} [{f.Severity}]: {f.Explanation}" + (string.IsNullOrWhiteSpace(f.Evidence) ? "" : $" (Evidence: {f.Evidence})")));
            CaseRows.Add(new CaseRow
            {
                CaseId = item.CaseId,
                Time = FormatTimestamp(item.LastSeenAt),
                FileName = item.FileName,
                Path = item.CanonicalPath,
                Score = item.TotalRiskScore.ToString("N0", CultureInfo.InvariantCulture),
                Events = $"{item.EventCount} events / {item.AnalysisCount} analyses",
                RuleIds = string.Join(", ", item.RuleIds),
                Details = string.IsNullOrWhiteSpace(findings) ? "(no findings)" : findings,
            });
        }
    }

    private void ApplyProcess(ProcessSummary summary, ProcessEventPage page)
    {
        ActiveProcesses = summary.ActiveCount.ToString("N0", CultureInfo.InvariantCulture);
        SessionCount = summary.SessionCount.ToString("N0", CultureInfo.InvariantCulture);
        ElevatedProcesses = summary.ElevatedCount.ToString("N0", CultureInfo.InvariantCulture);
        ProcessEventCount = summary.EventCount.ToString("N0", CultureInfo.InvariantCulture);
        ProcessSummaryText = summary.EventCount == 0
            ? $"{summary.ActiveCount} active process(es) observed; no process events yet (user-mode polling)."
            : $"{summary.ProcessCount} tracked process(es), {summary.EventCount} events - showing newest {page.Items.Count}.";

        ProcessRows.Clear();
        foreach (var item in page.Items)
        {
            ProcessRows.Add(new ProcessEventRow
            {
                Time = FormatTimestamp(item.OccurredAt),
                EventType = item.EventType,
                Pid = item.Pid.ToString(CultureInfo.InvariantCulture),
                Session = item.SessionId?.ToString(CultureInfo.InvariantCulture) ?? "-",
                ImagePath = item.ImagePath ?? "-",
                ToolTip = item.Details.ValueKind == JsonValueKind.Object
                    ? item.Details.GetRawText()
                    : item.EventType,
            });
        }
    }

    private void ApplyProcessUnavailable()
    {
        ActiveProcesses = "-";
        SessionCount = "-";
        ElevatedProcesses = "-";
        ProcessEventCount = "-";
        ProcessSummaryText = "This engine version does not support process commands.";
        ProcessRows.Clear();
    }

    private void ApplyQuarantine(QuarantinePage page, QuarantinePolicy? policy = null)
    {
        var auto = policy?.AutoQuarantine == true ? "on" : "off";
        var confirm = policy?.RequireConfirmation != false ? "user confirmation required" : "confirmation disabled";
        var policyText = $"Policy: auto-quarantine {(policy?.AutoQuarantine == true ? "on" : "off")}, {(policy?.RequireConfirmation != false ? "user confirmation required" : "confirmation disabled") }.";
        QuarantineCount = page.Total.ToString("N0", CultureInfo.InvariantCulture);
        QuarantineSummaryText = page.Total == 0
            ? $"No quarantined files. {policyText}"
            : $"{page.Total} quarantine record(s) - showing newest {page.Items.Count}. {policyText}";

        QuarantineRows.Clear();
        foreach (var item in page.Items)
        {
            var restored = !string.IsNullOrWhiteSpace(item.RestoredAt);
            QuarantineRows.Add(new QuarantineRow
            {
                QuarantineId = item.QId,
                Time = FormatTimestamp(item.QuarantinedAt),
                FileName = System.IO.Path.GetFileName(item.OriginalPath),
                OriginalPath = item.OriginalPath,
                Reason = item.Reason,
                Status = restored ? "Restored" : "Quarantined",
                CanRestore = !restored,
            });
        }
        RebuildTimeline();
    }

    private void ApplyQuarantineUnavailable()
    {
        QuarantineCount = "-";
        QuarantineSummaryText = "This engine version does not support quarantine commands.";
        QuarantineRows.Clear();
    }

    public async Task<bool> QuarantinePathAsync(string path, string? reason = null)
    {
        if (_client is null || string.IsNullOrWhiteSpace(path)) return false;
        try
        {
            await _client.QuarantineFileAsync(new QuarantineFileRequest { Path = path, Reason = reason }).ConfigureAwait(true);
            await RefreshAsync().ConfigureAwait(true);
            return true;
        }
        catch (Exception ex) when (ex is EngineClientException or ArgumentException or InvalidOperationException or IOException or TimeoutException)
        {
            ErrorMessage = BuildErrorHint(ex);
            return false;
        }
    }

    public async Task<bool> RestoreQuarantineAsync(long quarantineId)
    {
        if (_client is null) return false;
        try
        {
            await _client.RestoreQuarantineAsync(new RestoreQuarantineRequest { QuarantineId = quarantineId }).ConfigureAwait(true);
            await RefreshAsync().ConfigureAwait(true);
            return true;
        }
        catch (Exception ex) when (ex is EngineClientException or ArgumentException or InvalidOperationException or IOException or TimeoutException)
        {
            ErrorMessage = BuildErrorHint(ex);
            return false;
        }
    }
    private void RebuildTimeline()
    {
        TimelineRows.Clear();
        var selectedPath = SelectedRisk?.Path;
        var selectedName = SelectedRisk?.FileName;
        if (string.IsNullOrWhiteSpace(selectedPath))
        {
            return;
        }

        TimelineRows.Add(new EventRow
        {
            Time = SelectedRisk?.Time ?? "",
            Severity = SelectedRisk?.Level ?? "info",
            Source = "risk",
            Summary = $"Risk assessment: {SelectedRisk?.Score} - {SelectedRisk?.Rationale}",
        });

        foreach (var q in QuarantineRows.Where(q => string.Equals(q.OriginalPath, selectedPath, StringComparison.OrdinalIgnoreCase)))
        {
            TimelineRows.Add(new EventRow
            {
                Time = q.Time,
                Severity = "high",
                Source = "quarantine",
                Summary = $"{q.Status}: {q.Reason} ({q.OriginalPath})",
            });
        }

        foreach (var p in ProcessRows.Where(p => !string.IsNullOrWhiteSpace(selectedName) &&
                     (p.ImagePath?.Contains(selectedName!, StringComparison.OrdinalIgnoreCase) == true)))
        {
            TimelineRows.Add(new EventRow
            {
                Time = p.Time,
                Severity = "medium",
                Source = "process",
                Summary = $"{p.EventType} PID={p.Pid} {p.ImagePath}",
            });
        }

        foreach (var e in Events.Take(10))
        {
            TimelineRows.Add(new EventRow
            {
                Time = e.Time,
                Severity = e.Severity,
                Source = e.Source,
                Summary = e.Summary,
            });
        }
    }

    private void ApplyDisconnected()
    {
        IsConnected = false;
        ConnectionText = "Not connected";
        StatusAccent = DisconnectedBrush;
        EngineVersion = "-";
        EngineMode = "-";
        UptimeText = "-";
        PipeName = _configuredPipeName;
        SchemaVersion = "-";
        EventCount = "-";
        DatabaseSize = "-";
        Events.Clear();
        EventsSummary = "Engine not connected.";
        ApplyRiskUnavailable();
        RiskSummaryText = "Engine not connected.";
        ApplyProcessUnavailable();
        ApplyQuarantineUnavailable();
        HighRiskWarning = "";
    }

    private void UpdateServiceState()
    {
        EngineServiceState state;
        try
        {
            state = _service.GetState();
        }
        catch (Exception)
        {
            state = EngineServiceState.Unknown;
        }

        ServiceState = state switch
        {
            EngineServiceState.NotInstalled => "not installed",
            EngineServiceState.Stopped => "stopped",
            EngineServiceState.StartPending => "starting",
            EngineServiceState.StopPending => "stopping",
            EngineServiceState.Running => "running",
            EngineServiceState.Paused => "paused",
            EngineServiceState.PausedPending => "pausing",
            EngineServiceState.ContinuePending => "resuming",
            _ => "unknown",
        };
    }

    private string BuildErrorHint(Exception ex)
    {
        if (ex is EngineConnectionException)
        {
            return $"Could not connect to engine ({_configuredPipeName}). Is the service running? " +
                   "To run in console mode: engine\\secretshadow-engine.exe --console";
        }

        if (ex is EngineRemoteException remote)
        {
            return $"Engine request rejected: {remote.Code} - {remote.RemoteMessage}";
        }

        return $"Unexpected error: {ex.Message}";
    }

    private static string FormatUptime(long seconds)
    {
        if (seconds < 0)
        {
            return "ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â";
        }

        var span = TimeSpan.FromSeconds(seconds);
        if (span.TotalHours >= 1)
        {
            return $"{(int)span.TotalHours} sa {span.Minutes} dk {span.Seconds} sn";
        }

        return span.TotalMinutes >= 1
            ? $"{span.Minutes} dk {span.Seconds} sn"
            : $"{span.Seconds} sn";
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        double value = bytes;
        string[] units = ["KB", "MB", "GB", "TB"];
        var unit = -1;
        do
        {
            value /= 1024;
            unit++;
        }
        while (value >= 1024 && unit < units.Length - 1);

        return string.Create(CultureInfo.InvariantCulture, $"{value:0.##} {units[unit]}");
    }

    private static string FormatTimestamp(string rfc3339)
    {
        return DateTimeOffset.TryParse(
            rfc3339,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out var parsed)
            ? parsed.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
            : rfc3339;
    }

    private static Brush Freeze(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}






