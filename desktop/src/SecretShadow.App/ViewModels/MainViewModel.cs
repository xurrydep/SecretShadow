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
    public string Score { get; init; } = "";
    public string Level { get; init; } = "";
    public string Rationale { get; init; } = "";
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
    private string _connectionText = "Bağlı değil";
    private Brush _statusAccent = DisconnectedBrush;
    private string _engineVersion = "—";
    private string _engineMode = "—";
    private string _uptimeText = "—";
    private string _pipeName;
    private string _schemaVersion = "—";
    private string _eventCount = "—";
    private string _databaseSize = "—";
    private string _serviceState = "Kontrol ediliyor…";
    private string _eventsSummary = "Henüz veri yok.";
    private string _riskAverage = "—";
    private string _riskMax = "—";
    private string _assessmentCount = "—";
    private string _caseCount = "—";
    private string _riskSummaryText = "Henüz risk verisi yok.";
    private string _activeProcesses = "—";
    private string _sessionCount = "—";
    private string _elevatedProcesses = "—";
    private string _processEventCount = "—";
    private string _processSummaryText = "Henüz süreç verisi yok.";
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
                    var risk = await _client.GetRiskSummaryAsync().ConfigureAwait(true);
                    var assessments = await _client
                        .ListRiskAssessmentsAsync(new RiskPageRequest { Limit = 15 })
                        .ConfigureAwait(true);
                    ApplyRisk(risk, assessments);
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

                IsConnected = true;
                ConnectionText = "Bağlı";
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
            await client.DisposeAsync().ConfigureAwait(false);
        }
    }

    private void ApplyStatus(EngineStatus status)
    {
        EngineVersion = status.EngineVersion;
        EngineMode = status.Mode switch
        {
            "console" => "Konsol (geliştirme)",
            "service" => "Windows servisi",
            _ => status.Mode,
        };
        UptimeText = FormatUptime(status.UptimeSecs);
        PipeName = status.Ipc.PipeName;
        SchemaVersion = status.Database.SchemaVersion == status.Database.LatestSchemaVersion
            ? $"v{status.Database.SchemaVersion}"
            : $"v{status.Database.SchemaVersion} (beklenen v{status.Database.LatestSchemaVersion})";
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
            ? "Henüz olay yok."
            : $"Toplam {page.Total} olay — en yeni {page.Items.Count} tanesi gösteriliyor.";
    }

    private void ApplyRisk(RiskSummary summary, RiskAssessmentPage page)
    {
        RiskAverage = $"{summary.AvgScore:0.#}/100";
        RiskMax = $"{summary.MaxScore}/100";
        AssessmentCount = summary.AssessmentCount.ToString("N0", CultureInfo.InvariantCulture);
        CaseCount = summary.CaseCount.ToString("N0", CultureInfo.InvariantCulture);
        RiskSummaryText = summary.AssessmentCount == 0
            ? "Henüz risk değerlendirmesi yok."
            : $"{summary.AssessmentCount} değerlendirme, {summary.CaseCount} korelasyon vakası, " +
              $"{summary.HighRiskCases} yüksek riskli vaka — en yeni {page.Items.Count} değerlendirme listeleniyor.";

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
                Score = $"{item.Score}/100",
                Level = item.Level,
                Rationale = item.Rationale,
                ToolTip = string.IsNullOrWhiteSpace(factors) ? item.Rationale : factors,
            });
        }
    }

    private void ApplyRiskUnavailable()
    {
        RiskAverage = "—";
        RiskMax = "—";
        AssessmentCount = "—";
        CaseCount = "—";
        RiskSummaryText = "Bu motor sürümü risk komutlarını desteklemiyor.";
        RiskRows.Clear();
    }

    private void ApplyProcess(ProcessSummary summary, ProcessEventPage page)
    {
        ActiveProcesses = summary.ActiveCount.ToString("N0", CultureInfo.InvariantCulture);
        SessionCount = summary.SessionCount.ToString("N0", CultureInfo.InvariantCulture);
        ElevatedProcesses = summary.ElevatedCount.ToString("N0", CultureInfo.InvariantCulture);
        ProcessEventCount = summary.EventCount.ToString("N0", CultureInfo.InvariantCulture);
        ProcessSummaryText = summary.EventCount == 0
            ? $"{summary.ActiveCount} aktif süreç izleniyor; henüz süreç olayı yok (kullanıcı modu yoklama)."
            : $"{summary.ProcessCount} kayıtlı süreç, {summary.EventCount} olay — en yeni {page.Items.Count} olay listeleniyor.";

        ProcessRows.Clear();
        foreach (var item in page.Items)
        {
            ProcessRows.Add(new ProcessEventRow
            {
                Time = FormatTimestamp(item.OccurredAt),
                EventType = item.EventType,
                Pid = item.Pid.ToString(CultureInfo.InvariantCulture),
                Session = item.SessionId?.ToString(CultureInfo.InvariantCulture) ?? "—",
                ImagePath = item.ImagePath ?? "—",
                ToolTip = item.Details.ValueKind == JsonValueKind.Object
                    ? item.Details.GetRawText()
                    : item.EventType,
            });
        }
    }

    private void ApplyProcessUnavailable()
    {
        ActiveProcesses = "—";
        SessionCount = "—";
        ElevatedProcesses = "—";
        ProcessEventCount = "—";
        ProcessSummaryText = "Bu motor sürümü süreç komutlarını desteklemiyor.";
        ProcessRows.Clear();
    }

    private void ApplyDisconnected()
    {
        IsConnected = false;
        ConnectionText = "Bağlı değil";
        StatusAccent = DisconnectedBrush;
        EngineVersion = "—";
        EngineMode = "—";
        UptimeText = "—";
        PipeName = _configuredPipeName;
        SchemaVersion = "—";
        EventCount = "—";
        DatabaseSize = "—";
        Events.Clear();
        EventsSummary = "Motor bağlı değil.";
        ApplyRiskUnavailable();
        RiskSummaryText = "Motor bağlı değil.";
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
            EngineServiceState.NotInstalled => "kurulu değil",
            EngineServiceState.Stopped => "durduruldu",
            EngineServiceState.StartPending => "başlatılıyor",
            EngineServiceState.StopPending => "durduruluyor",
            EngineServiceState.Running => "çalışıyor",
            EngineServiceState.Paused => "duraklatıldı",
            EngineServiceState.PausedPending => "duraklatılıyor",
            EngineServiceState.ContinuePending => "sürdürülüyor",
            _ => "bilinmiyor",
        };
    }

    private string BuildErrorHint(Exception ex)
    {
        if (ex is EngineConnectionException)
        {
            return $"Motor bağlantısı kurulamadı ({_configuredPipeName}). Servis çalışıyor mu? " +
                   "Geliştirme için: cargo run -p ss_service -- --console";
        }

        if (ex is EngineRemoteException remote)
        {
            return $"Motor isteği reddetti: {remote.Code} — {remote.RemoteMessage}";
        }

        return $"Beklenmeyen hata: {ex.Message}";
    }

    private static string FormatUptime(long seconds)
    {
        if (seconds < 0)
        {
            return "—";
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
