using System.Windows;
using SecretShadow.App.ViewModels;

namespace SecretShadow.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;

    public MainWindow()
    {
        InitializeComponent();
        var pipeOverride = Environment.GetEnvironmentVariable("SECRETSHADOW_PIPE");
        _viewModel = new MainViewModel(pipeOverride);
        DataContext = _viewModel;
        Loaded += async (_, _) => await _viewModel.RefreshAsync();
    }

    private async void RefreshButton_Click(object sender, RoutedEventArgs e)
    {
        await _viewModel.RefreshAsync();
    }

    protected override void OnClosed(EventArgs e)
    {
        // Disposing only closes the pipe and joins the reader loop, so it is
        // safe to complete synchronously before the window finishes closing.
        _viewModel.DisposeAsync().AsTask().GetAwaiter().GetResult();
        base.OnClosed(e);
    }
}
