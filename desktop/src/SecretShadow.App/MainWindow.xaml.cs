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

    private async void QuarantineRisk_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: string path } || string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        var confirm = System.Windows.MessageBox.Show(
            $"This file will be moved to quarantine (removed from its original location). Continue?\n\n{path}",
            "Quarantine Confirmation",
            System.Windows.MessageBoxButton.YesNo,
            System.Windows.MessageBoxImage.Warning);
        if (confirm != System.Windows.MessageBoxResult.Yes)
        {
            return;
        }

        var ok = await _viewModel.QuarantinePathAsync(path, "user_confirmed_risk");
        if (!ok && !string.IsNullOrWhiteSpace(_viewModel.ErrorMessage))
        {
            System.Windows.MessageBox.Show(_viewModel.ErrorMessage, "Quarantine Error", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
        }
    }

    private async void RestoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: long id })
        {
            return;
        }

        var confirm = System.Windows.MessageBox.Show(
            "This quarantined file will be restored to its original location. Continue?",
            "Restore Confirmation",
            System.Windows.MessageBoxButton.YesNo,
            System.Windows.MessageBoxImage.Question);
        if (confirm != System.Windows.MessageBoxResult.Yes)
        {
            return;
        }

        var ok = await _viewModel.RestoreQuarantineAsync(id);
        if (!ok && !string.IsNullOrWhiteSpace(_viewModel.ErrorMessage))
        {
            System.Windows.MessageBox.Show(_viewModel.ErrorMessage, "Restore Error", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        // Disposing only closes the pipe and joins the reader loop, so it is
        // safe to complete synchronously before the window finishes closing.
        _viewModel.DisposeAsync().AsTask().GetAwaiter().GetResult();
        base.OnClosed(e);
    }
}
