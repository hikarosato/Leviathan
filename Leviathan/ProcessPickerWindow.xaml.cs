using Leviathan.Scanner;
using System.Windows;
using System.Windows.Controls;

namespace Leviathan;

public partial class ProcessPickerWindow : Window
{
    private List<ProcessMemoryScanner.ProcessInfo> _allProcesses = [];
    private ProcessMemoryScanner.ProcessInfo? _selected;
    public ProcessMemoryScanner.ProcessInfo? SelectedProcess => _selected;

    public ProcessPickerWindow()
    {
        InitializeComponent();
    }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        RefreshProcessList();
    }

    private void RefreshButton_Click(object sender, RoutedEventArgs e)
    {
        RefreshProcessList();
    }

    private void RefreshProcessList()
    {
        StatusLabel.Text = "Завантаження списку процесів...";

        Task.Run(() => ProcessMemoryScanner.GetProcesses())
            .ContinueWith(t =>
            {
                Dispatcher.Invoke(() =>
                {
                    if (t.IsCompletedSuccessfully)
                    {
                        _allProcesses = t.Result;
                        ApplyFilter();
                        StatusLabel.Text = $"Процесів: {_allProcesses.Count}";
                    }
                    else
                    {
                        StatusLabel.Text = "Помилка: " + (t.Exception?.InnerException?.Message ?? "?");
                    }
                });
            });
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
        => ApplyFilter();

    private void ApplyFilter()
    {
        string filter = SearchBox.Text.Trim();

        var filtered = string.IsNullOrEmpty(filter)
            ? _allProcesses
            : [.. _allProcesses.Where(p =>
                p.Name.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                (p.MainWindowTitle?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false) ||
                p.Id.ToString().Contains(filter))];

        ProcessList.ItemsSource = filtered;
        ScanButton.IsEnabled = false;
    }

    private void ProcessList_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        _selected = ProcessList.SelectedItem as ProcessMemoryScanner.ProcessInfo;
        ScanButton.IsEnabled = _selected != null;
    }

    private void ProcessList_MouseDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (ProcessList.SelectedItem is ProcessMemoryScanner.ProcessInfo pi)
        {
            _selected = pi;
            DialogResult = true;
            Close();
        }
    }

    private void ScanButton_Click(object sender, RoutedEventArgs e)
    {
        if (ProcessList.SelectedItem is ProcessMemoryScanner.ProcessInfo pi)
        {
            _selected = pi;
            DialogResult = true;
            Close();
        }
    }
}
