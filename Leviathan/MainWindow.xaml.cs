using Leviathan.Scanner;
using Microsoft.Win32;
using System.Windows;
using System.Windows.Media;

namespace Leviathan;

public enum AesVerifyTag
{
    NotChecked,
    Verified,
    KnownFalsePositive,
    Miss
}

public sealed class AesCandidateRow
{
    public string KeyHex { get; }
    public double Entropy { get; }
    public EntropyTier EntropyTier { get; }
    public string PatternName { get; }
    public long MatchOffset { get; }
    public AesVerifyTag VerifyTag { get; }
    public string VerificationNote { get; }

    public AesCandidateRow(AesKeyCandidate c)
    {
        KeyHex = c.KeyHex;
        Entropy = c.Entropy;
        EntropyTier = AesEntropyAnalyzer.Classify(c.Entropy);
        PatternName = c.PatternName;
        MatchOffset = c.MatchOffset;
        VerificationNote = c.VerificationNote;

        if (c.Verified)
            VerifyTag = AesVerifyTag.Verified;
        else if (c.IsKnownFalsePositive)
            VerifyTag = AesVerifyTag.KnownFalsePositive;
        else if (!string.IsNullOrEmpty(c.VerificationNote) && c.VerificationNote != "Pak не надано для валідації.")
            VerifyTag = AesVerifyTag.Miss;
        else
            VerifyTag = AesVerifyTag.NotChecked;
    }
}

public sealed class PakComboItem
{
    public string Path { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public override string ToString() => DisplayName;
}

public partial class MainWindow : Window
{
    private string? _exePath;
    private string? _pakPath;
    private AesPeFile? _pe;
    private AesKeyValidator? _validator;
    private CancellationTokenSource? _cts;
    private bool _isScanning;
    private List<AesCandidateRow> _allRows = [];

    public MainWindow()
    {
        InitializeComponent();
    }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        var exePath = App.InitialExePath;

        if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
            SetExe(exePath);
    }

    private void SetExe(string path)
    {
        _exePath = path;
        SetPathBox(ExePathBox, path);
        BrowsePakButton.IsEnabled = true;
        AutoLocatePak(path);
        _ = RunScanAndValidateAsync();
    }

    private void SetPak(string path)
    {
        _pakPath = path;
        SetPathBox(PakPathBox, path);
        UpdatePakInfo(path);
        _ = RunScanAndValidateAsync();
    }

    private void MenuAbout_Click(object sender, RoutedEventArgs e)
    {
        var about = new AboutWindow { Owner = this };
        about.ShowDialog();
    }

    private void BrowseExe_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Обери exe файл гри на Unreal Engine",
            Filter = "Виконувані файли (*.exe)|*.exe|Усі файли|*.*",
            CheckFileExists = true
        };

        if (!string.IsNullOrEmpty(_exePath) && File.Exists(_exePath))
            dlg.InitialDirectory = Path.GetDirectoryName(_exePath);

        if (dlg.ShowDialog() == true)
            SetExe(dlg.FileName);
    }

    private void BrowsePak_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Обери pak для валідації",
            Filter = "Pak файли (*.pak)|*.pak|Усі файли|*.*",
            CheckFileExists = true
        };

        string? initialDir = null;

        if (!string.IsNullOrEmpty(_pakPath) && File.Exists(_pakPath))
            initialDir = Path.GetDirectoryName(_pakPath);
        else if (!string.IsNullOrEmpty(_exePath))
        {
            var paksFolder = PakLocator.FindPaksFolder(_exePath);

            if (!string.IsNullOrEmpty(paksFolder))
                initialDir = paksFolder;
        }
        if (initialDir != null)
            dlg.InitialDirectory = initialDir;

        if (dlg.ShowDialog() == true)
            SetPak(dlg.FileName);
    }

    private void PakSelector_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (PakSelectorCombo.SelectedItem is not PakComboItem item)
            return;

        if (string.IsNullOrEmpty(item.Path) || !File.Exists(item.Path))
            return;

        if (item.Path == _pakPath)
            return;

        SetPak(item.Path);
    }

    private void AutoLocatePak(string exePath)
    {
        var allPaks = PakLocator.FindAllPaks(exePath);
        PakSelectorCombo.Items.Clear();
        PakSelectorCombo.Items.Add(new PakComboItem { Path = "", DisplayName = "(не обрано)" });

        foreach (var p in allPaks)
            PakSelectorCombo.Items.Add(new PakComboItem { Path = p, DisplayName = Path.GetFileName(p) });

        PakSelectorCombo.IsEnabled = PakSelectorCombo.Items.Count > 1;
        var firstPak = PakLocator.FindFirstPak(exePath);

        if (firstPak != null)
        {
            _pakPath = firstPak;
            SetPathBox(PakPathBox, firstPak);
            UpdatePakInfo(firstPak);

            for (int i = 0; i < PakSelectorCombo.Items.Count; i++)
            {
                if (PakSelectorCombo.Items[i] is PakComboItem item && item.Path == firstPak)
                {
                    PakSelectorCombo.SelectedIndex = i;
                    break;
                }
            }
        }
        else
        {
            _pakPath = null;
            SetPathBox(PakPathBox, null);
            PakSelectorCombo.SelectedIndex = 0;
            UpdatePakInfo(null);
            StatusLabel.Text = "Pak не знайдено. Вкажи вручну через «...».";
        }
    }

    private static string ShortenPath(string? path, int maxFolders = 4)
    {
        if (string.IsNullOrEmpty(path)) return "";
        var parts = path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length - 1 <= maxFolders) return path;
        return "…\\" + string.Join('\\', parts[^(maxFolders + 1)..]);
    }

    private static void SetPathBox(System.Windows.Controls.TextBox box, string? path)
    {
        box.Text = ShortenPath(path);
        box.ToolTip = string.IsNullOrEmpty(path) ? null : path;
    }

    private static string FormatElapsed(TimeSpan t)
    {
        string sec = $"{t.Seconds},{t.Milliseconds:000} с";

        if (t.TotalHours >= 1)
            return $"{(int)t.TotalHours} год {t.Minutes:00} хв {sec}";

        if (t.TotalMinutes >= 1)
            return $"{t.Minutes} хв {sec}";

        return sec;
    }

    private void SetPakStatus(string text, string brushKey = "TextForegroundBrush")
    {
        PakEncryptedText.Text = text;
        PakEncryptedText.Foreground = (Brush)FindResource(brushKey);
    }

    private void UpdatePakInfo(string? pakPath)
    {
        _validator = null;
        PakVersionText.Text = "";
        SetPakStatus("");

        if (string.IsNullOrEmpty(pakPath) || !File.Exists(pakPath))
            return;

        try
        {
            var validator = new AesKeyValidator(pakPath);

            if (!validator.Info.IsValid)
            {
                SetPakStatus("Схоже на pak", "CommonErrorTextBrush");
                return;
            }

            _validator = validator;
            PakVersionText.Text = $"Версія: {validator.Info.Version}";
            SetPakStatus(validator.Info.IsEncrypted ? "pak зашифрований" : "pak не зашифрований");
        }
        catch (Exception ex)
        {
            SetPakStatus("Помилка: " + ex.Message, "CommonErrorTextBrush");
        }
    }

    private async Task RunScanAndValidateAsync()
    {
        if (_isScanning)
        {
            _cts?.Cancel();
            while (_isScanning) await Task.Delay(20);
        }

        if (string.IsNullOrEmpty(_exePath) || !File.Exists(_exePath))
        {
            StatusLabel.Text = "Спочатку оберіть exe-файл.";
            return;
        }

        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _isScanning = true;
        RescanButton.Content = "Скасувати";
        RescanButton.IsEnabled = true;
        TimingLabel.Text = "";
        CandidatesList.ItemsSource = null;
        ShowAllCheckBox.IsEnabled = false;
        _allRows.Clear();
        ScanProgress.IsIndeterminate = true;
        ScanProgress.Value = 0;
        var sw = System.Diagnostics.Stopwatch.StartNew();

        try
        {
            StatusLabel.Text = "Завантаження PE-файла у пам’ять...";
            _pe = await Task.Run(() => AesPeFile.Load(_exePath!), ct);
            var scanner = new AesKeyScannerService(_pe);

            var progress = new Progress<(string PatternName, int Found, long Position)>(p =>
            {
                StatusLabel.Text = $"Сканування... {p.PatternName}: знайдено {p.Found} збігів";
            });

            StatusLabel.Text = "Сканування патернів...";
            var candidates = await scanner.ScanAsync(progress, ct);
            ct.ThrowIfCancellationRequested();
            AesKeyScannerService.PostProcess(candidates);
            candidates = AesKeyScannerService.Deduplicate(candidates);
            StatusLabel.Text = $"Сканування завершено. Унікальних ключів: {candidates.Count}. Валідація...";
            var toValidate = candidates.Where(c => !c.IsKnownFalsePositive && c.Entropy >= 3.3).ToList();

            if (_validator != null && _validator.HasPakForValidation && toValidate.Count > 0)
            {
                ScanProgress.IsIndeterminate = false;
                ScanProgress.Maximum = toValidate.Count;
                ScanProgress.Value = 0;
                int verified = 0;
                int checkedCount = 0;

                foreach (var c in toValidate)
                {
                    ct.ThrowIfCancellationRequested();
                    var res = _validator.Validate(c);
                    c.Verified = res.IsValid;
                    c.VerificationNote = res.Note;

                    if (res.IsValid)
                        verified++;

                    checkedCount++;
                    ScanProgress.Value = checkedCount;
                    StatusLabel.Text = $"Валідація... перевірено {checkedCount}/{toValidate.Count}, підтверджено {verified}";
                }
            }

            _allRows = [.. candidates
                .OrderByDescending(c => c.Verified)
                .ThenByDescending(c => c.Entropy)
                .Select(c => new AesCandidateRow(c))];

            ApplyFilterAndShow();
            sw.Stop();
            TimingLabel.Text = FormatElapsed(sw.Elapsed);
            int verifiedCount = _allRows.Count(r => r.VerifyTag == AesVerifyTag.Verified);

            StatusLabel.Text = verifiedCount > 0
                ? $"Готово. Підтверджених ключів: {verifiedCount} ({candidates.Count} кандидатів)"
                : _validator != null
                    ? $"Готово. Кандидатів: {candidates.Count}, жоден не підтверджено pak файлом"
                    : $"Готово. Кандидатів: {candidates.Count} (без pak ключі не перевірити)";
        }
        catch (OperationCanceledException)
        {
            StatusLabel.Text = "Скасовано.";
        }
        catch (Exception ex)
        {
            StatusLabel.Text = "Помилка: " + ex.Message;
            MessageBox.Show(this, ex.Message, "Помилка сканування", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _isScanning = false;
            RescanButton.Content = "Сканувати";
            RescanButton.IsEnabled = true;
            ScanProgress.IsIndeterminate = false;
            ScanProgress.Value = 0;
        }
    }

    private void ApplyFilterAndShow()
    {
        int verifiedCount = _allRows.Count(r => r.VerifyTag == AesVerifyTag.Verified);
        bool hasVerified = verifiedCount > 0;
        bool showAll = ShowAllCheckBox.IsChecked == true;
        ShowAllCheckBox.IsEnabled = hasVerified && _allRows.Count > verifiedCount;

        CandidatesList.ItemsSource = hasVerified && !showAll
            ? [.. _allRows.Where(r => r.VerifyTag == AesVerifyTag.Verified)]
            : _allRows.ToList();
    }

    private void ShowAllCheckBox_Changed(object sender, RoutedEventArgs e) => ApplyFilterAndShow();

    private async void CopyKey_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { DataContext: AesCandidateRow row } button)
            return;

        try
        {
            Clipboard.SetText("0x" + row.KeyHex);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Не вдалося скопіювати: " + ex.Message, "Помилка", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        button.Content = "Скопійовано";
        await Task.Delay(1500);
        button.Content = "Копіювати";
    }

    private void RescanButton_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanning)
        {
            _cts?.Cancel();
            StatusLabel.Text = "Скасування...";
            RescanButton.IsEnabled = false;
        }
        else
            _ = RunScanAndValidateAsync();
    }

    private void Window_DragEnter(object sender, DragEventArgs e)
        => e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;

    private void Window_Drop(object sender, DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(DataFormats.FileDrop))
            return;

        var files = (string[])e.Data.GetData(DataFormats.FileDrop);

        if (files == null || files.Length == 0)
            return;

        var first = files[0];

        if (first.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(first))
            SetExe(first);
        else if (first.EndsWith(".pak", StringComparison.OrdinalIgnoreCase) && File.Exists(first) && _exePath != null)
            SetPak(first);
    }
}
