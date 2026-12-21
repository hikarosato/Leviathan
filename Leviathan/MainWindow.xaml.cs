using Leviathan.Scanner;
using Microsoft.Win32;
using System.Diagnostics;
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
        else if (!string.IsNullOrEmpty(c.VerificationNote) && c.VerificationNote != AesKeyValidator.NoPakNote)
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
    private AesKeyValidator? _validator;
    private CancellationTokenSource? _cts;
    private bool _isScanning;
    private List<AesCandidateRow> _allRows = [];
    private int? _pendingMemoryPid;
    private string? _pendingMemoryName;
    private string? _pendingDumpPath;

    public MainWindow()
    {
        InitializeComponent();
    }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        var exePath = App.InitialExePath;

        if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
            SetExe(exePath);

        UpdateCpuFeatureIndicators();
    }

    private void UpdateCpuFeatureIndicators()
    {
        var green = new SolidColorBrush(Color.FromRgb(0x4C, 0xAF, 0x50));
        green.Freeze();
        var red = new SolidColorBrush(Color.FromRgb(0xF4, 0x43, 0x36));
        red.Freeze();

        CpuFeatSse2.Background = CpuFeatures.HasSse2 ? green : red;
        CpuFeatSsse3.Background = CpuFeatures.HasSsse3 ? green : red;
        CpuFeatAvx2.Background = CpuFeatures.HasAvx2 ? green : red;
        CpuFeatAvx512Bw.Background = CpuFeatures.HasAvx512BW ? green : red;
        CpuFeatBmi2.Background = CpuFeatures.HasBmi2 ? green : red;
        CpuFeatPopcnt.Background = CpuFeatures.HasPopcnt ? green : red;

        Title = $"Leviathan 1.0.4 · {CpuFeatures.Summary}";
    }

    private void SetExe(string path)
    {
        _exePath = path;
        _pendingMemoryPid = null;
        _pendingMemoryName = null;
        _pendingDumpPath = null;
        SetPathBox(ExePathBox, path);
        BrowsePakButton.IsEnabled = true;
        AutoLocatePak(path);
        RescanButton.IsEnabled = true;
        StatusLabel.Text = "Натисни «Сканувати».";
    }

    private void SetPak(string path)
    {
        _pakPath = path;
        SetPathBox(PakPathBox, path);
        UpdatePakInfo(path);

        if (!string.IsNullOrEmpty(_exePath) || _pendingMemoryPid.HasValue)
            RescanButton.IsEnabled = true;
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
            SetPakStatus(validator.IsPakEncrypted ? "pak зашифрований" : "pak не зашифрований");
        }
        catch (Exception ex)
        {
            SetPakStatus("Помилка: " + ex.Message, "CommonErrorTextBrush");
        }
    }

    private async Task RunScanAndValidateAsync()
    {
        await CancelRunningScanAsync();

        if (string.IsNullOrEmpty(_exePath) || !File.Exists(_exePath))
        {
            StatusLabel.Text = "Спочатку оберіть exe-файл.";
            return;
        }

        var ct = BeginScan(lockSourceButtons: false);
        var sw = Stopwatch.StartNew();

        try
        {
            StatusLabel.Text = "Завантаження виконуваного файла у пам’ять...";

            // Виявлення типу файла (PE vs ELF) + SteamStub
            IBinarySource binarySource = await Task.Run(() => LoadBinarySource(_exePath!), ct);

            // SteamStub detection
            if (binarySource is AesPeFile peFile)
            {
                var stubResult = SteamStubDetector.Detect(peFile.RawBuffer, (int)peFile.EntryPoint, (int)peFile.ImageBase);

                if (stubResult.Version != SteamStubDetector.SteamStubVersion.None)
                {
                    var msg = $"{stubResult.Description}\n Ключі не знайдено, бо код .text зашифрований SteamStub.\n" +
                              $"Розпакуйте .exe через Steamless:\n{stubResult.UnpackerLink}\n\nПісля розпакування скануйте розпакований .exe.";
                    StatusLabel.Text = $"{stubResult.Description} — потрібне розпакування";
                    MessageBox.Show(this, msg, "Виявлено SteamStub", MessageBoxButton.OK, MessageBoxImage.Warning);
                    EndScan();
                    return;
                }
            }

            var scanner = new AesKeyScannerService(binarySource);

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
            await ValidateCandidatesAsync(candidates, ct);
            await SearchTextKeyAsync(candidates, (v, p) => TextKeyScanner.ScanFile(_exePath!, v, p, ct), ct);
            ShowResults(candidates, sw);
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
            sw.Stop();
            EndScan();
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

    private async Task CancelRunningScanAsync()
    {
        if (!_isScanning)
            return;

        _cts?.Cancel();
        while (_isScanning) await Task.Delay(20);
    }

    private CancellationToken BeginScan(bool lockSourceButtons)
    {
        _cts = new CancellationTokenSource();
        _isScanning = true;
        RescanButton.Content = "Скасувати";
        RescanButton.IsEnabled = true;
        ProcessButton.IsEnabled = !lockSourceButtons;
        DumpButton.IsEnabled = !lockSourceButtons;
        TimingLabel.Text = "";
        CandidatesList.ItemsSource = null;
        ShowAllCheckBox.IsEnabled = false;
        _allRows.Clear();
        ScanProgress.IsIndeterminate = true;
        ScanProgress.Value = 0;
        return _cts.Token;
    }

    private void EndScan()
    {
        _isScanning = false;
        RescanButton.Content = "Сканувати";
        RescanButton.IsEnabled = true;
        ProcessButton.IsEnabled = true;
        DumpButton.IsEnabled = true;
        ScanProgress.IsIndeterminate = false;
        ScanProgress.Value = 0;
    }

    private async Task ValidateCandidatesAsync(List<AesKeyCandidate> candidates, CancellationToken ct)
    {
        if (_validator is not { HasPakForValidation: true })
            return;

        var toValidate = candidates
            .Where(c => !c.IsKnownFalsePositive && c.Entropy >= AesEntropyAnalyzer.MinValidationEntropy)
            .ToList();

        if (toValidate.Count == 0)
            return;

        ScanProgress.IsIndeterminate = false;
        ScanProgress.Maximum = toValidate.Count;
        ScanProgress.Value = 0;

        var progress = new Progress<(int Checked, int Verified)>(p =>
        {
            ScanProgress.Value = p.Checked;
            StatusLabel.Text = $"Валідація... перевірено {p.Checked}/{toValidate.Count}, підтверджено {p.Verified}";
        });

        var iprogress = (IProgress<(int, int)>)progress;
        var validator = _validator;
        int verified = 0;
        int checkedCount = 0;

        await Task.Run(() =>
        {
            foreach (var c in toValidate)
            {
                ct.ThrowIfCancellationRequested();
                var res = validator.Validate(c);
                c.Verified = res.IsValid;
                c.VerificationNote = res.Note;

                if (res.IsValid)
                    Interlocked.Increment(ref verified);

                checkedCount++;

                if (checkedCount % 5 == 0 || checkedCount == toValidate.Count)
                    iprogress.Report((checkedCount, verified));
            }
        }, ct);
    }

    private async Task SearchTextKeyAsync(List<AesKeyCandidate> candidates, Func<AesKeyValidator, IProgress<double>, AesKeyCandidate?> search, CancellationToken ct)
    {
        if (_validator is not { HasPakForValidation: true, IsPakEncrypted: true } validator
            || candidates.Any(c => c.Verified))
            return;

        ScanProgress.IsIndeterminate = false;
        ScanProgress.Maximum = 1;
        ScanProgress.Value = 0;

        var progress = new Progress<double>(p =>
        {
            ScanProgress.Value = Math.Max(ScanProgress.Value, p);
            StatusLabel.Text = $"Пошук текстового ключа... {p:P0}";
        });

        var found = await Task.Run(() => search(validator, progress), ct);

        if (found == null)
            return;

        AesKeyScannerService.PostProcess([found]);
        candidates.RemoveAll(c => c.KeyHex == found.KeyHex);
        candidates.Add(found);
    }

    private void ShowResults(List<AesKeyCandidate> candidates, Stopwatch sw)
    {
        _allRows = [.. candidates
            .OrderByDescending(c => c.Verified)
            .ThenByDescending(c => c.Entropy)
            .Select(c => new AesCandidateRow(c))];

        ApplyFilterAndShow();
        sw.Stop();
        TimingLabel.Text = FormatElapsed(sw.Elapsed);
        int verifiedCount = _allRows.Count(r => r.VerifyTag == AesVerifyTag.Verified);

        StatusLabel.Text = verifiedCount > 0
            ? $"Готово. Підтверджених: {verifiedCount} ({candidates.Count} кандидатів)"
            : _validator != null
                ? $"Готово. Кандидатів: {candidates.Count}, жоден не підтверджено pak файлом"
                : $"Готово. Кандидатів: {candidates.Count} (без pak не перевірені)";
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

        else if (_pendingMemoryPid.HasValue)
            _ = RunMemoryScanAsync(_pendingMemoryPid.Value, _pendingMemoryName ?? "process");
        else if (!string.IsNullOrEmpty(_pendingDumpPath))
            _ = RunDumpScanAsync(_pendingDumpPath);
        else if (!string.IsNullOrEmpty(_exePath))
            _ = RunScanAndValidateAsync();
    }

    private void ProcessButton_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanning)
            return;

        var picker = new ProcessPickerWindow { Owner = this };

        if (picker.ShowDialog() != true || picker.SelectedProcess == null)
            return;

        var pid = picker.SelectedProcess.Id;
        var name = picker.SelectedProcess.Name;
        _pendingMemoryPid = pid;
        _pendingMemoryName = name;
        _pendingDumpPath = null;

        // Спробувати отримати шлях до .exe процесу через Process.MainModule.FileName. Працює з admin rights; без admin падає у catch — продовжуємо без auto-pak
        string? processExePath = null;
        try
        {
            using var p = Process.GetProcessById(pid);
            processExePath = p.MainModule?.FileName;
        }
        catch { }

        if (!string.IsNullOrEmpty(processExePath) && File.Exists(processExePath))
        {
            // Шлях .exe доступний — AutoLocatePak знайде pak автоматично
            _exePath = processExePath;
            ExePathBox.Text = ShortenPath(processExePath) + $"  [PID {pid}]";
            ExePathBox.ToolTip = processExePath;
            BrowsePakButton.IsEnabled = true;
            AutoLocatePak(processExePath);
            StatusLabel.Text = $"Процес: {name} (PID {pid}). Pak знайдено. Натисни «Сканувати».";
        }
        else
        {
            // Шлях .exe недоступний — показуємо процес, активуємо кнопки
            ExePathBox.Text = $"[процес] {name} (PID {pid})";
            ExePathBox.ToolTip = $"Memory scan процесу {name} (PID {pid}). Шлях .exe недоступний — вкажи pak через «...».";
            BrowsePakButton.IsEnabled = true;
            PakSelectorCombo.Items.Clear();
            PakSelectorCombo.IsEnabled = false;
            StatusLabel.Text = $"Шлях до .exe недоступний. Вкажи pak через «...» або натисни «Сканувати».";
        }

        RescanButton.IsEnabled = true;
    }

    private async Task RunMemoryScanAsync(int pid, string processName)
    {
        await CancelRunningScanAsync();
        // НЕ скидати _exePath/_validator/PakPathBox/PakSelectorCombo/BrowsePakButton — вони вже встановлені ProcessButton_Click через AutoLocatePak або вручну користувачем
        var ct = BeginScan(lockSourceButtons: true);
        var sw = Stopwatch.StartNew();

        try
        {
            StatusLabel.Text = $"Призупинення процесу {processName} (PID {pid}) і зчитування пам’яті...";

            var memProgress = new Progress<(long bytesRead, long totalBytes)>(p =>
            {
                if (p.totalBytes > 0)
                {
                    ScanProgress.IsIndeterminate = false;
                    ScanProgress.Maximum = p.totalBytes;
                    ScanProgress.Value = p.bytesRead;
                    StatusLabel.Text = $"Зчитування пам’яті... {p.bytesRead:N0}/{p.totalBytes:N0} Б";
                }
            });

            // SnapshotProcessAsync повертає UnifiedMemorySource (лише MEM_IMAGE регіони).
            // Multi-region FastPatternScan паралелить по (group × region × chunk) одразу. Modern7/8 cross-region RIP-relative працює через TryResolveVa.
            var source = await ProcessMemoryScanner.SnapshotProcessAsync(pid, memProgress, ct);
            ct.ThrowIfCancellationRequested();
            StatusLabel.Text = $"Пам’ять зчитана: {source.Regions.Count} регіонів MEM_IMAGE, {source.Size:N0} Б. Сканування патернів...";
            var scanner = new AesKeyScannerService(source);

            var scanProgress = new Progress<(string PatternName, int Found, long Position)>(p =>
            {
                StatusLabel.Text = $"Сканування пам’яті... {p.PatternName}: знайдено {p.Found} збігів";
            });

            var allCandidates = await scanner.ScanAsync(scanProgress, ct);
            AesKeyScannerService.PostProcess(allCandidates);
            allCandidates = AesKeyScannerService.Deduplicate(allCandidates);
            await ValidateCandidatesAsync(allCandidates, ct);
            await SearchTextKeyAsync(allCandidates, (v, p) => TextKeyScanner.ScanRegions(source.Regions, v, p, ct), ct);
            ShowResults(allCandidates, sw);
        }
        catch (OperationCanceledException)
        {
            StatusLabel.Text = "Скинування скасовано.";
        }
        catch (UnauthorizedAccessException ex)
        {
            StatusLabel.Text = "Потрібні права адміністратора";
            MessageBox.Show(this, ex.Message, "Доступ заборонено", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            StatusLabel.Text = "Помилка: " + ex.Message;
            MessageBox.Show(this, ex.Message, "Помилка сканування", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            sw.Stop();
            EndScan();
        }
    }

    private void DumpButton_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanning)
            return;

        var dlg = new OpenFileDialog
        {
            Title = "Обери .dmp файл (Диспетчер задач > Створити файл дампа)",
            Filter = "Dump файли (*.dmp)|*.dmp|Усі файли|*.*",
            CheckFileExists = true
        };

        if (!string.IsNullOrEmpty(_pendingDumpPath) && File.Exists(_pendingDumpPath))
            dlg.InitialDirectory = Path.GetDirectoryName(_pendingDumpPath);

        if (dlg.ShowDialog() == true)
            PrepareDumpScan(dlg.FileName);
    }

    private void PrepareDumpScan(string dumpPath)
    {
        _pendingDumpPath = dumpPath;
        _pendingMemoryPid = null;
        _pendingMemoryName = null;

        ExePathBox.Text = ShortenPath(dumpPath);
        ExePathBox.ToolTip = dumpPath;
        BrowsePakButton.IsEnabled = true;

        // Спробувати знайти шлях до .exe процесу з ModuleListStream дампа
        string? mainExePath = null;
        try
        {
            mainExePath = DumpFileReader.FindMainModulePath(dumpPath);
        }
        catch { }

        if (!string.IsNullOrEmpty(mainExePath) && File.Exists(mainExePath))
        {
            _exePath = mainExePath;
            ExePathBox.Text = ShortenPath(mainExePath) + "  [.dmp]";
            ExePathBox.ToolTip = $"Dump: {dumpPath}\nMain exe: {mainExePath}";
            AutoLocatePak(mainExePath);
            StatusLabel.Text = "Dump обрано. Pak знайдено автоматично. Натисни «Сканувати».";
        }
        else
        {
            _exePath = null;
            PakPathBox.Text = "";
            PakPathBox.ToolTip = null;
            PakSelectorCombo.Items.Clear();
            PakSelectorCombo.IsEnabled = false;
            PakVersionText.Text = "";
            PakEncryptedText.Text = "";
            StatusLabel.Text = "Dump обрано. Вкажи pak через «...» або натисни «Сканувати».";
        }

        RescanButton.IsEnabled = true;
    }

    private async Task RunDumpScanAsync(string dumpPath)
    {
        await CancelRunningScanAsync();
        var ct = BeginScan(lockSourceButtons: true);
        var sw = Stopwatch.StartNew();

        try
        {
            StatusLabel.Text = $"Читання дампа: {Path.GetFileName(dumpPath)}...";

            var dumpProgress = new Progress<(long bytesRead, long totalBytes)>(p =>
            {
                if (p.totalBytes > 0)
                {
                    ScanProgress.IsIndeterminate = false;
                    ScanProgress.Maximum = p.totalBytes;
                    ScanProgress.Value = p.bytesRead;
                    StatusLabel.Text = $"Читання дампа... {p.bytesRead:N0}/{p.totalBytes:N0} Б";
                }
            });

            var source = await DumpFileReader.ReadDumpUnifiedAsync(dumpPath, dumpProgress, ct);
            ct.ThrowIfCancellationRequested();
            StatusLabel.Text = $"Дамп зчитано: {source.Regions.Count} регіонів, {source.Size:N0} Б. Сканування патернів...";
            var scanner = new AesKeyScannerService(source);

            var scanProgress = new Progress<(string PatternName, int Found, long Position)>(p =>
            {
                StatusLabel.Text = $"Сканування дампа... {p.PatternName}: знайдено {p.Found} збігів";
            });

            var allCandidates = await scanner.ScanAsync(scanProgress, ct);
            AesKeyScannerService.PostProcess(allCandidates);
            allCandidates = AesKeyScannerService.Deduplicate(allCandidates);
            await ValidateCandidatesAsync(allCandidates, ct);
            await SearchTextKeyAsync(allCandidates, (v, p) => TextKeyScanner.ScanRegions(source.Regions, v, p, ct), ct);
            ShowResults(allCandidates, sw);
        }
        catch (OperationCanceledException)
        {
            StatusLabel.Text = "Сканування скасовано.";
        }
        catch (InvalidDataException ex)
        {
            StatusLabel.Text = "Не .dmp файл";
            MessageBox.Show(this, ex.Message, "Невірний формат", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            StatusLabel.Text = "Помилка: " + ex.Message;
            MessageBox.Show(this, ex.Message, "Помилка сканування", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            sw.Stop();
            EndScan();
        }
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

        if (File.Exists(first))
        {
            var ext = Path.GetExtension(first).ToLowerInvariant();

            if (ext == ".dmp")
                PrepareDumpScan(first);
            else if (ext == ".pak")
            {
                if (_exePath != null || _pendingDumpPath != null)
                    SetPak(first);
            }
            else
            {
                try
                {
                    using var fs = new FileStream(first, FileMode.Open, FileAccess.Read, FileShare.Read, 4);
                    var magic = new byte[4];
                    fs.ReadExactly(magic, 0, 4);

                    if (magic[0] == 0x4D && magic[1] == 0x5A) // MZ = Windows PE
                        SetExe(first);
                    else if (magic[0] == 0x7F && magic[1] == 0x45 && magic[2] == 0x4C && magic[3] == 0x46) // \x7FELF
                        SetExe(first);
                    else if (magic[0] == 0x4D && magic[1] == 0x44 && magic[2] == 0x4D && magic[3] == 0x50) // MDMP
                        PrepareDumpScan(first);
                    else
                        SetExe(first);
                }
                catch { }
            }
        }
    }

    private static IBinarySource LoadBinarySource(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException($"Файл не знайдено: {path}", path);

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4);
        var magic = new byte[4];
        int read = fs.Read(magic, 0, 4);
        fs.Close();

        if (read >= 4 && magic[0] == 0x7F && magic[1] == 0x45 && magic[2] == 0x4C && magic[3] == 0x46)
            return AesElfFile.Load(path);

        return AesPeFile.Load(path);
    }

}
