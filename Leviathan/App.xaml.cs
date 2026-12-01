#nullable enable
using System.Windows;
using System.Windows.Media;

namespace Leviathan;

public partial class App : Application
{
    public static string? InitialExePath { get; set; }

    private void Application_Startup(object sender, StartupEventArgs e)
    {
        DispatcherUnhandledException += (s, ex) =>
        {
            MessageBox.Show($"{ex.Exception.GetType().Name}: {ex.Exception.Message}\n\n{ex.Exception.StackTrace}", "Crash");
            ex.Handled = true;
            Shutdown();
        };

        ApplyTheme();

        if (e.Args.Length > 0)
        {
            var firstArg = e.Args[0];
            if (File.Exists(firstArg) && firstArg.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                InitialExePath = firstArg;
        }

        new MainWindow().Show();
    }

    public static void ApplyTheme()
    {
        var r = Current.Resources;

        static SolidColorBrush B(string hex) => new((Color)ColorConverter.ConvertFromString(hex));

        r["WindowBackgroundBrush"] = B("#f6f8fa");
        r["TextForegroundBrush"] = B("#000000");
        r["BorderBrush"] = B("#C2C3C9");
        r["DataGridBackgroundBrush"] = B("#FFFFFF");
        r["DataGridSelectionBrush"] = B("#3399FF");
        r["DataGridSelectionForegroundBrush"] = B("#FFFFFF");
        r["NewRowBg"] = B("#4C98FB98");
        r["ModifiedCellBackgroundBrush"] = B("#8894C9FF");
        r["UnsavedCellBackgroundBrush"] = B("#80FFB74D");
        r["MenuBackgroundBrush"] = B("#f6f8fa");
        r["MenuForegroundBrush"] = B("#000000");
        r["MenuDisabledItemForegroundBrush"] = B("#FF888888");
        r["TextBoxBackgroundBrush"] = B("#FFFFFF");
        r["TextBoxForegroundBrush"] = B("#000000");
        r["ButtonBackgroundBrush"] = B("#E9ECEF");
        r["ButtonForegroundBrush"] = B("#000000");
        r["ButtonHoverBrush"] = B("#DEE2E6");
        r["ButtonPressedBrush"] = B("#E9ECEF");
        r["ScrollBarBackgroundBrush"] = B("#F0F0F0");
        r["ScrollBarThumbBrush"] = B("#CDCDCD");
        r["ScrollBarThumbHoverBrush"] = B("#B4B4B4");
        r["ScrollBarThumbPressedBrush"] = B("#A0A0A0");
        r["ScrollBarLineButtonHoverBrush"] = B("#E6E6E6");
        r["ScrollBarLineButtonPressedBrush"] = B("#B4B4B4");
        r["ListBoxSearchResultSelection"] = B("#dcecf6");
        r["ListBoxSearchResultNotSelecting"] = B("#e5e5e5");
        r["TranslationMemoryIconForegroundBrush"] = B("#008000");   // «Підтверджено»
        r["CommonErrorTextBrush"] = B("#DD6B20");                   // «Не підійшов»

        r[SystemColors.WindowBrushKey] = B("#f6f8fa");
        r[SystemColors.ControlBrushKey] = B("#FFFFFF");
        r[SystemColors.ControlTextBrushKey] = B("#000000");
        r[SystemColors.WindowTextBrushKey] = B("#000000");
        r[SystemColors.HighlightBrushKey] = B("#3399FF");
        r[SystemColors.HighlightTextBrushKey] = B("#FFFFFF");
        r[SystemColors.InactiveSelectionHighlightBrushKey] = B("#FFFFFF");
        r[SystemColors.InactiveSelectionHighlightTextBrushKey] = B("#000000");
    }
}
