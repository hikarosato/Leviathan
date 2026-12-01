using System.Diagnostics;
using System.Reflection;
using System.Windows;

namespace Leviathan;

public partial class AboutWindow : Window
{
    private record ChangelogEntry(string Version, string Date, string[] Changes);

    public AboutWindow()
    {
        InitializeComponent();
        LoadInfo();
    }

    private void LoadInfo()
    {
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";
        TxtVersion.Text = $"Версія {version}";

        TxtLicense.Text = """
            MIT License

            Copyright (c) 2026 Hikaro
            Copyright (c) 2023-2025 GHFear (AESDumpster — original work)

            Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

            The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

            THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

            ────────────────────────────────────────────────────────────────
            Third-party dependencies:

            BouncyCastle.Cryptography
            Copyright (c) 2000-2024 Legion of the Bouncy Castle Inc.
            License: MIT (https://www.bouncycastle.org/csharp/licence.html)

            AESDumpster (original C++ project)
            Copyright (c) 2023-2025 GHFear / IllusorySoftware
            https://github.com/GHFear/AESDumpster
            """;

        LstChangelog.ItemsSource = new[]
        {
            new ChangelogEntry("1.0.1", "01.12.2026",
            [
                "Додано сканування пам’яті запущеного процесу.",
                "Додано підтримку сканування дампів пам’яті Windows (.dmp).",
            ]),
            new ChangelogEntry("1.0.0", "01.12.2026",
            [
                "8 патернів: 4 legacy (UE 4.19–5.3) + 4 modern (UE 5.4–5.8)",
                "RIP-відносна адресація для modern патернів з ключем у .rdata",
                "AES-256-ECB валідація через BouncyCastle (pak-індекс FString)",
            ])
        };
    }

    private void Hyperlink_RequestNavigate(object sender, System.Windows.Navigation.RequestNavigateEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch { }

        e.Handled = true;
    }
}
