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
            new ChangelogEntry("1.0.4", "21.12.2026",
            [
                "Додано пошук текстових AES ключів (32 друковані символи) в exe, дампах та пам’яті процесу: запускається, якщо патерни не дали підтвердженого ключа.",
            ]),
            new ChangelogEntry("1.0.3", "05.12.2026",
            [
                "Додано 4 патерни з AESDumpster: Legacy1b (stack-dword з movups у середині), Legacy4 (RCX-array forward), Legacy5 (RCX-array reversed), Modern7Movaps (movaps rip-relative — альтернатива movdqu для вирівняних даних MSVC).",
                "Додано SteamStub виявлення v1/v2/v3.x.",
                "Додано ELF-парсер для Linux-виконуваних файлів.",
                "Додано сканування ключа із XOR-обфускацією (NFL1) — шукаються DwordArray Function та XOR-маска.",
                "Виправлено зависання UI при скануванні дампів.",
                "Виправлено перевірку чи pak зашифровано.",
            ]),
            new ChangelogEntry("1.0.2", "02.12.2026",
            [
                "Додано векторизований сканер патернів (FastPatternScan): групування 8 патернів у 4 групи за спільним якорем, SIMD-перевірка Vector128/256/512 з автоматичним fallback на скаляр.",
                "Додано фільтр MEM_IMAGE у ProcessMemoryScanner: зчитуються лише завантажені PE-образи (~200–500 MiB замість 4–8 GiB committed).",
                "Додано byte-ентропію на 256-bin гістограмі замість hex-символів — більший динамічний діапазон (макс. ~5.0 замість 4.0), нові пороги Classify.",
                "Додано індикатор CPU-інструкцій SSE2, SSSE3, AVX2, AVX-512BW, BMI2, POPCNT.",
                "Додано AVX-512BW path для Arrow Lake/Zen 5 (64 байт/інстр.).",
                "Додано cross-region VA-resolution, розблоковує Modern7/8 у memory/dump-режимі (фікс бага, де .text і .rdata в різних MEMORY_BASIC_INFORMATION регіонах).",
                "Виправлено офсет MINIDUMP_MODULE: ModuleNameRva на offset 20 (а не 16, де лежить TimeDateStamp) — автопошук pak для .dmp тепер працює.",
            ]),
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
