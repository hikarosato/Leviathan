namespace Leviathan.Scanner;

// Автоматичний пошук pak-файла для заданого exe-файла UE-гри.
//   1. Беремо теку exe-файла (напр. ...\Game\Binaries\Win64\)
//   2. Піднімаємось вгору до 5 рівнів, на кожному шукаємо теку Content\Paks\
//   3. У знайденій Paks-теці беремо *.pak файли (не global.*) у алфавітному порядку
//   4. Повертаємо перший або null, якщо не знайдено.
public static class PakLocator
{
    public static string? FindPaksFolder(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return null;

        string? current = Path.GetDirectoryName(exePath);

        for (int i = 0; i < 5 && !string.IsNullOrEmpty(current); i++)
        {
            string paksDir = Path.Combine(current, "Content", "Paks");
            if (Directory.Exists(paksDir))
                return paksDir;

            current = Path.GetDirectoryName(current);
        }
        return null;
    }

    public static IReadOnlyList<string> FindAllPaks(string exePath)
    {
        var paksDir = FindPaksFolder(exePath);

        if (paksDir == null)
            return [];

        return [.. Directory.GetFiles(paksDir, "*.pak")
            .Where(f => !Path.GetFileName(f).StartsWith("global.", StringComparison.OrdinalIgnoreCase))
            .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)];
    }

    public static string? FindFirstPak(string exePath)
    {
        var paks = FindAllPaks(exePath);
        return paks.Count > 0 ? paks[0] : null;
    }
}
