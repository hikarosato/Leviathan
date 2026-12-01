#nullable enable
namespace Leviathan.Scanner;

/// <summary>
/// Автоматичний пошук pak-файла для заданого exe-файла UE-гри.
/// Алгоритм:
///   1. Беремо теку exe-файла (напр. ...\Game\Binaries\Win64\)
///   2. Піднімаємось вгору до 5 рівнів, на кожному шукаємо теку Content\Paks\
///   3. У знайденій Paks-теці беремо *.pak файли (не global.*) у алфавітному порядку
///   4. Повертаємо перший або null, якщо не знайдено.
/// </summary>
public static class PakLocator
{
    /// <summary>
    /// Знайти перший pak-файл для заданого exe-файла.
    /// Повертає повний шлях до .pak або null.
    /// </summary>
    public static string? FindFirstPak(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return null;

        string? exeDir = Path.GetDirectoryName(exePath);
        if (string.IsNullOrEmpty(exeDir))
            return null;

        string current = exeDir;
        for (int i = 0; i < 5; i++)
        {
            string paksDir = Path.Combine(current, "Content", "Paks");
            if (Directory.Exists(paksDir))
            {
                var paks = Directory.GetFiles(paksDir, "*.pak")
                    .Where(f => !Path.GetFileName(f).StartsWith("global.", StringComparison.OrdinalIgnoreCase))
                    .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                return paks.FirstOrDefault();
            }

            string? parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || parent == current)
                break;
            current = parent;
        }
        return null;
    }

    /// <summary>
    /// Перелічити всі доступні pak-файли у Content\Paks для заданого exe.
    /// Корисно для UI-випадаючого списку, якщо користувач хоче вибрати інший pak.
    /// </summary>
    public static IReadOnlyList<string> FindAllPaks(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return [];

        string? exeDir = Path.GetDirectoryName(exePath);
        if (string.IsNullOrEmpty(exeDir))
            return [];

        string current = exeDir;
        for (int i = 0; i < 5; i++)
        {
            string paksDir = Path.Combine(current, "Content", "Paks");
            if (Directory.Exists(paksDir))
            {
                return [.. Directory.GetFiles(paksDir, "*.pak")
                    .Where(f => !Path.GetFileName(f).StartsWith("global.", StringComparison.OrdinalIgnoreCase))
                    .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)];
            }

            string? parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || parent == current)
                break;
            current = parent;
        }
        return [];
    }

    /// <summary>
    /// Повертає путь до теки Content\Paks для заданого exe, або null.
    /// </summary>
    public static string? FindPaksFolder(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return null;

        string? exeDir = Path.GetDirectoryName(exePath);
        if (string.IsNullOrEmpty(exeDir))
            return null;

        string current = exeDir;
        for (int i = 0; i < 5; i++)
        {
            string paksDir = Path.Combine(current, "Content", "Paks");
            if (Directory.Exists(paksDir))
                return paksDir;

            string? parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || parent == current)
                break;
            current = parent;
        }
        return null;
    }
}
