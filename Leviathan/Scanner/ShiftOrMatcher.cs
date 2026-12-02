using System.Globalization;
using System.Runtime.CompilerServices;

namespace Leviathan.Scanner;

// Опціональний Shift-Or / Bitap matcher для патернів з wildcard-ами довжиною ≤ 64 байт.
// Використовується лише якщо AesKeyScannerService.UseShiftOr = true.
// На x64 використовує ulong (64-бітний стан); на 32-бітних платформах не підтримується (Compile повертає null).
//
// Перевага над «IndexOf(anchor) + Verify»: один прохід по буферу без окремої верифікації.
// Для патернів ≤ 64 байт з багатьма wildcard-ами може бути швидше.
// Для патернів довше 64 байт (напр. Modern6 = 73) — fallback на CompiledPattern.Verify.
//
// Алгоритм (Shift-And варіант):
//   B[c] = bit j встановлено, якщо pattern[j] == c АБО pattern[j] = '?'
//   R = bit j встановлено, якщо pattern[0..j] є суфіксом text[0..i]
//   Update: R = ((R << 1) | 1) & B[text[i]]
//   Match: (R & (1 << (m-1))) != 0 → збіг закінчується на i, починається на i-m+1
public sealed class ShiftOrMatcher
{
    private readonly int _length;
    private readonly ulong _matchBit;
    private readonly ulong[] _charMask;   // 256 масок по 64 біт

    private ShiftOrMatcher(int length, ulong matchBit, ulong[] charMask)
    {
        _length = length;
        _matchBit = matchBit;
        _charMask = charMask;
    }

    public int Length => _length;

    // Компілює патерн у ShiftOrMatcher. Повертає null, якщо:
    //   - патерн порожній
    //   - платформа не 64-бітна (ulong мусить бути 64 біт)
    //   - довжина патерна > 64
    //   - хибний hex-токен
    public static ShiftOrMatcher? Compile(string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            return null;

        if (IntPtr.Size < 8)
            return null;       // потрібен 64-бітний ulong

        var tokens = pattern.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);

        if (tokens.Length == 0 || tokens.Length > 64)
            return null;

        int m = tokens.Length;
        var charMask = new ulong[256];          // за замовчуванням 0 (нічого не матчиться)

        for (int j = 0; j < m; j++)
        {
            string t = tokens[j];

            if (t == "?" || t == "??")
            {
                // Wildcard: bit j встановлено для ВСІХ символів
                for (int c = 0; c < 256; c++)
                    charMask[c] |= (1UL << j);
            }
            else
            {
                if (!byte.TryParse(t, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte b))
                    return null;

                charMask[b] |= (1UL << j);
            }
        }

        ulong matchBit = 1UL << (m - 1);
        return new ShiftOrMatcher(m, matchBit, charMask);
    }

    // Послідовний пошук усіх збігів у [start, end). Для паралельного сканування розбийте діапазон на чанки з перекриттям m-1 байт по краях.
    public IEnumerable<long> FindAll(byte[] buffer, long start, long end)
    {
        if (end > buffer.LongLength) end = buffer.LongLength;
        if (start < 0) start = 0;
        if (end - start < _length) yield break;

        ulong R = 0;
        ulong matchBit = _matchBit;

        // Розігрів: обробляємо перші m-1 символів (збіг ще неможливий, але стан треба побудувати)
        long warmupEnd = start + _length - 1;

        for (long i = start; i < warmupEnd; i++)
        {
            byte c = buffer[i];
            R = ((R << 1) | 1UL) & _charMask[c];
        }

        // Основний цикл з перевіркою збігу
        for (long i = warmupEnd; i < end; i++)
        {
            byte c = buffer[i];
            R = ((R << 1) | 1UL) & _charMask[c];

            if ((R & matchBit) != 0)
                yield return i - _length + 1;
        }
    }

    // Швидка перевірка «чи є хоч один збіг» без видобування позицій.
    public bool ContainsAny(byte[] buffer, long start, long end)
    {
        if (end > buffer.LongLength)
            end = buffer.LongLength;

        if (start < 0)
            start = 0;

        if (end - start < _length)
            return false;

        ulong R = 0;
        ulong matchBit = _matchBit;
        long warmupEnd = start + _length - 1;

        for (long i = start; i < warmupEnd; i++)
        {
            byte c = buffer[i];
            R = ((R << 1) | 1UL) & _charMask[c];
        }

        for (long i = warmupEnd; i < end; i++)
        {
            byte c = buffer[i];
            R = ((R << 1) | 1UL) & _charMask[c];

            if ((R & matchBit) != 0)
                return true;
        }
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal bool VerifyAt(byte[] buffer, long offset)
    {
        // Перевірка збігу в заданій позиції: еквівалент CompiledPattern.Verify, але через Shift-And. Корисно для диференційного тестування.
        if (offset < 0 || offset + _length > buffer.LongLength)
            return false;

        ulong R = 0;

        for (int i = 0; i < _length; i++)
        {
            R = ((R << 1) | 1UL) & _charMask[buffer[offset + i]];

            if (i == _length - 1)
                return (R & _matchBit) != 0;
        }
        return false;
    }
}
