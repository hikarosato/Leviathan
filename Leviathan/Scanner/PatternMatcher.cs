#nullable enable
namespace Leviathan.Scanner;

/// <summary>
/// Універсальний matcher для byte-патернів з wildcard'ами.
/// </summary>
public sealed class PatternMatcher
{
    private readonly byte[] _values;
    private readonly bool[] _mask;
    public int Length { get; }

    private PatternMatcher(byte[] values, bool[] mask)
    {
        _values = values;
        _mask = mask;
        Length = values.Length;
    }

    public static PatternMatcher Compile(string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            throw new ArgumentException("Порожній патерн.", nameof(pattern));

        var tokens = pattern.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        var values = new byte[tokens.Length];
        var mask = new bool[tokens.Length];

        for (int i = 0; i < tokens.Length; i++)
        {
            string t = tokens[i];
            if (t == "?" || t == "??")
            {
                mask[i] = true;
                values[i] = 0;
            }
            else
            {
                mask[i] = false;
                if (!byte.TryParse(t, System.Globalization.NumberStyles.HexNumber,
                        System.Globalization.CultureInfo.InvariantCulture, out values[i]))
                    throw new FormatException($"Хибний hex-токен у патерні: '{t}'");
            }
        }
        return new PatternMatcher(values, mask);
    }

    public IEnumerable<long> FindAll(byte[] buffer, long start, long end)
    {
        if (end > buffer.Length) end = buffer.Length;
        if (start < 0) start = 0;
        long last = end - Length;
        if (last < start) yield break;

        for (long i = start; i <= last; i++)
        {
            if (MatchAt(buffer, i))
                yield return i;
        }
    }

    public bool MatchAt(byte[] buffer, long offset)
    {
        for (int j = 0; j < Length; j++)
        {
            if (_mask[j]) continue;
            if (buffer[offset + j] != _values[j]) return false;
        }
        return true;
    }
}
