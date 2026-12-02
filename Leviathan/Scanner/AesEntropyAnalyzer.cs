namespace Leviathan.Scanner;

// Аналіз ентропії Шеннона.
// CalcByteEntropy рахує частоти 256 можливих байтів у 32-байтному ключі.
// Макс. можлива ентропія = log2(32) ≈ 5.0 біт (32 distinct значень).
// Реальні AES-ключі: ~4.5–5.0. False positive типу 0AD7633F (4 байти × 8 разів): ~2.0.
// Чіткіша класифікація: Green/Yellow/Red/DarkRed межі розставлені в новому діапазоні.
public static class AesEntropyAnalyzer
{
    // Нові пороги (byte-ентропія, макс. ~5.0):
    //  4.60 — висока ентропія, майже напевно справжній ключ
    //  4.30 — середня, можливо справжній
    //  4.10 — низька, схоже false positive
    //  3.80 — дуже низька, майже напевно false positive
    //  <  3.80 — невизначено (біло-сірий)
    public const double MinValidationEntropy = 3.80;

    // Нова byte-ентропія по 256-bin гістограмі. Скалярна реалізація: 32 байти — замало для SIMD окупності.
    public static double CalcByteEntropy(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0) return 0.0;

        // stackalloc щоб уникнути heap-allocation на 256 ints (1 KB)
        Span<int> freq = stackalloc int[256];
        freq.Clear();

        foreach (byte b in bytes)
            freq[b]++;

        double len = bytes.Length;
        double infoContent = 0.0;

        for (int i = 0; i < 256; i++)
        {
            if (freq[i] == 0)
                continue;

            double p = freq[i] / len;
            infoContent += p * Math.Log2(p);
        }
        return -infoContent;
    }

    // Перевантаження для byte[]
    public static double CalcByteEntropy(byte[] bytes)
    {
        return bytes is null ? 0.0 : CalcByteEntropy((ReadOnlySpan<byte>)bytes);
    }

    public static double[] ComputeEntropies(IEnumerable<AesKeyCandidate> candidates)
        => [.. candidates.Select(c => CalcByteEntropy(c.KeyBytes))];

    public static (double MaxEntropy, IReadOnlyList<int> Indices) FindMaxElements(IReadOnlyList<double> values)
    {
        double currentMax = double.NegativeInfinity;
        var indices = new List<int>();

        for (int i = 0; i < values.Count; i++)
        {
            if (values[i] > currentMax)
            {
                currentMax = values[i];
                indices.Clear();
                indices.Add(i);
            }
            else if (values[i] == currentMax)
            {
                indices.Add(i);
            }
        }
        return (currentMax, indices);
    }

    public static EntropyTier Classify(double entropy)
    {
        if (entropy >= 4.60) return EntropyTier.Green;
        if (entropy >= 4.30) return EntropyTier.Yellow;
        if (entropy >= 4.10) return EntropyTier.Red;
        if (entropy >= MinValidationEntropy) return EntropyTier.DarkRed;
        return EntropyTier.Gray;
    }
}

public enum EntropyTier
{
    Gray, DarkRed, Red, Yellow, Green
}
