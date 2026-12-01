namespace Leviathan.Scanner;

// Аналіз ентропії Шеннона по hex-символах (як в AESDumpster KeyDumpster.cpp).
public static class AesEntropyAnalyzer
{
    public const double MinValidationEntropy = 3.3;

    public static double CalcEntropy(string keyHex)
    {
        if (string.IsNullOrEmpty(keyHex)) return 0.0;
        var freq = new Dictionary<char, int>();
        foreach (char c in keyHex)
        {
            freq.TryGetValue(c, out int n);
            freq[c] = n + 1;
        }
        double len = keyHex.Length;
        double infoContent = 0.0;
        foreach (var pair in freq)
        {
            double p = pair.Value / len;
            infoContent += p * (Math.Log(p) / Math.Log(2));
        }
        return -infoContent;
    }

    public static double[] ComputeEntropies(IEnumerable<AesKeyCandidate> candidates)
        => [.. candidates.Select(c => CalcEntropy(c.KeyHex))];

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
        if (entropy >= 3.7) return EntropyTier.Green;
        if (entropy >= 3.5) return EntropyTier.Yellow;
        if (entropy >= 3.4) return EntropyTier.Red;
        if (entropy >= MinValidationEntropy) return EntropyTier.DarkRed;
        return EntropyTier.Gray;
    }
}

public enum EntropyTier
{
    Gray, DarkRed, Red, Yellow, Green
}
