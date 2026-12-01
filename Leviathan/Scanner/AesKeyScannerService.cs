namespace Leviathan.Scanner;

// Головний сканер. Застосовує усі патерни до бінарника, зчитує кандидати, обчислює ентропію, відкидає відомі false positives.
// Підтримує async-сканування з IProgress для UI. Працює з будь-яким IBinarySource: AesPeFile (з диска) або AesMemorySnapshot (з пам’яті процесу).
public sealed class AesKeyScannerService(IBinarySource source, IReadOnlyList<AesPattern>? patterns = null)
{
    private readonly IBinarySource _source = source ?? throw new ArgumentNullException(nameof(source));
    private readonly IReadOnlyList<AesPattern> _patterns = patterns ?? AesPatterns.All;

    // Синхронне сканування. Повертає всіх кандидатів.
    public List<AesKeyCandidate> Scan(IProgress<(string PatternName, int Found, long Position)>? progress = null, CancellationToken ct = default)
    {
        var results = new List<AesKeyCandidate>();
        var buffer = _source.RawBuffer;

        foreach (var pat in _patterns)
        {
            ct.ThrowIfCancellationRequested();
            var matcher = PatternMatcher.Compile(pat.Pattern);
            int found = 0;

            foreach (var sec in _source.ScannableSections)
            {
                ct.ThrowIfCancellationRequested();
                long start = sec.PointerToRawData;
                long end = start + sec.SizeOfRawData;

                if (end > buffer.Length)
                    end = buffer.Length;

                foreach (var matchOff in matcher.FindAll(buffer, start, end))
                {
                    ct.ThrowIfCancellationRequested();
                    var cand = ExtractCandidate(pat, matchOff, sec);

                    if (cand != null)
                    {
                        results.Add(cand);
                        found++;
                        progress?.Report((pat.Name, found, matchOff));
                    }
                }
            }
        }
        return results;
    }

    public Task<List<AesKeyCandidate>> ScanAsync(IProgress<(string PatternName, int Found, long Position)>? progress = null, CancellationToken ct = default)
        => Task.Run(() => Scan(progress, ct), ct);

    private AesKeyCandidate? ExtractCandidate(AesPattern pat, long matchOff, AesPeSection section)
    {
        return pat.Type switch
        {
            PatternType.StackDword or PatternType.StackQword => ExtractStackKey(pat, matchOff, section),
            PatternType.RipRelativeLoad or PatternType.RipRelativeLea => ExtractRipRelativeKey(pat, matchOff, section),
            _ => null,
        };
    }

    private AesKeyCandidate? ExtractStackKey(AesPattern pat, long matchOff, AesPeSection section)
    {
        var buffer = _source.RawBuffer;
        if (pat.KeyOffsets.Length == 0) return null;
        int chunk = pat.KeyChunkSize;
        int totalNeeded = pat.KeyOffsets[^1] + chunk;
        if (matchOff + totalNeeded > buffer.Length) return null;

        var keyBytes = new byte[32];
        int written = 0;
        foreach (int off in pat.KeyOffsets)
        {
            if (written + chunk > 32) break;
            Array.Copy(buffer, matchOff + off, keyBytes, written, chunk);
            written += chunk;
        }
        if (written < 32) return null;

        return new AesKeyCandidate
        {
            KeyBytes = keyBytes,
            MatchOffset = matchOff,
            PatternName = pat.Name,
            VirtualAddress = _source.FileOffsetToVa(matchOff),
            FromRdataSection = !section.IsExecutable
        };
    }

    private AesKeyCandidate? ExtractRipRelativeKey(AesPattern pat, long matchOff, AesPeSection section)
    {
        var buffer = _source.RawBuffer;
        if (pat.RipDisplacementOffsets is null || pat.RipInstructionEndOffsets is null)
            return null;
        if (pat.RipDisplacementOffsets.Length != pat.RipInstructionEndOffsets.Length)
            return null;

        ulong matchVa = _source.FileOffsetToVa(matchOff);
        if (matchVa == 0) return null;

        var keyBytes = new byte[32];
        int written = 0;

        for (int i = 0; i < pat.RipDisplacementOffsets.Length; i++)
        {
            int dispOff = pat.RipDisplacementOffsets[i];
            int instrEnd = pat.RipInstructionEndOffsets[i];

            if (matchOff + dispOff + 4 > buffer.Length) return null;
            int disp32 = BitConverter.ToInt32(buffer, (int)(matchOff + dispOff));

            ulong targetVa = matchVa + (ulong)instrEnd + (ulong)(long)disp32;
            long targetFileOff = _source.VaToFileOffset(targetVa);
            if (targetFileOff < 0) return null;

            int readSize = pat.RipReadSize;
            if (written + readSize > 32) readSize = 32 - written;
            if (targetFileOff + readSize > buffer.Length) return null;

            Array.Copy(buffer, targetFileOff, keyBytes, written, readSize);
            written += readSize;
        }

        if (written < 32) return null;

        return new AesKeyCandidate
        {
            KeyBytes = keyBytes,
            MatchOffset = matchOff,
            PatternName = pat.Name,
            VirtualAddress = matchVa,
            FromRdataSection = true
        };
    }

    public static void PostProcess(List<AesKeyCandidate> candidates)
    {
        foreach (var c in candidates)
        {
            c.Entropy = AesEntropyAnalyzer.CalcEntropy(c.KeyHex);
            c.IsKnownFalsePositive = AesPatterns.KnownFalsePositives.Contains(c.KeyHex);
        }
    }

    public static List<AesKeyCandidate> Deduplicate(IEnumerable<AesKeyCandidate> candidates)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<AesKeyCandidate>();
        foreach (var c in candidates)
        {
            if (seen.Add(c.KeyHex))
                result.Add(c);
        }
        return result;
    }
}
