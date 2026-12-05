namespace Leviathan.Scanner;

// Головний сканер. Застосовує усі патерни до бінарника, зчитує кандидати, обчислює ентропію, відкидає відомі false positives.
// Працює з будь-яким IBinarySource:
//   - AesPeFile (з диска, один буфер): single-buffer path
//   - AesMemorySnapshot (один регіон): single-buffer path
//   - UnifiedMemorySource (кілька регіонів: live process memory або .dmp): multi-region path з cross-region VA-resolution для RIP-відносних патернів.
public sealed class AesKeyScannerService(IBinarySource source, IReadOnlyList<AesPattern>? patterns = null)
{
    private readonly IBinarySource _source = source ?? throw new ArgumentNullException(nameof(source));
    private readonly IReadOnlyList<AesPattern> _patterns = patterns ?? AesPatterns.All;

    public int ChunkSize { get; init; } = FastPatternScan.DefaultChunkSize;
    public bool UseParallel { get; init; } = true;
    public AnchorPolicy Policy { get; init; } = AnchorPolicy.FirstRun;

    public bool UseShiftOr { get; init; } = false;

    public List<AesKeyCandidate> Scan(IProgress<(string PatternName, int Found, long Position)>? progress = null, CancellationToken ct = default)
    {
        var results = new List<AesKeyCandidate>();

        if (_source is IRegionedSource regioned)
        {
            // Multi-region path: UnifiedMemorySource (live process memory або .dmp)
            var regions = BuildScanRegions(regioned);
            var matches = FastPatternScan.FindAll(regions, _patterns, ChunkSize, UseParallel, Policy, ct);
            var foundPerPattern = new int[_patterns.Count];

            foreach (var m in matches)
            {
                ct.ThrowIfCancellationRequested();
                var pat = _patterns[m.PatternIndex];
                var region = regions[m.SectionIndex];
                var cand = ExtractCandidateRegion(pat, m.Offset, region, regioned);

                if (cand != null)
                {
                    results.Add(cand);
                    foundPerPattern[m.PatternIndex]++;
                    progress?.Report((pat.Name, foundPerPattern[m.PatternIndex], m.Offset));
                }
            }
        }
        else
        {
            // Single-buffer path: AesPeFile або AesMemorySnapshot
            var sections = _source.ScannableSections.ToList();
            var matches = FastPatternScan.FindAll(_source.RawBuffer, sections, _patterns, ChunkSize, UseParallel, Policy, ct);
            var foundPerPattern = new int[_patterns.Count];

            foreach (var m in matches)
            {
                ct.ThrowIfCancellationRequested();
                var pat = _patterns[m.PatternIndex];
                var cand = ExtractCandidate(pat, m.Offset, sections[m.SectionIndex]);

                if (cand != null)
                {
                    results.Add(cand);
                    foundPerPattern[m.PatternIndex]++;
                    progress?.Report((pat.Name, foundPerPattern[m.PatternIndex], m.Offset));
                }
            }
        }

        try
        {
            var existingKeys = new HashSet<string>(results.Select(c => c.KeyHex), StringComparer.OrdinalIgnoreCase);
            var xorCandidates = Nfl1KeyExtractor.Extract(_source, existingKeys, ct);

            foreach (var xc in xorCandidates)
            {
                results.Add(new AesKeyCandidate
                {
                    KeyBytes = xc.KeyBytes,
                    MatchOffset = xc.MatchOffset,
                    PatternName = xc.PatternName,
                    VirtualAddress = xc.VirtualAddress,
                    FromRdataSection = true
                });
            }
        }
        catch { }

        return results;
    }

    public Task<List<AesKeyCandidate>> ScanAsync(IProgress<(string PatternName, int Found, long Position)>? progress = null, CancellationToken ct = default)
        => Task.Run(() => Scan(progress, ct), ct);

    // Будує ScanRegion[] для IRegionedSource. Кожен регіон — окремий буфер з власною базовою адресою.
    private static ScanRegion[] BuildScanRegions(IRegionedSource source)
    {
        var regions = new ScanRegion[source.Regions.Count];

        for (int i = 0; i < source.Regions.Count; i++)
        {
            var r = source.Regions[i];

            var section = new AesPeSection
            {
                Name = $"region_{i}",
                VirtualSize = (uint)r.Buffer.Length,
                VirtualAddress = (uint)(r.BaseAddress & 0xFFFFFFFF),
                SizeOfRawData = (uint)r.Buffer.Length,
                PointerToRawData = 0,
                Characteristics = r.Characteristics
            };

            regions[i] = new ScanRegion(r.Buffer, r.BaseAddress, section);
        }

        return regions;
    }

    // Single-buffer extraction
    private AesKeyCandidate? ExtractCandidate(AesPattern pat, long matchOff, AesPeSection section)
    {
        return pat.Type switch
        {
            PatternType.StackDword or PatternType.StackQword => ExtractStackKey(pat, matchOff, section),
            PatternType.RipRelativeLoad or PatternType.RipRelativeLea => ExtractRipRelativeKey(pat, matchOff, section),
            _ => null,
        };
    }

    // Multi-region extraction: використовує cross-region TryResolveVa для RIP-патернів.
    private static AesKeyCandidate? ExtractCandidateRegion(AesPattern pat, long matchOff, ScanRegion region, IRegionedSource source)
    {
        return pat.Type switch
        {
            PatternType.StackDword or PatternType.StackQword => ExtractStackKeyRegion(pat, matchOff, region),
            PatternType.RipRelativeLoad or PatternType.RipRelativeLea => ExtractRipRelativeKeyRegion(pat, matchOff, region, source),
            _ => null,
        };
    }

    private AesKeyCandidate? ExtractStackKey(AesPattern pat, long matchOff, AesPeSection section)
    {
        var buffer = _source.RawBuffer;

        if (pat.KeyOffsets.Length == 0)
            return null;

        int chunk = pat.KeyChunkSize;
        int totalNeeded = pat.KeyOffsets[^1] + chunk;

        if (matchOff + totalNeeded > buffer.Length)
            return null;

        var keyBytes = new byte[32];
        int written = 0;

        foreach (int off in pat.KeyOffsets)
        {
            if (written + chunk > 32)
                break;

            Array.Copy(buffer, matchOff + off, keyBytes, written, chunk);
            written += chunk;
        }

        if (written < 32)
            return null;

        return new AesKeyCandidate
        {
            KeyBytes = keyBytes,
            MatchOffset = matchOff,
            PatternName = pat.Name,
            VirtualAddress = _source.FileOffsetToVa(matchOff),
            FromRdataSection = !section.IsExecutable
        };
    }

    // Multi-region StackKey: ключ у тому самому буфері, що й патерн.
    private static AesKeyCandidate? ExtractStackKeyRegion(AesPattern pat, long matchOff, ScanRegion region)
    {
        var buffer = region.Buffer;

        if (pat.KeyOffsets.Length == 0)
            return null;

        int chunk = pat.KeyChunkSize;
        int totalNeeded = pat.KeyOffsets[^1] + chunk;

        if (matchOff + totalNeeded > buffer.LongLength)
            return null;

        var keyBytes = new byte[32];
        int written = 0;

        foreach (int off in pat.KeyOffsets)
        {
            if (written + chunk > 32)
                break;

            Array.Copy(buffer, matchOff + off, keyBytes, written, chunk);
            written += chunk;
        }

        if (written < 32)
            return null;

        ulong matchVa = region.BaseAddress + (ulong)matchOff;

        return new AesKeyCandidate
        {
            KeyBytes = keyBytes,
            MatchOffset = matchOff,
            PatternName = pat.Name,
            VirtualAddress = matchVa,
            FromRdataSection = !region.Section.IsExecutable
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

        if (matchVa == 0)
            return null;

        var keyBytes = new byte[32];
        int written = 0;

        for (int i = 0; i < pat.RipDisplacementOffsets.Length; i++)
        {
            int dispOff = pat.RipDisplacementOffsets[i];
            int instrEnd = pat.RipInstructionEndOffsets[i];

            if (matchOff + dispOff + 4 > buffer.Length)
                return null;

            int disp32 = BitConverter.ToInt32(buffer, (int)(matchOff + dispOff));

            ulong targetVa = matchVa + (ulong)instrEnd + (ulong)(long)disp32;
            long targetFileOff = _source.VaToFileOffset(targetVa);

            if (targetFileOff < 0)
                return null;

            int readSize = pat.RipReadSize;

            if (written + readSize > 32)
                readSize = 32 - written;

            if (targetFileOff + readSize > buffer.Length)
                return null;

            Array.Copy(buffer, targetFileOff, keyBytes, written, readSize);
            written += readSize;
        }

        if (written < 32)
            return null;

        return new AesKeyCandidate
        {
            KeyBytes = keyBytes,
            MatchOffset = matchOff,
            PatternName = pat.Name,
            VirtualAddress = matchVa,
            FromRdataSection = true
        };
    }

    // Multi-region RIP-відносний: targetVa може бути в іншому регіоні (напр. .text → .rdata).
    // Використовує IRegionedSource.TryResolveVa для пошуку буфера + локального offset.
    // Modern7/8 тепер працюють у memory/dump-режимі.
    private static AesKeyCandidate? ExtractRipRelativeKeyRegion(AesPattern pat, long matchOff, ScanRegion region, IRegionedSource source)
    {
        var buffer = region.Buffer;

        if (pat.RipDisplacementOffsets is null || pat.RipInstructionEndOffsets is null)
            return null;

        if (pat.RipDisplacementOffsets.Length != pat.RipInstructionEndOffsets.Length)
            return null;

        ulong matchVa = region.BaseAddress + (ulong)matchOff;
        var keyBytes = new byte[32];
        int written = 0;

        for (int i = 0; i < pat.RipDisplacementOffsets.Length; i++)
        {
            int dispOff = pat.RipDisplacementOffsets[i];
            int instrEnd = pat.RipInstructionEndOffsets[i];

            if (matchOff + dispOff + 4 > buffer.LongLength)
                return null;

            int disp32 = BitConverter.ToInt32(buffer, (int)(matchOff + dispOff));
            ulong targetVa = matchVa + (ulong)instrEnd + (ulong)(long)disp32;

            // Cross-region VA resolution: шукаємо буфер серед усіх регіонів джерела.
            if (!source.TryResolveVa(targetVa, out var targetBuffer, out long targetOff))
                return null;

            int readSize = pat.RipReadSize;

            if (written + readSize > 32)
                readSize = 32 - written;

            if (targetOff + readSize > targetBuffer!.LongLength)
                return null;

            Array.Copy(targetBuffer, targetOff, keyBytes, written, readSize);
            written += readSize;
        }

        if (written < 32)
            return null;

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
            c.Entropy = AesEntropyAnalyzer.CalcByteEntropy(c.KeyBytes);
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
