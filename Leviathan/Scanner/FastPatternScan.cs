using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace Leviathan.Scanner;

// Збіг патерна: індекс патерна у списку, індекс секції/регіону у списку, зміщення початку збігу в буфері.
public readonly record struct RawMatch(int PatternIndex, int SectionIndex, long Offset);

public enum AnchorPolicy
{
    // Найдовший неперервний відрізок фіксованих байтів (за рівності — найперший).
    LongestRun,
    // Перший відрізок фіксованих байтів.
    FirstRun
}

// Один регіон для сканування: буфер + базова адреса + метадані секції.
// Для single-buffer джерел (AesPeFile, AesMemorySnapshot) створюється один ScanRegion.
// Для multi-region (UnifiedMemorySource) — по одному на регіон, скануються паралельно.
public readonly record struct ScanRegion(byte[] Buffer, ulong BaseAddress, AesPeSection Section);

// Скомпільований патерн: значення + маска + «якір» (відрізок фіксованих байтів для векторного IndexOf).
internal sealed class CompiledPattern
{
    public int Length { get; }
    public byte[] Anchor { get; }
    public int AnchorOffset { get; }

    private readonly byte[] _values;
    private readonly byte[] _mask;       // 0xFF — байт має збігтися, 0x00 — wildcard

    // SIMD-маски трьох рівнів: Vector512 (AVX-512BW, 64 байт), Vector256 (AVX2, 32 байт),
    // Vector128 (SSE2/AdvSimd, 16 байт). Будуються лише за наявності апаратної підтримки.
    // На процесорах без AVX2/AVX-512 сканер автоматично падає на Vector128 або скаляр.
    private readonly int[]? _vecOffsets512;
    private readonly Vector512<byte>[]? _vecValues512;
    private readonly Vector512<byte>[]? _vecMasks512;

    private readonly int[]? _vecOffsets256;
    private readonly Vector256<byte>[]? _vecValues256;
    private readonly Vector256<byte>[]? _vecMasks256;

    private readonly int[]? _vecOffsets128;
    private readonly Vector128<byte>[]? _vecValues128;
    private readonly Vector128<byte>[]? _vecMasks128;

    public CompiledPattern(string pattern, AnchorPolicy policy)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            throw new ArgumentException("Порожній патерн.", nameof(pattern));

        var tokens = pattern.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        Length = tokens.Length;
        _values = new byte[Length];
        _mask = new byte[Length];

        for (int i = 0; i < Length; i++)
        {
            string t = tokens[i];

            if (t == "?" || t == "??")
            {
                _mask[i] = 0x00;
                _values[i] = 0;
            }
            else
            {
                _mask[i] = 0xFF;

                if (!byte.TryParse(t, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out _values[i]))
                    throw new FormatException($"Хибний hex-токен у патерні: '{t}'");
            }
        }

        // Вибір якоря.
        int bestStart = -1, bestLen = 0;
        for (int i = 0; i < Length;)
        {
            if (_mask[i] == 0)
            {
                i++;
                continue;
            }

            int j = i;

            while (j < Length && _mask[j] != 0)
                j++;

            int len = j - i;

            if (policy == AnchorPolicy.FirstRun)
            {
                bestStart = i; bestLen = len;
                break;
            }

            if (len > bestLen)
            {
                bestStart = i;
                bestLen = len;
            }

            i = j;
        }

        if (bestStart < 0)
            throw new ArgumentException("Патерн не містить жодного фіксованого байта.", nameof(pattern));

        AnchorOffset = bestStart;
        Anchor = _values.AsSpan(bestStart, bestLen).ToArray();

        // Vector512 (AVX-512BW): блоки по 64 байт. Будуємо лише за апаратної підтримки.
        if (Vector512.IsHardwareAccelerated && Length >= 64)
        {
            var offs = new List<int>();
            int o = 0;

            while (o + 64 <= Length)
            {
                offs.Add(o);
                o += 64;
            }

            if (o < Length)
                offs.Add(Length - 64);

            _vecOffsets512 = [.. offs];
            _vecValues512 = new Vector512<byte>[offs.Count];
            _vecMasks512 = new Vector512<byte>[offs.Count];

            for (int k = 0; k < offs.Count; k++)
            {
                _vecValues512[k] = Vector512.Create(_values.AsSpan(offs[k], 64));
                _vecMasks512[k] = Vector512.Create(_mask.AsSpan(offs[k], 64));
            }
        }

        // Vector256 (AVX2): блоки по 32 байт. Будуємо лише за апаратної підтримки.
        if (Vector256.IsHardwareAccelerated && Length >= 32)
        {
            var offs = new List<int>();
            int o = 0;

            while (o + 32 <= Length)
            {
                offs.Add(o);
                o += 32;
            }

            if (o < Length)
                offs.Add(Length - 32);

            _vecOffsets256 = [.. offs];
            _vecValues256 = new Vector256<byte>[offs.Count];
            _vecMasks256 = new Vector256<byte>[offs.Count];

            for (int k = 0; k < offs.Count; k++)
            {
                _vecValues256[k] = Vector256.Create(_values.AsSpan(offs[k], 32));
                _vecMasks256[k] = Vector256.Create(_mask.AsSpan(offs[k], 32));
            }
        }

        // Vector128 (SSE2 на x86-64, AdvSimd на ARM64): блоки по 16 байт.
        // SSE2 є baseline для x86-64 (з 2003), тож цей шлях майже завжди активний.
        if (Vector128.IsHardwareAccelerated && Length >= 16)
        {
            var offs = new List<int>();
            int o = 0;
            while (o + 16 <= Length)
            {
                offs.Add(o);
                o += 16;
            }

            if (o < Length)
                offs.Add(Length - 16);

            _vecOffsets128 = [.. offs];
            _vecValues128 = new Vector128<byte>[offs.Count];
            _vecMasks128 = new Vector128<byte>[offs.Count];

            for (int k = 0; k < offs.Count; k++)
            {
                _vecValues128[k] = Vector128.Create(_values.AsSpan(offs[k], 16));
                _vecMasks128[k] = Vector128.Create(_mask.AsSpan(offs[k], 16));
            }
        }
    }

    // Викликач гарантує start >= 0 && start + Length <= buffer.Length.
    // Шляхи: Vector512 (AVX-512BW) → Vector256 (AVX2) → Vector128 (SSE2/AdvSimd) → scalar.
    public bool Verify(byte[] buffer, long start)
    {
        ref byte b0 = ref MemoryMarshal.GetArrayDataReference(buffer);

        // AVX-512BW (64 байт за інструкцію) — Ice Lake+/Zen 4+
        if (_vecOffsets512 is not null && Vector512.IsHardwareAccelerated)
        {
            for (int k = 0; k < _vecOffsets512.Length; k++)
            {
                var d = Vector512.LoadUnsafe(ref b0, (nuint)(start + _vecOffsets512[k]));

                if (!Vector512.EqualsAll(Vector512.BitwiseAnd(d, _vecMasks512![k]), _vecValues512![k]))
                    return false;
            }
            return true;
        }

        // AVX2 (32 байт за інструкцію) — Haswell 2013+ / всі сучасні x86-64
        if (_vecOffsets256 is not null && Vector256.IsHardwareAccelerated)
        {
            for (int k = 0; k < _vecOffsets256.Length; k++)
            {
                var d = Vector256.LoadUnsafe(ref b0, (nuint)(start + _vecOffsets256[k]));

                if (!Vector256.EqualsAll(Vector256.BitwiseAnd(d, _vecMasks256![k]), _vecValues256![k]))
                    return false;
            }
            return true;
        }

        // SSE2 / AdvSimd (16 байт за інструкцію) — baseline на x86-64, ARM64
        if (_vecOffsets128 is not null && Vector128.IsHardwareAccelerated)
        {
            for (int k = 0; k < _vecOffsets128.Length; k++)
            {
                var d = Vector128.LoadUnsafe(ref b0, (nuint)(start + _vecOffsets128[k]));

                if (!Vector128.EqualsAll(Vector128.BitwiseAnd(d, _vecMasks128![k]), _vecValues128![k]))
                    return false;
            }
            return true;
        }

        // Скалярний fallback для процесорів без SIMD
        for (int j = 0; j < Length; j++)
        {
            if (_mask[j] == 0)
                continue;

            if (buffer[start + j] != _values[j])
                return false;
        }

        return true;
    }
}

// Патерни з однаковим якорем (байти + зсув) скануються за один прохід.
internal sealed class PatternGroup(byte[] anchor, int anchorOffset)
{
    public byte[] Anchor { get; } = anchor;
    public int AnchorOffset { get; } = anchorOffset;
    public List<(int Index, CompiledPattern Pattern)> Items { get; } = [];
    public int MinLength { get; private set; } = int.MaxValue;

    public void Add(int index, CompiledPattern p)
    {
        Items.Add((index, p));

        if (p.Length < MinLength)
            MinLength = p.Length;
    }
}

public static class FastPatternScan
{
    public const int DefaultChunkSize = 4 * 1024 * 1024;

    // Теплий кеш для CompiledPattern. Після 16 компіляцій заморожується у FrozenDictionary для O(1) lookup без ConcurrentDictionary overhead.
    // Для нашого каталогу (8 патернів × 2 policies = 16) заморозка настає після першого повного скану.
    private static readonly ConcurrentDictionary<(string, AnchorPolicy), CompiledPattern> WarmupCache = new();
    private static FrozenDictionary<(string, AnchorPolicy), CompiledPattern>? _frozenCache;
    private static int _compileCalls;

    private static CompiledPattern Compile(string pattern, AnchorPolicy policy)
    {
        var key = (pattern, policy);

        // Швидкий шлях: заморожений кеш
        var frozen = Volatile.Read(ref _frozenCache);

        if (frozen is not null && frozen.TryGetValue(key, out var frozenCp))
            return frozenCp;

        // Повільний шлях: теплий кеш
        var cp = WarmupCache.GetOrAdd(key, static k => new CompiledPattern(k.Item1, k.Item2));

        // Спроба заморозити після розігріву
        if (Volatile.Read(ref _frozenCache) is null && Interlocked.Increment(ref _compileCalls) >= 16)
        {
            var snapshot = WarmupCache.ToFrozenDictionary();
            Interlocked.CompareExchange(ref _frozenCache, snapshot, null);
        }
        return cp;
    }

    internal static List<PatternGroup> BuildGroups(IReadOnlyList<AesPattern> patterns, AnchorPolicy policy)
    {
        var groups = new Dictionary<string, PatternGroup>();
        var ordered = new List<PatternGroup>();

        for (int i = 0; i < patterns.Count; i++)
        {
            var cp = Compile(patterns[i].Pattern, policy);
            string key = Convert.ToHexString(cp.Anchor) + ":" + cp.AnchorOffset;

            if (!groups.TryGetValue(key, out var g))
            {
                g = new PatternGroup(cp.Anchor, cp.AnchorOffset);
                groups[key] = g;
                ordered.Add(g);
            }

            g.Add(i, cp);
        }

        return ordered;
    }

    // Single-buffer overload. Базова адреса = 0; caller використовує _source.FileOffsetToVa(matchOff) для VA.
    public static List<RawMatch> FindAll(byte[] buffer, IReadOnlyList<AesPeSection> sections, IReadOnlyList<AesPattern> patterns, int chunkSize = DefaultChunkSize,
        bool parallel = true, AnchorPolicy policy = AnchorPolicy.FirstRun, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(chunkSize, 1);
        var regions = new ScanRegion[sections.Count];

        for (int i = 0; i < sections.Count; i++)
            regions[i] = new ScanRegion(buffer, 0, sections[i]);

        return FindAll(regions, patterns, chunkSize, parallel, policy, ct);
    }

    // Multi-region overload: кожен регіон — власний буфер, сканується незалежно.
    // Паралелізм: Parallel.ForEach по (group × region × chunk). Для 649 регіонів × 4 груп = ~2596 work-items.
    // Маленькі регіони (< chunkSize) дають 1 work-item; великі діляться на чанки з перекриттям.
    public static List<RawMatch> FindAll(IReadOnlyList<ScanRegion> regions, IReadOnlyList<AesPattern> patterns, int chunkSize = DefaultChunkSize, bool parallel = true,
        AnchorPolicy policy = AnchorPolicy.FirstRun, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(chunkSize, 1);

        var groups = BuildGroups(patterns, policy);
        var work = new List<(PatternGroup Group, int Region, byte[] Buf, long Cs, long Ce, long SecEnd)>();
        long totalBytes = 0;

        for (int r = 0; r < regions.Count; r++)
        {
            byte[] buf = regions[r].Buffer;
            long start = regions[r].Section.PointerToRawData;
            long end = Math.Min(start + regions[r].Section.SizeOfRawData, buf.LongLength);

            if (end <= start)
                continue;

            totalBytes += end - start;

            foreach (var g in groups)
            {
                for (long cs = start; cs < end; cs += chunkSize)
                    work.Add((g, r, buf, cs, Math.Min(cs + chunkSize, end), end));
            }
        }

        var partials = new ConcurrentBag<List<RawMatch>>();

        // Паралелізм має сенс лише коли є що ділити.
        if (parallel && work.Count > 1 && totalBytes >= 2L * chunkSize)
        {
            Parallel.ForEach(
                work,
                new ParallelOptions { CancellationToken = ct },
                () => new List<RawMatch>(),
                (w, _, local) =>
                {
                    ScanChunk(w.Buf, w.Group, w.Region, w.Cs, w.Ce, w.SecEnd, local, ct);
                    return local;
                },
                local => { if (local.Count > 0) partials.Add(local); });
        }
        else
        {
            var local = new List<RawMatch>();

            foreach (var (Group, Region, Buf, Cs, Ce, SecEnd) in work)
                ScanChunk(Buf, Group, Region, Cs, Ce, SecEnd, local, ct);

            partials.Add(local);
        }

        var merged = new List<RawMatch>();

        foreach (var p in partials)
            merged.AddRange(p);

        // Сортування за (паттерн, регіон/секція, зсув) — відтворює порядок послідовного сканера.
        merged.Sort(static (a, b) =>
        {
            int c = a.PatternIndex.CompareTo(b.PatternIndex);

            if (c != 0)
                return c;

            c = a.SectionIndex.CompareTo(b.SectionIndex);

            if (c != 0)
                return c;

            return a.Offset.CompareTo(b.Offset);
        });

        return merged;
    }

    // Шукає початки збігів у діапазоні [cs, ce) (власність цього чанка) в межах секції, що закінчується на secEnd.
    private static void ScanChunk(byte[] buf, PatternGroup g, int sec, long cs, long ce, long secEnd, List<RawMatch> sink, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        // Останній допустимий початок для найкоротшого патерна групи: secEnd - MinLength.
        long startsEnd = Math.Min(ce, secEnd - g.MinLength + 1);   // виключно

        if (startsEnd <= cs)
            return;

        var anchor = g.Anchor;
        long spanStart = cs + g.AnchorOffset;
        long spanLen = (startsEnd - cs) + anchor.Length - 1;

        // spanStart + spanLen не може перевищувати buf.LongLength
        if (spanStart < 0 || spanLen <= 0 || spanStart + spanLen > buf.LongLength)
            return;

        var span = new ReadOnlySpan<byte>(buf, checked((int)spanStart), checked((int)spanLen));
        int pos = 0;
        int iter = 0;

        while (pos < span.Length)
        {
            int idx = span[pos..].IndexOf(anchor);

            if (idx < 0)
                break;

            long start = cs + pos + idx;

            foreach (var (index, p) in g.Items)
            {
                if (start + p.Length <= secEnd && p.Verify(buf, start))
                    sink.Add(new RawMatch(index, sec, start));
            }

            pos += idx + 1;

            if ((++iter & 0xFFFF) == 0)
                ct.ThrowIfCancellationRequested();
        }
    }
}
