using System.Numerics;

namespace Leviathan.Scanner;

// Пошук ключа, записаного друкованим 32-символьним рядком.
public static class TextKeyScanner
{
    private const int KeyLength = 32;
    private const int ChunkSize = 4 << 20;

    // Для exe та .dmp: файл читається цілком, включно з heap у дампі.
    public static AesKeyCandidate? ScanFile(string path, AesKeyValidator validator,
        IProgress<double>? progress, CancellationToken ct)
    {
        using var handle = File.OpenHandle(path);
        long length = RandomAccess.GetLength(handle);
        int chunks = (int)((length + ChunkSize - 1) / ChunkSize);
        AesKeyCandidate? found = null;
        int done = 0;

        Parallel.For(0, chunks, new ParallelOptions { CancellationToken = ct },
            () => new byte[ChunkSize + KeyLength - 1],
            (n, state, buffer) =>
            {
                long start = (long)n * ChunkSize;
                int total = 0, read;

                while (total < buffer.Length &&
                       (read = RandomAccess.Read(handle, buffer.AsSpan(total), start + total)) > 0)
                    total += read;

                var hit = ScanBuffer(buffer.AsSpan(0, total), start, validator);

                if (hit != null)
                {
                    Interlocked.CompareExchange(ref found, hit, null);
                    state.Stop();
                }

                progress?.Report(Interlocked.Increment(ref done) / (double)chunks);
                return buffer;
            },
            _ => { });

        return found;
    }

    // Для живого процесу.
    public static AesKeyCandidate? ScanRegions(IReadOnlyList<MemoryRegion> regions, AesKeyValidator validator,
        IProgress<double>? progress, CancellationToken ct)
    {
        AesKeyCandidate? found = null;
        int done = 0;

        Parallel.ForEach(regions, new ParallelOptions { CancellationToken = ct }, (region, state) =>
        {
            var hit = ScanBuffer(region.Buffer, 0, validator);

            if (hit != null)
            {
                hit.VirtualAddress = region.BaseAddress + (ulong)hit.MatchOffset;
                Interlocked.CompareExchange(ref found, hit, null);
                state.Stop();
            }

            progress?.Report(Interlocked.Increment(ref done) / (double)regions.Count);
        });

        return found;
    }

    private static AesKeyCandidate? ScanBuffer(ReadOnlySpan<byte> data, long baseOffset, AesKeyValidator validator)
    {
        int run = 0;

        for (int i = 0; i < data.Length; i++)
        {
            if (data[i] is < 0x20 or > 0x7E)
            {
                run = 0;
                continue;
            }

            if (++run < KeyLength)
                continue;

            var window = data.Slice(i - KeyLength + 1, KeyLength);

            if (CountDistinct(window) < 6)
                continue;

            var key = window.ToArray();

            if (validator.IsIndexKey(key))
                return new AesKeyCandidate
                {
                    KeyBytes = key,
                    MatchOffset = baseOffset + i - KeyLength + 1,
                    PatternName = "Текстовий ключ",
                    Verified = true,
                    VerificationNote = $"Текст: {System.Text.Encoding.ASCII.GetString(key)}"
                };
        }

        return null;
    }

    private static int CountDistinct(ReadOnlySpan<byte> text)
    {
        ulong low = 0, high = 0;

        foreach (byte b in text)
        {
            if (b < 64) low |= 1UL << b;
            else high |= 1UL << (b - 64);
        }

        return BitOperations.PopCount(low) + BitOperations.PopCount(high);
    }
}