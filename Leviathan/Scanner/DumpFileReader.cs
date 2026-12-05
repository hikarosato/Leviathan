using System.Runtime.CompilerServices;
using System.Text;

namespace Leviathan.Scanner;
public static class DumpFileReader
{
    public const uint MINIDUMP_SIGNATURE = 0x504D444D;  // 'MDMP' (LE: 4D 44 4D 50)

    private const uint ModuleListStream = 4;
    private const uint MemoryListStream = 5;
    private const uint Memory64ListStream = 9;

    private const long MaxRegionSize = 1024L * 1024 * 1024; // 1 GB
    public sealed record MainModuleInfo(string? Path, ulong BaseOfImage, uint SizeOfImage);

    public static async IAsyncEnumerable<AesMemorySnapshot> ReadDumpAsync(string path, IProgress<(long bytesRead, long totalBytes)>? progress = null, [EnumeratorCancellation] CancellationToken ct = default)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.Read, bufferSize: 65536, useAsync: true);
        using var br = new BinaryReader(fs, Encoding.UTF8, leaveOpen: true);

        if (fs.Length < 32)
            throw new InvalidDataException("Файл замалий для minidump header.");

        uint signature = br.ReadUInt32();

        if (signature != MINIDUMP_SIGNATURE)
            throw new InvalidDataException(
                $"Не minidump: signature 0x{signature:X8} (очікувалось 0x{MINIDUMP_SIGNATURE:X8} 'MDMP'). Імовірно не .dmp або файл пошкоджено.");

        br.BaseStream.Position = 8;
        int numberOfStreams = br.ReadInt32();
        int streamDirRva = br.ReadInt32();

        if (streamDirRva < 0 || streamDirRva + numberOfStreams * 12L > fs.Length)
            throw new InvalidDataException("Stream directory виходить за межі файлу.");

        br.BaseStream.Position = streamDirRva;
        int mem64ListRva = -1, memListRva = -1;

        for (int i = 0; i < numberOfStreams; i++)
        {
            uint streamType = br.ReadUInt32();
            br.BaseStream.Position += 4; // skip DataSize
            int rva = br.ReadInt32();

            if (streamType == Memory64ListStream)
                mem64ListRva = rva;
            else if (streamType == MemoryListStream)
                memListRva = rva;
        }

        long totalBytes = ComputeTotalBytes(br, mem64ListRva, memListRva);
        long bytesRead = 0;
        long lastReportedBytes = 0;
        const long ReportInterval = 50 * 1024 * 1024; // 50 МБ тротлінг прогресу

        if (mem64ListRva >= 0)
        {
            br.BaseStream.Position = mem64ListRva;
            long numberOfRanges = br.ReadInt64();
            long baseRva = br.ReadInt64();
            long currentRva = baseRva;

            for (int i = 0; i < numberOfRanges; i++)
            {
                ct.ThrowIfCancellationRequested();
                ulong startOfMemoryRange = br.ReadUInt64();
                long dataSize = br.ReadInt64();

                if (dataSize > 0 && dataSize <= MaxRegionSize)
                {
                    long returnPos = br.BaseStream.Position;
                    byte[] mem = await ReadBytesAsync(fs, currentRva, (int)dataSize, ct).ConfigureAwait(false);
                    br.BaseStream.Position = returnPos;

                    if (mem.Length == dataSize)
                    {
                        bytesRead += dataSize;
                        // Тротлінг: звіт кожні 50 МБ або останній регіон
                        if (bytesRead - lastReportedBytes >= ReportInterval || i == numberOfRanges - 1)
                        {
                            progress?.Report((bytesRead, totalBytes));
                            lastReportedBytes = bytesRead;
                        }

                        yield return new AesMemorySnapshot(mem, startOfMemoryRange);
                    }
                }
                else
                {
                    bytesRead += dataSize;

                    if (bytesRead - lastReportedBytes >= ReportInterval)
                    {
                        progress?.Report((bytesRead, totalBytes));
                        lastReportedBytes = bytesRead;
                    }
                }

                currentRva += dataSize;
            }
        }

        if (memListRva >= 0)
        {
            br.BaseStream.Position = memListRva;
            int numberOfRanges = br.ReadInt32();

            for (int i = 0; i < numberOfRanges; i++)
            {
                ct.ThrowIfCancellationRequested();
                ulong startOfMemoryRange = br.ReadUInt64();
                uint dataSize = br.ReadUInt32();
                int rva = br.ReadInt32();

                if (dataSize > 0 && dataSize <= MaxRegionSize && rva >= 0 && rva + dataSize <= fs.Length)
                {
                    byte[] mem = await ReadBytesAsync(fs, rva, (int)dataSize, ct).ConfigureAwait(false);

                    if (mem.Length == dataSize)
                    {
                        bytesRead += dataSize;
                        if (bytesRead - lastReportedBytes >= ReportInterval)
                        {
                            progress?.Report((bytesRead, totalBytes));
                            lastReportedBytes = bytesRead;
                        }

                        yield return new AesMemorySnapshot(mem, startOfMemoryRange);
                    }
                }
                else
                {
                    bytesRead += dataSize;

                    if (bytesRead - lastReportedBytes >= ReportInterval)
                    {
                        progress?.Report((bytesRead, totalBytes));
                        lastReportedBytes = bytesRead;
                    }
                }
            }
        }

        progress?.Report((bytesRead, totalBytes));
    }

    private static async Task<byte[]> ReadBytesAsync(FileStream fs, long position, int count, CancellationToken ct)
    {
        fs.Position = position;
        var buffer = new byte[count];
        int totalRead = 0;

        while (totalRead < count)
        {
            int read = await fs.ReadAsync(buffer.AsMemory(totalRead, count - totalRead), ct).ConfigureAwait(false);
            if (read == 0) break;
            totalRead += read;
        }

        if (totalRead < count)
        {
            Array.Resize(ref buffer, totalRead);
        }

        return buffer;
    }

    // Читає дамп і повертає UnifiedMemorySource з регіонами, відфільтрованими за адресним діапазоном головного модуля.
    public static async Task<UnifiedMemorySource> ReadDumpUnifiedAsync(string path, IProgress<(long bytesRead, long totalBytes)>? progress = null, CancellationToken ct = default)
    {
        MainModuleInfo? mainModule = await Task.Run(() =>
        {
            try { return ReadMainModuleInfo(path); }
            catch { return null; }
        }, ct).ConfigureAwait(false);

        ulong filterBase = mainModule?.BaseOfImage ?? 0;
        ulong filterEnd = mainModule is not null
            ? mainModule.BaseOfImage + mainModule.SizeOfImage
            : ulong.MaxValue;

        var regions = new List<MemoryRegion>();
        await foreach (var snap in ReadDumpAsync(path, progress, ct).ConfigureAwait(false))
        {
            ct.ThrowIfCancellationRequested();
            ulong regionEnd = snap.BaseAddress + (ulong)snap.Size;

            if (regionEnd > filterBase && snap.BaseAddress < filterEnd)
            {
                if (mainModule is null && snap.Size >= 2)
                {
                    var buf = snap.RawBuffer;

                    if (buf[0] != 0x4D || buf[1] != 0x5A)
                        continue;
                }
                regions.Add(new MemoryRegion(snap.BaseAddress, snap.RawBuffer, 0x60000020));
            }
        }

        return new UnifiedMemorySource(regions);
    }

    private static long ComputeTotalBytes(BinaryReader br, int mem64Rva, int memListRva)
    {
        long total = 0;

        try
        {
            if (mem64Rva >= 0)
            {
                br.BaseStream.Position = mem64Rva;
                long n = br.ReadInt64();
                br.BaseStream.Position += 8; // skip BaseRva

                for (int i = 0; i < n; i++)
                {
                    br.BaseStream.Position += 8; // StartOfMemoryRange
                    total += br.ReadInt64();
                }
            }
            if (memListRva >= 0)
            {
                br.BaseStream.Position = memListRva;
                int n = br.ReadInt32();

                for (int i = 0; i < n; i++)
                {
                    br.BaseStream.Position += 8; // StartOfMemoryRange
                    total += br.ReadUInt32();
                    br.BaseStream.Position += 4; // Rva
                }
            }
        }
        catch { }

        return total;
    }

    public static string? FindMainModulePath(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
        return FindMainModulePath(fs);
    }

    public static string? FindMainModulePath(Stream stream)
        => ReadMainModuleInfo(stream)?.Path;

    public static MainModuleInfo? ReadMainModuleInfo(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
        return ReadMainModuleInfo(fs);
    }

    public static MainModuleInfo? ReadMainModuleInfo(Stream stream)
    {
        if (stream.Length < 32)
            return null;

        using var br = new BinaryReader(stream, Encoding.UTF8, leaveOpen: true);

        uint sig = br.ReadUInt32();

        if (sig != MINIDUMP_SIGNATURE)
            return null;

        br.BaseStream.Position = 8;
        int numberOfStreams = br.ReadInt32();
        int streamDirRva = br.ReadInt32();

        if (streamDirRva < 0 || streamDirRva + numberOfStreams * 12L > stream.Length)
            return null;

        br.BaseStream.Position = streamDirRva;

        for (int i = 0; i < numberOfStreams; i++)
        {
            uint streamType = br.ReadUInt32();
            br.BaseStream.Position += 4; // skip DataSize
            int rva = br.ReadInt32();

            if (streamType == ModuleListStream)
                return ReadFirstModule(br, rva);
        }
        return null;
    }

    private static MainModuleInfo? ReadFirstModule(BinaryReader br, int moduleListRva)
    {
        br.BaseStream.Position = moduleListRva;
        int numberOfModules = br.ReadInt32();

        if (numberOfModules < 1)
            return null;

        long moduleStart = moduleListRva + 4L;
        br.BaseStream.Position = moduleStart + 0;
        ulong baseOfImage = br.ReadUInt64();
        br.BaseStream.Position = moduleStart + 8;
        uint sizeOfImage = br.ReadUInt32();
        br.BaseStream.Position = moduleStart + 20;
        int moduleNameRva = br.ReadInt32();
        string? path = null;

        if (moduleNameRva > 0 && moduleNameRva + 4 <= br.BaseStream.Length)
        {
            br.BaseStream.Position = moduleNameRva;
            int stringLength = br.ReadInt32();

            if (stringLength > 0 && stringLength <= 4096 && moduleNameRva + 4 + stringLength <= br.BaseStream.Length)
            {
                try
                {
                    path = Encoding.Unicode.GetString(br.ReadBytes(stringLength));
                }

                catch { path = null; }
            }
        }

        return new MainModuleInfo(path, baseOfImage, sizeOfImage);
    }
}
