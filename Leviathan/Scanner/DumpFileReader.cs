using System.Runtime.CompilerServices;
using System.Text;

namespace Leviathan.Scanner;

// Парсер .dmp файлів.
// Використовує FileStream + IAsyncEnumerable для стрімінгу memory regions по одному — не завантажує весь файл у пам’ять
// (фіксує помилку 2GB для File.ReadAllBytes). Кожен регіон зчитується окремо, сканується, потім byte[] звільняється через GC.
public static class DumpFileReader
{
    public const uint MINIDUMP_SIGNATURE = 0x504D444D;  // 'MDMP' (LE: 4D 44 4D 50)

    private const uint ModuleListStream = 4;
    private const uint MemoryListStream = 5;
    private const uint Memory64ListStream = 9;

    // Максимальний розмір одного memory region, що завантажується у byte[]. Захист від OOM та int.MaxValue ліміту (byte[] не може бути >2GB).
    // Регіони більші за це значення пропускаються — вони майже завжди є heap сегментами з ігроладними даними, а не кодом з AES ключами.
    private const long MaxRegionSize = 1024L * 1024 * 1024; // 1 GB

    //Стрімінгове читання дампа: повертає memory regions по одному через IAsyncEnumerable.
    // Кожен регіон — окремий AesMemorySnapshot з byte[], зчитаний з FileStream по позиції Rva.
    // Після yield return byte[] може бути звільнений GC, якщо caller не утримує посилання.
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

        // Перший прохід: знайти MemoryListStream та Memory64ListStream
        br.BaseStream.Position = streamDirRva;
        int mem64ListRva = -1, memListRva = -1;
        for (int i = 0; i < numberOfStreams; i++)
        {
            uint streamType = br.ReadUInt32();
            br.BaseStream.Position += 4; // skip DataSize
            int rva = br.ReadInt32();
            if (streamType == Memory64ListStream) mem64ListRva = rva;
            else if (streamType == MemoryListStream) memListRva = rva;
        }

        // Підрахувати загальний розмір для прогрес-бару
        long totalBytes = ComputeTotalBytes(br, mem64ListRva, memListRva);
        progress?.Report((0, totalBytes));
        long bytesRead = 0;

        // Memory64ListStream — пріоритет (повні дампи з Диспетчера задач)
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
                    br.BaseStream.Position = currentRva;
                    byte[] mem = br.ReadBytes((int)dataSize);
                    br.BaseStream.Position = returnPos;

                    if (mem.Length == dataSize)
                    {
                        bytesRead += dataSize;
                        progress?.Report((bytesRead, totalBytes));
                        yield return new AesMemorySnapshot(mem, startOfMemoryRange);
                    }
                }
                else
                {
                    bytesRead += dataSize;
                    progress?.Report((bytesRead, totalBytes));
                }

                currentRva += dataSize;
            }
        }

        // MemoryListStream — для невеликих дампів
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

                if (dataSize > 0 && dataSize <= MaxRegionSize &&
                    rva >= 0 && rva + dataSize <= fs.Length)
                {
                    long returnPos = br.BaseStream.Position;
                    br.BaseStream.Position = rva;
                    byte[] mem = br.ReadBytes((int)dataSize);
                    br.BaseStream.Position = returnPos;

                    if (mem.Length == dataSize)
                    {
                        bytesRead += dataSize;
                        progress?.Report((bytesRead, totalBytes));
                        yield return new AesMemorySnapshot(mem, startOfMemoryRange);
                    }
                }
                else
                {
                    bytesRead += dataSize;
                    progress?.Report((bytesRead, totalBytes));
                }
            }
        }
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
    {
        if (stream.Length < 32) return null;
        using var br = new BinaryReader(stream, Encoding.UTF8, leaveOpen: true);

        uint sig = br.ReadUInt32();
        if (sig != MINIDUMP_SIGNATURE) return null;

        br.BaseStream.Position = 8;
        int numberOfStreams = br.ReadInt32();
        int streamDirRva = br.ReadInt32();

        br.BaseStream.Position = streamDirRva;
        for (int i = 0; i < numberOfStreams; i++)
        {
            uint streamType = br.ReadUInt32();
            br.BaseStream.Position += 4; // skip DataSize
            int rva = br.ReadInt32();
            if (streamType == ModuleListStream)
                return ReadFirstModulePath(br, rva);
        }
        return null;
    }

    private static string? ReadFirstModulePath(BinaryReader br, int moduleListRva)
    {
        br.BaseStream.Position = moduleListRva;
        int numberOfModules = br.ReadInt32();
        if (numberOfModules < 1) return null;

        // ModuleNameRva на зміщенні 16 від початку першого модуля (moduleListRva + 4)
        br.BaseStream.Position = moduleListRva + 4 + 16;
        int moduleNameRva = br.ReadInt32();
        if (moduleNameRva <= 0 || moduleNameRva + 4 > br.BaseStream.Length) return null;

        br.BaseStream.Position = moduleNameRva;
        int stringLength = br.ReadInt32();
        if (stringLength <= 0 || stringLength > 4096 ||
            moduleNameRva + 4 + stringLength > br.BaseStream.Length)
            return null;

        try
        {
            return Encoding.Unicode.GetString(br.ReadBytes(stringLength));
        }
        catch { return null; }
    }
}
