using System.Text;

namespace Leviathan.Scanner;

/// Спільний інтерфейс для джерел байтів: PE-файл на диску або знімок пам’яті процесу. Дозволяє працювати як з .exe, так і з дампом.
public interface IBinarySource
{
    byte[] RawBuffer { get; }
    IEnumerable<AesPeSection> ScannableSections { get; }
    ulong FileOffsetToVa(long fileOffset);
    long VaToFileOffset(ulong va);
}

// Парсер PE-файла (Windows x64). Завантажує секції .text + .rdata, будує мапу VA ↔ file-offset для RIP-відносної адресації.
public sealed class AesPeFile : IBinarySource, IDisposable
{
    public byte[] RawBuffer { get; }
    public long Size => RawBuffer.Length;
    public ushort Machine { get; private set; }
    public bool Is64Bit { get; private set; }
    public ulong ImageBase { get; private set; }
    public uint EntryPoint { get; private set; }  // AddressOfEntryPoint (RVA)
    public uint TimeDateStamp { get; private set; }
    public List<AesPeSection> Sections { get; } = [];

    public AesPeFile(byte[] buffer)
    {
        RawBuffer = buffer ?? throw new ArgumentNullException(nameof(buffer));
        Parse();
    }

    public static AesPeFile Load(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException($"PE-файл не знайдено: {path}", path);
        var bytes = File.ReadAllBytes(path);
        return new AesPeFile(bytes);
    }

    private void Parse()
    {
        var b = RawBuffer;
        if (b.Length < 0x40)
            throw new InvalidDataException("Файл замалий для PE-заголовка.");

        if (b[0] != 0x4D || b[1] != 0x5A)
            throw new InvalidDataException("Не PE-файл: відсутній MZ-сигнатура.");

        int peOffset = BitConverter.ToInt32(b, 0x3C);
        if (peOffset <= 0 || peOffset + 4 > b.Length)
            throw new InvalidDataException("Хибний e_lfanew (PE-зсув).");

        if (BitConverter.ToUInt32(b, peOffset) != 0x00004550u)
            throw new InvalidDataException("Відсутня PE\\0\\0-сигнатура.");

        int coffOffset = peOffset + 4;
        Machine = BitConverter.ToUInt16(b, coffOffset + 0);
        ushort numberOfSections = BitConverter.ToUInt16(b, coffOffset + 2);
        TimeDateStamp = BitConverter.ToUInt32(b, coffOffset + 4);
        ushort sizeOfOptionalHeader = BitConverter.ToUInt16(b, coffOffset + 16);

        int optOffset = coffOffset + 20;
        if (optOffset + sizeOfOptionalHeader > b.Length)
            throw new InvalidDataException("Optional header виходить за межі файлу.");

        ushort magic = BitConverter.ToUInt16(b, optOffset);
        Is64Bit = magic == 0x20B;
        if (!Is64Bit)
            throw new InvalidDataException("32-бітні PE не підтримуються.");

        EntryPoint = BitConverter.ToUInt32(b, optOffset + 16);  // AddressOfEntryPoint
        ImageBase = BitConverter.ToUInt64(b, optOffset + 24);

        int sectionTableOffset = optOffset + sizeOfOptionalHeader;
        if (sectionTableOffset + numberOfSections * 40 > b.Length)
            throw new InvalidDataException("Section table виходить за межі файлу.");

        Sections.Clear();
        for (int i = 0; i < numberOfSections; i++)
        {
            int off = sectionTableOffset + i * 40;
            string name = Encoding.ASCII.GetString(b, off, 8).TrimEnd('\0');
            uint virtualSize = BitConverter.ToUInt32(b, off + 8);
            uint virtualAddress = BitConverter.ToUInt32(b, off + 12);
            uint sizeOfRawData = BitConverter.ToUInt32(b, off + 16);
            uint pointerToRawData = BitConverter.ToUInt32(b, off + 20);
            uint characteristics = BitConverter.ToUInt32(b, off + 36);

            Sections.Add(new AesPeSection
            {
                Name = name,
                VirtualSize = virtualSize,
                VirtualAddress = virtualAddress,
                SizeOfRawData = sizeOfRawData,
                PointerToRawData = pointerToRawData,
                Characteristics = characteristics
            });
        }
    }

    public AesPeSection? TextSection => Sections.FirstOrDefault(s => s.Name == ".text")
                                         ?? Sections.FirstOrDefault(s => s.IsExecutable);

    public AesPeSection? RdataSection => Sections.FirstOrDefault(s => s.Name == ".rdata")
                                          ?? Sections.FirstOrDefault(s => s.IsReadOnlyData);

    public IEnumerable<AesPeSection> ScannableSections => Sections
        .Where(s => s.Name is ".text" or ".rdata" or ".data" or ".textbss"
            or ".text0" or ".text1" or ".rdata0" or ".idata");

    public ulong FileOffsetToVa(long fileOffset)
    {
        foreach (var s in Sections)
        {
            long rawStart = s.PointerToRawData;
            long rawEnd = rawStart + s.SizeOfRawData;
            if (fileOffset >= rawStart && fileOffset < rawEnd)
            {
                long delta = fileOffset - rawStart;
                long sectionVa = (long)s.VirtualAddress + delta;
                return ImageBase + (ulong)sectionVa;
            }
        }
        return 0;
    }

    public long VaToFileOffset(ulong va)
    {
        ulong rva = va - ImageBase;
        return RvaToFileOffset(rva);
    }

    public long RvaToFileOffset(ulong rva)
    {
        foreach (var s in Sections)
        {
            ulong vaStart = s.VirtualAddress;
            ulong vaEnd = vaStart + Math.Max(s.VirtualSize, s.SizeOfRawData);
            if (rva >= vaStart && rva < vaEnd)
            {
                long delta = (long)(rva - vaStart);
                long rawStart = s.PointerToRawData;
                long result = rawStart + delta;
                if (result >= 0 && result < RawBuffer.Length)
                    return result;
            }
        }
        return -1;
    }

    public byte[]? SafeRead(long fileOffset, int count)
    {
        if (fileOffset < 0 || fileOffset + count > RawBuffer.Length)
            return null;
        var result = new byte[count];
        Array.Copy(RawBuffer, fileOffset, result, 0, count);
        return result;
    }

    public void Dispose() { }
}

public sealed class AesPeSection
{
    public string Name { get; init; } = "";
    public uint VirtualSize { get; init; }
    public uint VirtualAddress { get; init; }
    public uint SizeOfRawData { get; init; }
    public uint PointerToRawData { get; init; }
    public uint Characteristics { get; init; }

    public bool IsExecutable => (Characteristics & 0x20000000) != 0;
    public bool IsReadable => (Characteristics & 0x40000000) != 0;
    public bool IsWritable => (Characteristics & 0x80000000) != 0;
    public bool IsCode => (Characteristics & 0x00000020) != 0;
    public bool IsInitializedData => (Characteristics & 0x00000040) != 0;
    public bool IsReadOnlyData => IsReadable && !IsWritable && IsInitializedData && !IsCode;

    public long RawStart => PointerToRawData;
    public long RawEnd => PointerToRawData + SizeOfRawData;

    public override string ToString() => $".{Name} VA=0x{VirtualAddress:X} raw=[0x{PointerToRawData:X}..0x{RawEnd:X})";
}
