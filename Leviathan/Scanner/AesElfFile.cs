namespace Leviathan.Scanner;

// Парсер ELF-файла (Linux x86-64). Аналог AesPeFile для Linux-бінарників UE.
// Реалізує IBinarySource — працює з AesKeyScannerService як і PE-файл.
//
// ELF format (64-bit):
//   ELF header (64 bytes) → e_entry, e_phoff, e_shoff
//   Program headers (e_phnum × e_phentsize) → PT_LOAD segments (віртуальний адресний простір)
//   Section headers (e_shnum × e_shentsize) → .text, .rodata, .data (для сканування)
//
// Для сканування використовуються PT_LOAD сегменти з EXEC або READ правами.
// VA-mapping: програмні заголовки дають p_vaddr ↔ p_offset.
public sealed class AesElfFile : IBinarySource, IDisposable
{
    public byte[] RawBuffer { get; }
    public long Size => RawBuffer.Length;
    public bool Is64Bit { get; private set; }
    public ulong EntryPoint { get; private set; }
    public List<ElfSegment> Segments { get; } = [];
    public List<AesPeSection> Sections { get; } = [];

    public AesElfFile(byte[] buffer)
    {
        RawBuffer = buffer ?? throw new ArgumentNullException(nameof(buffer));
        Parse();
    }

    public static AesElfFile Load(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException($"ELF-файл не знайдено: {path}", path);
        var bytes = File.ReadAllBytes(path);
        return new AesElfFile(bytes);
    }

    private void Parse()
    {
        var b = RawBuffer;
        if (b.Length < 64)
            throw new InvalidDataException("Файл замалий для ELF-заголовка.");

        // ELF magic: 0x7F 'E' 'L' 'F'
        if (b[0] != 0x7F || b[1] != 0x45 || b[2] != 0x4C || b[3] != 0x46)
            throw new InvalidDataException("Не ELF-файл: відсутній \\x7FELF magic.");

        byte eiClass = b[4];
        Is64Bit = eiClass == 2;
        if (!Is64Bit)
            throw new InvalidDataException("32-бітні ELF не підтримуються. Лише x86-64.");

        // ELF64 header layout:
        // e_ident[16] + e_type(2) + e_machine(2) + e_version(4) + e_entry(8) +
        // e_phoff(8) + e_shoff(8) + e_flags(4) + e_ehsize(2) + e_phentsize(2) +
        // e_phnum(2) + e_shentsize(2) + e_shnum(2) + e_shstrndx(2)
        EntryPoint = BitConverter.ToUInt64(b, 24);
        long phoff = (long)BitConverter.ToUInt64(b, 32);
        long shoff = (long)BitConverter.ToUInt64(b, 40);
        ushort phentsize = BitConverter.ToUInt16(b, 54);
        ushort phnum = BitConverter.ToUInt16(b, 56);
        ushort shentsize = BitConverter.ToUInt16(b, 58);
        ushort shnum = BitConverter.ToUInt16(b, 60);
        ushort shstrndx = BitConverter.ToUInt16(b, 62);

        // Parse program headers (PT_LOAD segments)
        if (phoff > 0 && phoff + phnum * phentsize <= b.Length)
        {
            for (int i = 0; i < phnum; i++)
            {
                long off = phoff + i * phentsize;
                uint pType = BitConverter.ToUInt32(b, (int)off + 0);
                uint pFlags = BitConverter.ToUInt32(b, (int)off + 4);
                long pOffset = (long)BitConverter.ToUInt64(b, (int)off + 8);
                ulong pVaddr = BitConverter.ToUInt64(b, (int)off + 16);
                long pFilesz = (long)BitConverter.ToUInt64(b, (int)off + 32);
                long pMemsz = (long)BitConverter.ToUInt64(b, (int)off + 40);

                if (pType == 1) // PT_LOAD
                {
                    Segments.Add(new ElfSegment
                    {
                        Type = pType,
                        Flags = pFlags,
                        Offset = pOffset,
                        Vaddr = pVaddr,
                        Filesz = pFilesz,
                        Memsz = pMemsz,
                        IsExecutable = (pFlags & 0x1) != 0,  // PF_X
                        IsReadable = (pFlags & 0x4) != 0,     // PF_R
                        IsWritable = (pFlags & 0x2) != 0      // PF_W
                    });
                }
            }
        }

        // Build scannable sections from PT_LOAD segments
        // Map to AesPeSection for compatibility with FastPatternScan
        foreach (var seg in Segments)
        {
            if (seg.Offset < 0 || seg.Offset + seg.Filesz > b.Length)
                continue;

            // PF_R (4) + PF_X (1) = 5 = .text equivalent
            // PF_R (4) only = .rodata equivalent
            bool isExec = seg.IsExecutable;
            uint characteristics = isExec ? 0x60000020u : 0x40000040u;

            Sections.Add(new AesPeSection
            {
                Name = isExec ? ".text" : ".rodata",
                VirtualSize = (uint)seg.Memsz,
                VirtualAddress = (uint)(seg.Vaddr & 0xFFFFFFFF),
                SizeOfRawData = (uint)Math.Min(seg.Filesz, b.Length - seg.Offset),
                PointerToRawData = (uint)seg.Offset,
                Characteristics = characteristics
            });
        }
    }

    public IEnumerable<AesPeSection> ScannableSections => Sections;

    public ulong FileOffsetToVa(long fileOffset)
    {
        foreach (var seg in Segments)
        {
            if (fileOffset >= seg.Offset && fileOffset < seg.Offset + seg.Filesz)
            {
                return seg.Vaddr + (ulong)(fileOffset - seg.Offset);
            }
        }
        return 0;
    }

    public long VaToFileOffset(ulong va)
    {
        foreach (var seg in Segments)
        {
            ulong segEnd = seg.Vaddr + (ulong)seg.Filesz;
            if (va >= seg.Vaddr && va < segEnd)
            {
                long delta = (long)(va - seg.Vaddr);
                long result = seg.Offset + delta;
                if (result >= 0 && result < RawBuffer.Length)
                    return result;
            }
        }
        return -1;
    }

    public void Dispose() { }
}

public sealed class ElfSegment
{
    public uint Type { get; init; }      // PT_LOAD = 1
    public uint Flags { get; init; }     // PF_X=1, PF_W=2, PF_R=4
    public long Offset { get; init; }    // p_offset — file offset
    public ulong Vaddr { get; init; }    // p_vaddr — virtual address
    public long Filesz { get; init; }    // p_filesz — size in file
    public long Memsz { get; init; }     // p_memsz — size in memory
    public bool IsExecutable { get; init; }
    public bool IsReadable { get; init; }
    public bool IsWritable { get; init; }
}
