using System.Diagnostics.CodeAnalysis;

namespace Leviathan.Scanner;

// Один регіон пам'яті у multi-region джерелі. Characteristics визначає, чи це код (.text),
// чи дані (.rdata). За замовчуванням 0x60000020 = CODE | EXECUTE | READ (як у .text).
public sealed record MemoryRegion(ulong BaseAddress, byte[] Buffer, uint Characteristics = 0x60000020);

// Розширення IBinarySource для джерел, що тримають кілька регіонів одночасно (live process memory або .dmp). Дозволяє cross-region VA-resolution для RIP-відносних патернів:
// код у .text (один регіон) може посилатися на дані у .rdata (інший регіон).
public interface IRegionedSource : IBinarySource
{
    IReadOnlyList<MemoryRegion> Regions { get; }

    // Знаходить буфер і локальний offset для заданого VA серед усіх регіонів. Повертає false, якщо VA не в жодному регіоні.
    bool TryResolveVa(ulong va, [NotNullWhen(true)] out byte[]? buffer, out long offset);
}

// Multi-region джерело: тримає список (BaseAddress, byte[]) регіонів, надає єдиний IBinarySource для AesKeyScannerService. Cross-region VaToFileOffset/TryResolveVa шукають по всіх регіонах.
// ProcessMemoryScanner.SnapshotProcess повертає UnifiedMemorySource замість List<AesMemorySnapshot>. DumpFileReader.ReadDumpUnifiedAsync — аналогічно для .dmp.
// Для AesPeFile (один PE-файл) і AesMemorySnapshot (один регіон) залишається старий однобуферний шлях — вони не реалізують IRegionedSource, сканер використовує існуючий single-buffer API.
public sealed class UnifiedMemorySource : IRegionedSource
{
    private readonly MemoryRegion[] _regions;
    private readonly AesPeSection[] _sections;

    public UnifiedMemorySource(IEnumerable<MemoryRegion> regions, int? processId = null, string? processName = null)
    {
        _regions = regions?.ToArray() ?? throw new ArgumentNullException(nameof(regions));
        ProcessId = processId;
        ProcessName = processName;
        _sections = new AesPeSection[_regions.Length];

        for (int i = 0; i < _regions.Length; i++)
        {
            var r = _regions[i];
            _sections[i] = new AesPeSection
            {
                Name = $"region_{i}",
                VirtualSize = (uint)r.Buffer.Length,
                VirtualAddress = (uint)(r.BaseAddress & 0xFFFFFFFF),
                SizeOfRawData = (uint)r.Buffer.Length,
                PointerToRawData = 0,           // кожен регіон — власний буфер, починаємо з 0
                Characteristics = r.Characteristics
            };
        }
    }

    public int? ProcessId { get; }
    public string? ProcessName { get; }

    public long Size
    {
        get
        {
            long total = 0;

            for (int i = 0; i < _regions.Length; i++)
                total += _regions[i].Buffer.LongLength;

            return total;
        }
    }

    public IReadOnlyList<MemoryRegion> Regions => _regions;

    // IBinarySource. RawBuffer для multi-region — неоднозначний.
    // Повертаємо перший регіон (або порожній масив), щоб не ламати наявний single-buffer API.
    // AesKeyScannerService для IRegionedSource використовує Regions напряму, а не RawBuffer.
    public byte[] RawBuffer => _regions.Length > 0 ? _regions[0].Buffer : [];

    public IEnumerable<AesPeSection> ScannableSections => _sections;

    // Для multi-region «file offset» неоднозначний. Інтерпретуємо як offset у першому регіоні. Використовується рідко (у сканері для IRegionedSource інший шлях).
    public ulong FileOffsetToVa(long fileOffset)
    {
        if (_regions.Length == 0 || fileOffset < 0 || fileOffset >= _regions[0].Buffer.LongLength)
            return 0;

        return _regions[0].BaseAddress + (ulong)fileOffset;
    }

    // Повертає локальний offset у буфері того регіону, що містить VA.
    // Caller має сам вирішити, з якого буфера читати — краще використовувати TryResolveVa.
    public long VaToFileOffset(ulong va)
    {
        for (int i = 0; i < _regions.Length; i++)
        {
            var r = _regions[i];
            ulong regionEnd = r.BaseAddress + (ulong)r.Buffer.LongLength;

            if (va >= r.BaseAddress && va < regionEnd)
                return (long)(va - r.BaseAddress);
        }
        return -1;
    }

    // Cross-region VA resolution: повертає буфер + локальний offset для заданого VA.
    public bool TryResolveVa(ulong va, [NotNullWhen(true)] out byte[]? buffer, out long offset)
    {
        for (int i = 0; i < _regions.Length; i++)
        {
            var r = _regions[i];
            ulong regionEnd = r.BaseAddress + (ulong)r.Buffer.LongLength;

            if (va >= r.BaseAddress && va < regionEnd)
            {
                buffer = r.Buffer;
                offset = (long)(va - r.BaseAddress);
                return true;
            }
        }

        buffer = null;
        offset = 0;
        return false;
    }
}
