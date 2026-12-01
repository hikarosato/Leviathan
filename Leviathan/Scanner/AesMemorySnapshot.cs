namespace Leviathan.Scanner;

// Використовується для memory scan: замість PE-парсингу, працює з byte[] + базова адреса.
// Одна віртуальна секція покриває весь буфер — сканер пройде по всій пам’яті як по одному блоку.
public sealed class AesMemorySnapshot(byte[] buffer, ulong baseAddress) : IBinarySource
{
    public byte[] RawBuffer { get; } = buffer ?? throw new ArgumentNullException(nameof(buffer));
    public ulong BaseAddress { get; } = baseAddress;
    public long Size => RawBuffer.Length;
    public int? ProcessId { get; init; }
    public string? ProcessName { get; init; }

    public IEnumerable<AesPeSection> ScannableSections
    {
        get
        {
            yield return new AesPeSection
            {
                Name = "memory",
                VirtualSize = (uint)RawBuffer.Length,
                VirtualAddress = (uint)(BaseAddress & 0xFFFFFFFF),  // для VA-mapping не використовується напряму
                SizeOfRawData = (uint)RawBuffer.Length,
                PointerToRawData = 0,
                Characteristics = 0x60000020  // CODE | EXECUTE | READ (умовно)
            };
        }
    }

    public ulong FileOffsetToVa(long fileOffset)
        => BaseAddress + (ulong)fileOffset;

    public long VaToFileOffset(ulong va)
    {
        if (va < BaseAddress) return -1;
        long delta = (long)(va - BaseAddress);
        return delta >= 0 && delta < RawBuffer.Length ? delta : -1;
    }
}
