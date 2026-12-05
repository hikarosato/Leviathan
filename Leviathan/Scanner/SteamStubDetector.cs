namespace Leviathan.Scanner;

public static class SteamStubDetector
{
    public enum SteamStubVersion
    {
        None,
        V1,
        V2,
        V30,
        V31,
        V312,
        V3Unknown,
        Unknown
    }

    public sealed record DetectionResult(SteamStubVersion Version, string Description, string UnpackerLink);

    public static readonly string SteamlessLink = "https://github.com/atom0s/Steamless/releases";
    public static readonly string SteamStubUnpackerLink = "https://illusory.dev/steamstubunpacker/";

    private static readonly byte[] V1Sig = [0x53, 0x51, 0x52, 0x56, 0x57, 0x55, 0x8B, 0xEC, 0x81, 0xEC, 0x00, 0x10, 0x00, 0x00];

    private static readonly byte[] V2Sig = [0x60, 0x81, 0xEC, 0x00, 0x10, 0x00, 0x00, 0xBE];

    private static readonly byte[] V3Sig = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55, 0x41, 0x50];

    private static readonly byte[] V3_0_Sig = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55, 0x41, 0x50];
    private static readonly byte[] V3_1_Sig = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55, 0x41, 0x50];
    private static readonly byte[] V3_1_2_Sig = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55, 0x41, 0x50];

    public static DetectionResult Detect(byte[] peBuffer, int entryPointRva, int imageBase)
    {
        if (entryPointRva < 0 || entryPointRva >= peBuffer.Length)
            return new DetectionResult(SteamStubVersion.None, "", "");

        // Спробуємо RVA→file offset через PE секції. Якщо не вдалося — використовуємо RVA як прямий offset.
        long entryOffset = RvaToFileOffset(peBuffer, entryPointRva);
        if (entryOffset < 0)
            entryOffset = entryPointRva;  // fallback: вважаємо що RVA = file offset

        if (entryOffset + 8 > peBuffer.Length)  // 8 = мінімальна сигнатура (V2/V1)
            return new DetectionResult(SteamStubVersion.None, "", "");

        ReadOnlySpan<byte> ep = peBuffer.AsSpan((int)entryOffset, Math.Min(20, peBuffer.Length - (int)entryOffset));

        if (ep.Length >= V3Sig.Length && ep[..V3Sig.Length].SequenceEqual(V3Sig))
        {
            var version = SteamStubVersion.V3Unknown;
            string desc = "SteamStub v3.x";

            if (ep.Length >= 16)
            {
                byte b15 = ep[15];
                byte b16 = ep.Length > 16 ? ep[16] : (byte)0;
                
                if (b15 == 0x41 || b15 == 0x48)
                { 
                    version = SteamStubVersion.V31;
                    desc = "SteamStub v3.1.x";
                }
                else if (b16 == 0x48 || b16 == 0x41)
                {
                    version = SteamStubVersion.V312;
                    desc = "SteamStub v3.1.2+";
                }
                else
                {
                    version = SteamStubVersion.V30;
                    desc = "SteamStub v3.0.0";
                }
            }

            return new DetectionResult(version, desc, SteamlessLink);
        }

        // v2.x
        if (ep.Length >= V2Sig.Length && ep[..V2Sig.Length].SequenceEqual(V2Sig))
            return new DetectionResult(SteamStubVersion.V2, "SteamStub v2.x", SteamlessLink);

        // v1.x
        if (ep.Length >= V1Sig.Length && ep[..V1Sig.Length].SequenceEqual(V1Sig))
            return new DetectionResult(SteamStubVersion.V1, "SteamStub v1.x", SteamlessLink);

        if (HasBindSection(peBuffer))
            return new DetectionResult(SteamStubVersion.Unknown, "SteamStub (невідома версія, наявна .bind секція)", SteamlessLink);

        return new DetectionResult(SteamStubVersion.None, "", "");
    }

    // Перевіряє наявність секції .bind — ознака SteamStub v3.
    private static bool HasBindSection(byte[] peBuffer)
    {
        if (peBuffer.Length < 0x40)
            return false;

        int peOffset = BitConverter.ToInt32(peBuffer, 0x3C);

        if (peOffset <= 0 || peOffset + 24 >= peBuffer.Length)
            return false;

        ushort numberOfSections = BitConverter.ToUInt16(peBuffer, peOffset + 6);
        ushort sizeOfOptionalHeader = BitConverter.ToUInt16(peBuffer, peOffset + 20);
        int sectionTableOffset = peOffset + 24 + sizeOfOptionalHeader;

        if (sectionTableOffset + numberOfSections * 40 > peBuffer.Length)
            return false;

        for (int i = 0; i < numberOfSections; i++)
        {
            int off = sectionTableOffset + i * 40;
            string name = System.Text.Encoding.ASCII.GetString(peBuffer, off, 8).TrimEnd('\0'); // Section name: 8 bytes ASCII

            if (name.Equals(".bind", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    // RVA → file offset конверсія для PE-файла.
    private static long RvaToFileOffset(byte[] peBuffer, int rva)
    {
        if (peBuffer.Length < 0x40)
            return -1;

        int peOffset = BitConverter.ToInt32(peBuffer, 0x3C);

        if (peOffset <= 0 || peOffset + 24 >= peBuffer.Length)
            return -1;

        ushort numberOfSections = BitConverter.ToUInt16(peBuffer, peOffset + 6);
        ushort sizeOfOptionalHeader = BitConverter.ToUInt16(peBuffer, peOffset + 20);
        int sectionTableOffset = peOffset + 24 + sizeOfOptionalHeader;

        if (sectionTableOffset + numberOfSections * 40 > peBuffer.Length)
            return -1;

        for (int i = 0; i < numberOfSections; i++)
        {
            int off = sectionTableOffset + i * 40;
            uint virtualAddress = BitConverter.ToUInt32(peBuffer, off + 12);
            uint virtualSize = BitConverter.ToUInt32(peBuffer, off + 8);
            uint sizeOfRawData = BitConverter.ToUInt32(peBuffer, off + 16);
            uint pointerToRawData = BitConverter.ToUInt32(peBuffer, off + 20);

            uint size = Math.Max(virtualSize, sizeOfRawData);

            if ((uint)rva >= virtualAddress && (uint)rva < virtualAddress + size)
            {
                long delta = rva - virtualAddress;
                return pointerToRawData + delta;
            }
        }

        return -1;
    }
}
