using System.Runtime.CompilerServices;

namespace Leviathan.Scanner;

// NFL1 XOR-obfuscated key extractor. Логіка  AESDumpster WASM:
// 1. Знайти DwordArray Function — function-level патерн з LEA+CALL+LEA+LEA+JMP.
// 2. Скопіювати 128 байт від знайденого offset.
// 3. Сканувати на LEA rip-relative (48 8D ?? ModRM&0xC7==0x05).
// 4. Витягнути disp32 з кожного LEA → target VA.
// 5. Прочитати 32 байти з target VA → obfuscated key.
// 6. Знайти XOR mask table (nearby .rdata, 8 × 4 байти).
// 7. realKey[i] = obfuscatedKey[i] ^ xorMask[i].
//
// Підтримує обидва типи джерел:
//   - Single-buffer (AesPeFile, AesElfFile): через FileOffsetToVa/VaToFileOffset.
//   - Multi-region (UnifiedMemorySource): через TryResolveVa для cross-region VA-resolution.
public static class Nfl1KeyExtractor
{
    private const string DwordArrayPattern = "? ? ? ? 48 ? ? ? 48 8D ? ? ? ? ? E8 ? ? ? ? 48 8D ? ? ? ? ? 48 8D ? ? ? ? ? 48 ? ? ? E9 ?";

    private const int FunctionCopySize = 128;
    private const int MaxLeaInstructions = 8;

    public sealed record XorCandidate(byte[] KeyBytes, long MatchOffset, ulong VirtualAddress, string PatternName);

    public static List<XorCandidate> Extract(IBinarySource source, HashSet<string>? existingKeys = null, CancellationToken ct = default)
    {
        existingKeys ??= [with(StringComparer.OrdinalIgnoreCase)];

        if (source is IRegionedSource regioned)
            return ExtractMultiRegion(regioned, existingKeys, ct);
        else
            return ExtractSingleBuffer(source, existingKeys, ct);
    }

    private static List<XorCandidate> ExtractSingleBuffer(IBinarySource source, HashSet<string> existingKeys, CancellationToken ct)
    {
        var results = new List<XorCandidate>();
        var buffer = source.RawBuffer;

        if (buffer.Length == 0)
            return results;

        var sections = source.ScannableSections.ToList();

        if (sections.Count == 0)
            return results;

        var patterns = new List<AesPattern>
        {
            new() { Name = "NFL1-DwordArray-Function", EngineVersionRange = "Custom", Pattern = DwordArrayPattern, Type = PatternType.StackDword }
        };

        var matches = FastPatternScan.FindAll(buffer, sections, patterns, ct: ct);

        foreach (var m in matches)
        {
            ct.ThrowIfCancellationRequested();
            var leaTargets = FindLeaRipRelativeTargetsSingle(buffer, m.Offset, source);

            if (leaTargets.Count < 2)
                continue;

            ulong matchVa = source.FileOffsetToVa(m.Offset);

            for (int i = 0; i < leaTargets.Count && i < MaxLeaInstructions; i++)
            {
                for (int j = 0; j < leaTargets.Count && j < MaxLeaInstructions; j++)
                {
                    if (i == j)
                        continue;

                    var keyCandidate = TryXorDeobfuscateSingle(source, leaTargets[i], leaTargets[j]);

                    if (keyCandidate is not null)
                    {
                        var keyHex = Convert.ToHexString(keyCandidate).ToLowerInvariant();

                        if (existingKeys.Add(keyHex))
                        {
                            results.Add(new XorCandidate(keyCandidate, m.Offset, matchVa, "NFL1-XOR-deobfuscated"));
                        }
                    }
                }
            }
        }

        return results;
    }

    // Сканує 128 байт від funcOffset на LEA [rip+disp32]. Повертає target VA кожного LEA.
    private static List<ulong> FindLeaRipRelativeTargetsSingle(byte[] buffer, long funcOffset, IBinarySource source)
    {
        var targets = new List<ulong>();
        long end = Math.Min(funcOffset + FunctionCopySize, buffer.LongLength);

        for (long i = funcOffset; i + 7 <= end; i++)
        {
            if (buffer[i] != 0x48 || buffer[i + 1] != 0x8D)
                continue;

            byte modrm = buffer[i + 2];

            if ((modrm & 0xC7) != 0x05)
                continue;

            int disp32 = BitConverter.ToInt32(buffer, (int)(i + 3));
            ulong instrEndVa = source.FileOffsetToVa(i + 7);

            if (instrEndVa == 0)
                continue;

            targets.Add(instrEndVa + (ulong)(long)disp32);
        }

        return targets;
    }

    // Читає 32 байти з keyVa + 32 з maskVa, XOR-не. Використовує single-buffer VaToFileOffset.
    private static byte[]? TryXorDeobfuscateSingle(IBinarySource source, ulong keyVa, ulong maskVa)
    {
        long keyOff = source.VaToFileOffset(keyVa);
        long maskOff = source.VaToFileOffset(maskVa);

        if (keyOff < 0 || maskOff < 0)
            return null;

        var buffer = source.RawBuffer;

        if (keyOff + 32 > buffer.LongLength || maskOff + 32 > buffer.LongLength)
            return null;

        var obfuscated = new byte[32];
        var mask = new byte[32];
        Array.Copy(buffer, keyOff, obfuscated, 0, 32);
        Array.Copy(buffer, maskOff, mask, 0, 32);
        return XorAndValidate(obfuscated, mask);
    }

    private static List<XorCandidate> ExtractMultiRegion(IRegionedSource source, HashSet<string> existingKeys, CancellationToken ct)
    {
        var results = new List<XorCandidate>();

        if (source.Regions.Count == 0)
            return results;

        var regions = BuildScanRegions(source);
        var patterns = new List<AesPattern>
        {
            new() { Name = "NFL1-DwordArray-Function", EngineVersionRange = "Custom", Pattern = DwordArrayPattern, Type = PatternType.StackDword }
        };

        var matches = FastPatternScan.FindAll(regions, patterns, ct: ct);

        foreach (var m in matches)
        {
            ct.ThrowIfCancellationRequested();

            int regionIdx = m.SectionIndex;

            if (regionIdx < 0 || regionIdx >= regions.Length)
                continue;

            var region = regions[regionIdx];
            var regionBuffer = region.Buffer;
            ulong regionBase = region.BaseAddress;

            // Шукаємо LEA [rip+disp32] у 128 байтах від m.Offset у цьому регіоні
            var leaTargets = FindLeaRipRelativeTargetsMulti(regionBuffer, m.Offset, regionBase);

            if (leaTargets.Count < 2)
                continue;

            ulong matchVa = regionBase + (ulong)m.Offset;

            // Пробуємо кожну пару (keyVa, maskVa)
            for (int i = 0; i < leaTargets.Count && i < MaxLeaInstructions; i++)
            {
                for (int j = 0; j < leaTargets.Count && j < MaxLeaInstructions; j++)
                {
                    if (i == j)
                        continue;

                    var keyCandidate = TryXorDeobfuscateMulti(source, leaTargets[i], leaTargets[j]);

                    if (keyCandidate is not null)
                    {
                        var keyHex = Convert.ToHexString(keyCandidate).ToLowerInvariant();

                        if (existingKeys.Add(keyHex))
                        {
                            results.Add(new XorCandidate(keyCandidate, m.Offset, matchVa, "NFL1-XOR-deobfuscated"));
                        }
                    }
                }
            }
        }

        return results;
    }

    // Сканує 128 байт у regionBuffer на LEA [rip+disp32]. regionBase — VA початку цього буфера.
    private static List<ulong> FindLeaRipRelativeTargetsMulti(byte[] regionBuffer, long funcOffset, ulong regionBase)
    {
        var targets = new List<ulong>();
        long end = Math.Min(funcOffset + FunctionCopySize, regionBuffer.LongLength);

        for (long i = funcOffset; i + 7 <= end; i++)
        {
            if (regionBuffer[i] != 0x48 || regionBuffer[i + 1] != 0x8D)
                continue;

            byte modrm = regionBuffer[i + 2];

            if ((modrm & 0xC7) != 0x05)
                continue;

            if (i + 7 > regionBuffer.LongLength)
                continue;

            int disp32 = BitConverter.ToInt32(regionBuffer, (int)(i + 3));
            // RIP = VA байту після LEA інструкції (7 байт: 48 8D ModRM disp32)
            ulong rip = regionBase + (ulong)(i + 7);
            targets.Add(rip + (ulong)(long)disp32);
        }

        return targets;
    }

    // Читає 32 байти з keyVa + 32 з maskVa, XOR-не. Використовує TryResolveVa для cross-region.
    private static byte[]? TryXorDeobfuscateMulti(IRegionedSource source, ulong keyVa, ulong maskVa)
    {
        if (!source.TryResolveVa(keyVa, out var keyBuf, out long keyOff))
            return null;

        if (!source.TryResolveVa(maskVa, out var maskBuf, out long maskOff))
            return null;

        if (keyBuf is null || maskBuf is null)
            return null;

        if (keyOff + 32 > keyBuf!.LongLength || maskOff + 32 > maskBuf!.LongLength)
            return null;

        var obfuscated = new byte[32];
        var mask = new byte[32];
        Array.Copy(keyBuf, keyOff, obfuscated, 0, 32);
        Array.Copy(maskBuf, maskOff, mask, 0, 32);
        return XorAndValidate(obfuscated, mask);
    }

    // XOR обфускованого ключа з маскою. Перевіряє, що результат не нуль/не константа.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static byte[]? XorAndValidate(byte[] obfuscated, byte[] mask)
    {
        var realKey = new byte[32];

        for (int i = 0; i < 32; i++)
            realKey[i] = (byte)(obfuscated[i] ^ mask[i]);

        bool allZero = true;

        for (int i = 0; i < 32; i++)
        {
            if (realKey[i] != 0)
            {
                allZero = false;
                break;
            }
        }

        if (allZero)
            return null;

        bool allSame = true;

        for (int i = 1; i < 32; i++)
        {
            if (realKey[i] != realKey[0])
            {
                allSame = false;
                break;
            }
        }

        if (allSame)
            return null;

        return realKey;
    }

    // Будує ScanRegion[] для IRegionedSource (аналог AesKeyScannerService.BuildScanRegions).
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
}
