#nullable enable
namespace Leviathan.Scanner;

/// <summary>
/// Тип патерну — визначає, як зчитувати байти ключа з місця знаходження.
/// </summary>
public enum PatternType
{
    StackDword,
    StackQword,
    RipRelativeLoad,
    RipRelativeLea
}

/// <summary>
/// Опис сигнатури для пошуку AES-256 ключа у виконуваному файлі.
/// </summary>
public sealed record AesPattern
{
    public required string Name { get; init; }
    public required string Pattern { get; init; }
    public int[] KeyOffsets { get; init; } = [];
    public int KeyChunkSize { get; init; } = 4;
    public PatternType Type { get; init; } = PatternType.StackDword;
    public int[]? RipDisplacementOffsets { get; init; }
    public int[]? RipInstructionEndOffsets { get; init; }
    public int RipReadSize { get; init; } = 16;
    public string EngineVersionRange { get; init; } = "UE 4.19+";
}

/// <summary>
/// Кандидат у AES-256 ключі, знайдений у бінарнику.
/// </summary>
public sealed class AesKeyCandidate
{
    public byte[] KeyBytes { get; set; } = new byte[32];
    public string KeyHex => Convert.ToHexString(KeyBytes);
    public long MatchOffset { get; set; }
    public string PatternName { get; set; } = "";
    public double Entropy { get; set; }
    public bool Verified { get; set; }
    public string VerificationNote { get; set; } = "";
    public bool IsKnownFalsePositive { get; set; }
    public bool FromRdataSection { get; set; }
    public ulong VirtualAddress { get; set; }

    public override string ToString() => $"0x{KeyHex} | entropy={Entropy:F4} | @{MatchOffset:X} | {PatternName}";
}
