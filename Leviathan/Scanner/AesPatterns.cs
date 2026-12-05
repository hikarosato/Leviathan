namespace Leviathan.Scanner;

public static class AesPatterns
{
    public static AesPattern Legacy0 { get; } = new()
    {
        Name = "Legacy-C7-8x-disp32-middle",
        EngineVersionRange = "UE 4.19 - 5.3",
        Pattern = "C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ?",
        KeyOffsets = [3, 10, 17, 24, 35, 42, 49, 56],
        KeyChunkSize = 4,
        Type = PatternType.StackDword
    };

    public static AesPattern Legacy1 { get; } = new()
    {
        Name = "Legacy-C7-8x-disp8",
        EngineVersionRange = "UE 4.19 - 5.3",
        Pattern = "C7 ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ?",
        KeyOffsets = [2, 9, 16, 23, 30, 37, 44, 51],
        KeyChunkSize = 4,
        Type = PatternType.StackDword
    };

    public static AesPattern Legacy2 { get; } = new()
    {
        Name = "Legacy-C7-8x-rex-middle",
        EngineVersionRange = "UE 4.19 - 5.3",
        Pattern = "C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? 48 ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ?",
        KeyOffsets = [3, 10, 21, 28, 35, 42, 49, 56],
        KeyChunkSize = 4,
        Type = PatternType.StackDword
    };

    public static AesPattern Legacy3 { get; } = new()
    {
        Name = "Legacy-C7-8x-ret-trailer",
        EngineVersionRange = "UE 4.19 - 5.3",
        Pattern = "C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? ? C7 ? ? ? ? ? C3",
        KeyOffsets = [51, 45, 38, 31, 24, 17, 10, 3],
        KeyChunkSize = 4,
        Type = PatternType.StackDword
    };

    public static AesPattern Legacy1b { get; } = new()
    {
        Name = "Legacy-C7-8x-movups-middle",
        EngineVersionRange = "UE 4.19 - 5.3",
        Pattern = "C7 45 ? ? ? ? ? C7 45 ? ? ? ? ? C7 45 ? ? ? ? ? C7 45 ? ? ? ? ? 0F 10 45 ? C7 45 ? ? ? ? ? C7 45 ? ? ? ? ? C7 45 ? ? ? ? ? C7 45 ? ? ? ? ?",
        KeyOffsets = [3, 10, 17, 24, 35, 42, 49, 56],
        KeyChunkSize = 4,
        Type = PatternType.StackDword
    };

    public static AesPattern Legacy4 { get; } = new()
    {
        Name = "Legacy-RCX-array-forward",
        EngineVersionRange = "UE 4.19 - 5.8",
        Pattern = "C7 01 ? ? ? ? C7 41 04 ? ? ? ? C7 41 08 ? ? ? ? C7 41 0C ? ? ? ? C7 41 10 ? ? ? ? C7 41 14 ? ? ? ? C7 41 18 ? ? ? ? C7 41 1C ? ? ? ? C3",
        KeyOffsets = [2, 9, 16, 23, 30, 37, 44, 51],
        KeyChunkSize = 4,
        Type = PatternType.StackDword
    };

    public static AesPattern Legacy5 { get; } = new()
    {
        Name = "Legacy-RCX-array-reversed",
        EngineVersionRange = "UE 4.19 - 5.8",
        Pattern = "C7 41 1C ? ? ? ? C7 41 18 ? ? ? ? C7 41 14 ? ? ? ? C7 41 10 ? ? ? ? C7 41 0C ? ? ? ? C7 41 08 ? ? ? ? C7 41 04 ? ? ? ? C7 01 ? ? ? ? C3",
        KeyOffsets = [51, 45, 38, 31, 24, 17, 10, 3],
        KeyChunkSize = 4,
        Type = PatternType.StackDword
    };

    public static AesPattern Modern5 { get; } = new()
    {
        Name = "Modern-mov-rax-imm64-disp8",
        EngineVersionRange = "UE 5.4 - 5.8",
        Pattern = "48 B8 ? ? ? ? ? ? ? ? 48 89 44 24 ? 48 B8 ? ? ? ? ? ? ? ? 48 89 44 24 ? 48 B8 ? ? ? ? ? ? ? ? 48 89 44 24 ? 48 B8 ? ? ? ? ? ? ? ? 48 89 44 24 ?",
        KeyOffsets = [2, 17, 32, 47],
        KeyChunkSize = 8,
        Type = PatternType.StackQword
    };

    public static AesPattern Modern6 { get; } = new()
    {
        Name = "Modern-mov-rax-imm64-disp32",
        EngineVersionRange = "UE 5.4 - 5.8",
        Pattern = "48 B8 ? ? ? ? ? ? ? ? 48 89 84 24 ? ? ? ? 48 B8 ? ? ? ? ? ? ? ? 48 89 84 24 ? ? ? ? 48 B8 ? ? ? ? ? ? ? ? 48 89 84 24 ? ? ? ? 48 B8 ? ? ? ? ? ? ? ? 48 89 84 24 ? ? ? ?",
        KeyOffsets = [2, 20, 38, 56],
        KeyChunkSize = 8,
        Type = PatternType.StackQword
    };

    public static AesPattern Modern7 { get; } = new()
    {
        Name = "Modern-movdqu-xmm-rip-relative",
        EngineVersionRange = "UE 5.4 - 5.8",
        Pattern = "F3 0F 6F 05 ? ? ? ? F3 0F 7F 44 24 ? F3 0F 6F 05 ? ? ? ? F3 0F 7F 44 24 ?",
        Type = PatternType.RipRelativeLoad,
        RipDisplacementOffsets = [4, 18],
        RipInstructionEndOffsets = [8, 22],
        RipReadSize = 16
    };

    public static AesPattern Modern7Movaps { get; } = new()
    {
        Name = "Modern-movaps-xmm-rip-relative",
        EngineVersionRange = "UE 5.4 - 5.8",
        Pattern = "0F 28 05 ? ? ? ? 0F 11 47 10 0F 28 05 ? ? ? ? 0F 11 07 C3",
        Type = PatternType.RipRelativeLoad,
        RipDisplacementOffsets = [14, 3],
        RipInstructionEndOffsets = [18, 7],
        RipReadSize = 16
    };

    public static AesPattern Modern8 { get; } = new()
    {
        Name = "Modern-lea-rax-rip-movq-chain",
        EngineVersionRange = "UE 5.4 - 5.8",
        Pattern = "48 8D 05 ? ? ? ? 48 8B 08 48 89 0E 48 8B 48 08 48 89 4E 08 48 8B 48 10 48 89 4E 10 48 8B 48 18 48 89 4E 18",
        Type = PatternType.RipRelativeLea,
        RipDisplacementOffsets = [3],
        RipInstructionEndOffsets = [7],
        RipReadSize = 32
    };

    public static IReadOnlyList<AesPattern> All { get; } =
    [
        Legacy0, Legacy1, Legacy1b, Legacy2, Legacy3, Legacy4, Legacy5,
        Modern5, Modern6, Modern7, Modern7Movaps, Modern8
    ];

    public static IReadOnlyList<AesPattern> ModernOnly { get; } =
    [
        Modern5, Modern6, Modern7, Modern7Movaps, Modern8
    ];

    public static IReadOnlyList<AesPattern> LegacyOnly { get; } =
    [
        Legacy0, Legacy1, Legacy1b, Legacy2, Legacy3, Legacy4, Legacy5
    ];

    public static readonly HashSet<string> KnownFalsePositives =
    [
        with(StringComparer.OrdinalIgnoreCase),
        "FFD9FFD9FFD9FFD9FFD9FFD9FFD9FFD9FFD9FFD9FFD9FFD9FFD9FFD9FFD9FFD9",
        "67E6096A85AE67BB72F36E3C3AF54FA57F520E518C68059BABD9831F19CDE05B",
        "D89E05C107D57C3617DD703039590EF7310BC0FF11155868A78FF964A44FFABE",
        "9A99593F9A99593F0AD7633F52B8BE3FE17A543FCDCC4C3D4260E53BAE47A13F",
        "6F168073B9B21449D742241700068ADABC306FA9AA3831164DEE8DE34E0EFBB0",
        "0AD7633FCDCC4C3DCDCCCC3D52B8BE3F9A99593F9A99593FC9767E3FE17A543F",
        "168073C7B21449C7430C00064310BC304314AA3843184DEE431C4E0E83C4205B",
        "E6096AC7AE67BBC7430C3AF543107F5243148C684318ABD9431C19CD436C2000",
        "9E05C1C7D57C36C7430C39594310310B431411154318A78F431CA44F436C1C00",
        "9E05C1C7D57C36C7DD7030C7590EF7C70BC0FFC7155868C78FF964C7A44FFABE",
        "168073C7B21449C7422417C7068ADAC7306FA9C7383116C7EE8DE3C74E0EFBB0",
        "0AD7633FCDCC4C3D00C742143DC742183FC7421C3FC742203FC742247E3FC742",
        "0000803F0AD7A33E0AD7633F52B8BE3FE17A543FCDCC4C3D4260E53B54AE47A1",
        "0AD7A33E0AD7633F52B8BE3FE17A543FCDCC4C3D4260E53BAE47A13F58583934",
        "0AD7A33E0AD7633F52B8BE3FE17A543FCDCC4C3D4260E53BAE47A13F38583934",
        "0000803F0AD7A33E0AD7633F52B8BE3FE17A543FCDCC4C3D4260E53B34AE47A1",
        "0000803F0000803F0AD7A33E0AD7633F52B8BE3FE17A543FCDCC4C3D2C4260E5",
        "0AD7633F52B8BE3FE17A543FCDCC4C3D4260E53BAE47A13F5839343C4CC9767E",
        "0AD7633F52B8BE3FE17A543FCDCC4C3D4260E53BAE47A13F5839343C4CC9767E",
        "07D57C3617DD703039590EF7310BC0FF11155868A78FF964A44FFABE6C1C0000",
        "85AE67BB72F36E3C3AF54FA57F520E518C68059BABD9831F19CDE05B6C200000",
        "E6096AC7AE67BBC7F36E3CC7F54FA5C7520E51C768059BC7D9831FC719CDE05B",
        "0AD7A33E0AD7633F52B8BE3FE17A543FCDCC4C3D4260E53BAE47A13F3C583934",
        "E4D6E74FE4D667500044AC47926595380080DC43000A9B46000080BF000080BF",
        "D04C8F7D71ECC047D8A60970FBA31C9E9EC1250BBBF6459AC480947212E1DB8C"
    ];
}
