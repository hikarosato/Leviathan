using System.Runtime.Intrinsics.X86;

namespace Leviathan.Scanner;

public static class CpuFeatures
{
    // SSE2 — baseline для x86-64 з 2003. Vector128<byte> → vpcmpeqb (16 байт/інстр.)
    public static bool HasSse2 => Sse2.IsSupported;

    // SSSE3 — PSHUFB (векторний table-lookup). Доступна майже на всіх x86-64 з 2008.
    // Використовується Vector128.Shuffle для майбутньої SIMD-гістограми.
    public static bool HasSsse3 => Ssse3.IsSupported;

    // AVX2 — Haswell 2013+, будь-який сучасний x86-64. Vector256<byte> → vpcmpeqb ymm (32 байт/інстр.)
    public static bool HasAvx2 => Avx2.IsSupported;

    // AVX-512BW — Ice Lake 2019+, Zen 4 2022+, Arrow Lake 2024+. Vector512<byte> → vpcmpeqb zmm (64 байт/інстр.)
    public static bool HasAvx512BW => Avx512BW.IsSupported;

    // BMI2 — PEXT/PDEP інструкції (Haswell 2013+). Для майбутнього bit-parallel histogram.
    // Зараз у коді не використовується, але вмикається автоматично, якщо потрібен буде PEXT.
    public static bool HasBmi2 => Bmi2.IsSupported;

    // POPCNT — окрема інструкція (SSE4.2, 2008+). BitOperations.PopCount використовує її автоматично.
    public static bool HasPopcnt => Popcnt.IsSupported;

    public static string SimdTier =>
        System.Runtime.Intrinsics.Vector512.IsHardwareAccelerated ? "AVX-512" :
        System.Runtime.Intrinsics.Vector256.IsHardwareAccelerated ? "AVX2" :
        System.Runtime.Intrinsics.Vector128.IsHardwareAccelerated ? "SSE2" : "Scalar";

    public static string Summary
    {
        get
        {
            int supported = 0;
            int total = 6;
            if (HasSse2) supported++;
            if (HasSsse3) supported++;
            if (HasAvx2) supported++;
            if (HasAvx512BW) supported++;
            if (HasBmi2) supported++;
            if (HasPopcnt) supported++;

            return $"{SimdTier} · {supported}/{total} інструкцій";
        }
    }
}
