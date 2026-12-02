using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Leviathan.Scanner;

// Сканер пам'яті процесу через P/Invoke kernel32/ntdll.
// Призупиняє процес (NtSuspendProcess), зчитує лише MEM_IMAGE регіони (завантажені PE-образи: EXE + DLL), відновлює процес (NtResumeProcess).
// Повертає UnifiedMemorySource з усіма регіонами — сканер робить cross-region VA-resolution для RIP-відносних патернів Modern7/8.
// Фільтр MEM_IMAGE зменшує зчитуваний об’єм з 4–8 GiB до 100–500 MiB (тільки завантажені PE-образи).
// Heap, stacks, memory-mapped files — пропускаються, бо AES-ключі UE там гарантовано не живуть (вони в .text як патерн + в .rdata як дані).
public static class ProcessMemoryScanner
{
    private const int PROCESS_VM_READ = 0x0010;
    private const int PROCESS_QUERY_INFORMATION = 0x0400;
    private const int PROCESS_SUSPEND_RESUME = 0x0800;

    private const uint MEM_COMMIT = 0x00001000;
    private const uint MEM_IMAGE = 0x1000000;     // завантажений PE-образ (EXE/DLL)
    private const uint PAGE_NOACCESS = 0x01;
    private const uint PAGE_GUARD = 0x100;

    // Execution protections
    private const uint PAGE_EXECUTE = 0x10;
    private const uint PAGE_EXECUTE_READ = 0x20;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;
    private const uint PAGE_EXECUTE_WRITECOPY = 0x80;

    // Data protections
    private const uint PAGE_READONLY = 0x02;
    private const uint PAGE_READWRITE = 0x04;
    private const uint PAGE_WRITECOPY = 0x08;

    private const uint EXECUTABLE_MASK = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                         PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    private const uint READABLE_MASK = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                       PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer,
        IntPtr dwSize, out IntPtr lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress,
        ref MEMORY_BASIC_INFORMATION lpBuffer, IntPtr dwLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll", SetLastError = true)]
    private static extern uint NtSuspendProcess(IntPtr hProcess);

    [DllImport("ntdll.dll", SetLastError = true)]
    private static extern uint NtResumeProcess(IntPtr hProcess);

    public sealed record ProcessInfo(int Id, string Name, long WorkingSetBytes, string? MainWindowTitle);

    public static List<ProcessInfo> GetProcesses()
    {
        var result = new List<ProcessInfo>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                long ws = 0;
                try { ws = p.WorkingSet64; } catch { }
                string? title = null;
                try { title = p.MainWindowTitle; } catch { }
                result.Add(new ProcessInfo(p.Id, p.ProcessName, ws, title));
            }
            catch { /* пропустити процеси, до яких нема доступу */ }
            finally { try { p.Dispose(); } catch { } }
        }

        return [.. result.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Id)];
    }

    // Призупинити процес, зчитати MEM_IMAGE регіони, відновити процес.
    // Прогрес-репорт: (bytesRead, totalBytes) для UI-прогрес-бару.
    // Повертає UnifiedMemorySource з усіма зчитаними регіонами (code + readonly data).
    public static UnifiedMemorySource SnapshotProcess(int processId, IProgress<(long bytesRead, long totalBytes)>? progress = null, CancellationToken ct = default)
    {
        IntPtr hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_SUSPEND_RESUME, false, processId);

        if (hProcess == IntPtr.Zero)
            throw new UnauthorizedAccessException($"Не вдалося відкрити процес PID={processId}. Можливо, потрібні права адміністратора. Win32 error: {Marshal.GetLastWin32Error()}");

        var regions = new List<MemoryRegion>();
        string? processName = null;
        try
        {
            try
            {
                using var p = Process.GetProcessById(processId);
                processName = p.ProcessName;
            }
            catch { }

            uint suspendStatus = NtSuspendProcess(hProcess);
            bool wasSuspended = suspendStatus == 0;

            try
            {
                ct.ThrowIfCancellationRequested();
                long totalBytes = 0;
                long bytesRead = 0;
                var regionInfos = new List<(IntPtr baseAddr, IntPtr size, uint protect)>();
                IntPtr addr = IntPtr.Zero;
                var mbi = new MEMORY_BASIC_INFORMATION();
                IntPtr mbiSize = (IntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();

                while (VirtualQueryEx(hProcess, addr, ref mbi, mbiSize) != 0)
                {
                    ct.ThrowIfCancellationRequested();

                    // Фільтр MEM_IMAGE + committed + readable (не NOACCESS, не GUARD).
                    // Включає .text (EXECUTE_READ), .rdata (READONLY), .data (READWRITE) усіх PE-модулів.
                    // Виключає heap (MEM_PRIVATE), memory-mapped files (MEM_MAPPED), stacks, TLS.
                    if (mbi.State == MEM_COMMIT &&
                        mbi.Type == MEM_IMAGE &&
                        (mbi.Protect & READABLE_MASK) != 0 &&
                        (mbi.Protect & PAGE_NOACCESS) == 0 &&
                        (mbi.Protect & PAGE_GUARD) == 0 &&
                        mbi.RegionSize != IntPtr.Zero)
                    {
                        regionInfos.Add((mbi.BaseAddress, mbi.RegionSize, mbi.Protect));
                        totalBytes += (long)mbi.RegionSize;
                    }

                    nint next = (nint)mbi.BaseAddress + (nint)mbi.RegionSize;

                    if (next <= (nint)addr)
                        break;

                    addr = (IntPtr)next;
                }

                progress?.Report((0, totalBytes));

                // Другий прохід: зчитати кожен регіон у byte[]
                foreach (var (baseAddr, size, protect) in regionInfos)
                {
                    ct.ThrowIfCancellationRequested();

                    int regionSize = (int)(long)size;
                    if (regionSize <= 0) continue;

                    byte[] buffer;
                    try
                    {
                        buffer = new byte[regionSize];
                    }
                    catch (OutOfMemoryException) { continue; }  // пропустити занадто великі регіони

                    if (!ReadProcessMemory(hProcess, baseAddr, buffer, (IntPtr)regionSize, out _))
                        continue;  // пропустити регіони, що не читаються

                    // Characteristics: код (.text) = CODE|EXECUTE|READ, дані (.rdata/.data) = INITIALIZED_DATA|READ.
                    uint characteristics = (protect & EXECUTABLE_MASK) != 0
                        ? 0x60000020u    // CODE | EXECUTE | READ
                        : 0x40000040u;   // INITIALIZED_DATA | READ

                    regions.Add(new MemoryRegion((ulong)(long)baseAddr, buffer, characteristics));

                    bytesRead += regionSize;
                    progress?.Report((bytesRead, totalBytes));
                }
            }
            finally
            {
                if (wasSuspended)
                {
                    uint resumeStatus = NtResumeProcess(hProcess);

                    if (resumeStatus != 0)
                        Debug.WriteLine($"NtResumeProcess failed with status: 0x{resumeStatus:X8}");
                }
            }
        }
        finally
        {
            if (!CloseHandle(hProcess))
                Debug.WriteLine($"CloseHandle failed. Error: {Marshal.GetLastWin32Error()}");
        }

        return new UnifiedMemorySource(regions, processId, processName);
    }

    public static Task<UnifiedMemorySource> SnapshotProcessAsync(int processId, IProgress<(long bytesRead, long totalBytes)>? progress = null, CancellationToken ct = default)
        => Task.Run(() => SnapshotProcess(processId, progress, ct), ct);
}
