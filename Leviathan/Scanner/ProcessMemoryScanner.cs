using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Leviathan.Scanner;

// Сканер пам’яті процесу через P/Invoke kernel32/ntdll.
// Призупиняє процес (NtSuspendProcess), зчитує всі committed memory regions (через VirtualQueryEx + ReadProcessMemory), відновлює процес (NtResumeProcess).
// Повертає по одному AesMemorySnapshot на кожен регіон — сканер викликається per-region, що дає коректне VA-mapping для RipRelative патернів.
public static class ProcessMemoryScanner
{
    private const int PROCESS_VM_READ = 0x0010;
    private const int PROCESS_QUERY_INFORMATION = 0x0400;
    private const int PROCESS_SUSPEND_RESUME = 0x0800;

    private const uint MEM_COMMIT = 0x00001000;
    private const uint MEM_FREE = 0x00010000;
    private const uint PAGE_NOACCESS = 0x01;
    private const uint PAGE_GUARD = 0x100;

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

    // Призупинити процес, зчитати всі committed memory regions, відновити процес. Повертає список AesMemorySnapshot — по одному на регіон.
    // Прогрес-репорт: (bytesRead, totalBytes) для UI-прогрес-бару.
    public static List<AesMemorySnapshot> SnapshotProcess(int processId, IProgress<(long bytesRead, long totalBytes)>? progress = null, CancellationToken ct = default)
    {
        var snapshots = new List<AesMemorySnapshot>();

        IntPtr hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_SUSPEND_RESUME, false, processId);

        if (hProcess == IntPtr.Zero)
            throw new UnauthorizedAccessException($"Не вдалося відкрити процес PID={processId}. Можливо, потрібні права адміністратора. Win32 error: {Marshal.GetLastWin32Error()}");

        try
        {
            uint suspendStatus = NtSuspendProcess(hProcess);
            bool wasSuspended = suspendStatus == 0;

            try
            {
                ct.ThrowIfCancellationRequested();
                long totalBytes = 0;
                long bytesRead = 0;
                var regions = new List<(IntPtr baseAddr, IntPtr size)>();
                IntPtr addr = IntPtr.Zero;
                var mbi = new MEMORY_BASIC_INFORMATION();
                IntPtr mbiSize = (IntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();

                while (VirtualQueryEx(hProcess, addr, ref mbi, mbiSize) != 0)
                {
                    ct.ThrowIfCancellationRequested();

                    if (mbi.State == MEM_COMMIT &&
                        (mbi.Protect & PAGE_NOACCESS) == 0 &&
                        (mbi.Protect & PAGE_GUARD) == 0 &&
                        mbi.RegionSize != IntPtr.Zero)
                    {
                        regions.Add((mbi.BaseAddress, mbi.RegionSize));
                        totalBytes += (long)mbi.RegionSize;
                    }

                    nint next = (nint)mbi.BaseAddress + (nint)mbi.RegionSize;

                    if (next <= (nint)addr)
                        break;

                    addr = (IntPtr)next;
                }

                progress?.Report((0, totalBytes));

                // Другий прохід: зчитати кожен регіон у byte[]
                string? processName = null;
                try
                {
                    using var p = Process.GetProcessById(processId);
                    processName = p.ProcessName;
                }
                catch { }

                foreach (var (baseAddr, size) in regions)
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

                    snapshots.Add(new AesMemorySnapshot(buffer, (ulong)(long)baseAddr)
                    {
                        ProcessId = processId,
                        ProcessName = processName
                    });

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

        return snapshots;
    }

    public static Task<List<AesMemorySnapshot>> SnapshotProcessAsync(int processId, IProgress<(long bytesRead, long totalBytes)>? progress = null, CancellationToken ct = default)
        => Task.Run(() => SnapshotProcess(processId, progress, ct), ct);
}
