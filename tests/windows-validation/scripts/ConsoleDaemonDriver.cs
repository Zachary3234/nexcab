using System;
using System.Runtime.InteropServices;
using System.Text;

public static class ConsoleDaemonDriver
{
    const uint GENERIC_READ = 0x80000000;
    const uint GENERIC_WRITE = 0x40000000;
    const uint FILE_SHARE_READ = 1;
    const uint FILE_SHARE_WRITE = 2;
    const uint OPEN_ALWAYS = 4;
    const uint FILE_ATTRIBUTE_NORMAL = 0x80;
    const uint CREATE_NEW_PROCESS_GROUP = 0x200;
    const uint SYNCHRONIZE = 0x00100000;
    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    const uint INFINITE = 0xFFFFFFFF;
    const uint CTRL_BREAK_EVENT = 1;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public uint dwProcessId, dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcess(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] static extern bool AllocConsole();
    [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll")] static extern bool AttachConsole(uint pid);
    [DllImport("kernel32.dll")] static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GenerateConsoleCtrlEvent(uint ev, uint group);
    [DllImport("kernel32.dll")] static extern bool SetConsoleCtrlHandler(IntPtr h, bool add);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);

    public static int Run(string exePath, string arguments, string pidFile)
    {
        if (GetConsoleWindow() == IntPtr.Zero && !AllocConsole())
            throw new Exception("AllocConsole failed: " + Marshal.GetLastWin32Error());
        var si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        PROCESS_INFORMATION pi;
        string commandLine = "\"" + exePath + "\"" + (arguments.Length > 0 ? " " + arguments : "");
        bool ok = CreateProcess(null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false,
            CREATE_NEW_PROCESS_GROUP, IntPtr.Zero, null, ref si, out pi);
        if (!ok)
            throw new Exception("CreateProcess failed: " + Marshal.GetLastWin32Error());
        System.IO.File.WriteAllText(pidFile, pi.dwProcessId.ToString());
        uint wait = WaitForSingleObject(pi.hProcess, INFINITE);
        uint code;
        GetExitCodeProcess(pi.hProcess, out code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (wait != 0) throw new Exception("WaitForSingleObject failed: " + wait);
        return unchecked((int)code);
    }

    public static int Stop(uint pid, int timeoutMs)
    {
        IntPtr process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (process == IntPtr.Zero) return 2;
        FreeConsole();
        if (!AttachConsole(pid)) { CloseHandle(process); return 2; }
        SetConsoleCtrlHandler(IntPtr.Zero, true);
        bool sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid);
        FreeConsole();
        if (!sent) { CloseHandle(process); return 2; }
        uint wait = WaitForSingleObject(process, (uint)timeoutMs);
        CloseHandle(process);
        return wait == 0 ? 0 : 3;
    }
}
