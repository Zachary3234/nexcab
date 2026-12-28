// NexCabService.cs - SCM service wrapper for the NexCab daemon (Windows).
//
// The wrapper receives the daemon path and the home directory as command
// line arguments; the installer registers it as
//   "<wrapper.exe>" "<prefix>\bin\nexcabd.exe" "<home>"
// and the wrapper never derives the daemon path from its own directory. It
// detaches from any inherited console and allocates a private console. It
// ignores CTRL_C_EVENT in the wrapper and starts nexcabd.exe in a private
// process group (CREATE_NEW_PROCESS_GROUP) on that console. It addresses
// CTRL_BREAK_EVENT to that group using the daemon PID, waits with
// bounded deadlines on start and stop, terminates only the daemon child when
// the signal fails or the stop deadline expires, and reports a non-zero
// child exit code through the event log (best effort). It never escalates
// privileges and never stores credentials. Missing or unusable arguments,
// and a daemon that cannot be found, are reported through the event log
// (best effort) and a non-zero exit code.
//
// Build with the system C# compiler (C# 5 / .NET Framework 4), for example:
//   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe
//     /target:exe /reference:System.ServiceProcess.dll /reference:System.dll NexCabService.cs
//
// This file is packaging source; Windows behaviour is verified only on a
// real Windows host (see the deployment guide).
using System;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;

internal static class NexCabServiceEntry
{
    private const string EventSource = "NexCabDaemon";

    private static void Main(string[] args)
    {
        string daemonPath;
        string homePath;
        string error;
        if (!TryParseArgs(args, out daemonPath, out homePath, out error))
        {
            FailStartup("invalid service arguments: " + error);
        }
        if (!System.IO.File.Exists(daemonPath))
        {
            FailStartup("the daemon was not found at " + daemonPath);
        }
        ServiceBase.Run(new NexCabDaemonService(daemonPath, homePath));
    }

    // Fail closed: report through the event log (best effort, the service
    // account may not be allowed to create the source), then a console
    // message and a non-zero exit code. Never guess a daemon path.
    private static void FailStartup(string message)
    {
        try
        {
            if (!EventLog.SourceExists(EventSource))
            {
                EventLog.CreateEventSource(EventSource, "Application");
            }
            EventLog.WriteEntry(EventSource, message, EventLogEntryType.Error);
        }
        catch (Exception)
        {
            // Best effort only; the exit code is the authoritative signal.
        }
        Console.Error.WriteLine("NexCabService: " + message);
        Environment.Exit(2);
    }

    // Accepted forms: "<daemon> <home>" (what the installer registers) and
    // "--daemon <path> --home <path>" (manual runs). Mixed forms are
    // refused. Double quotes are refused because SCM cannot round-trip them.
    private static bool TryParseArgs(
        string[] args,
        out string daemonPath,
        out string homePath,
        out string error)
    {
        daemonPath = null;
        homePath = null;
        error = null;
        bool flagForm = false;
        foreach (string arg in args)
        {
            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                flagForm = true;
                break;
            }
        }
        if (flagForm)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if ((args[i] == "--daemon" || args[i] == "--home") && i + 1 < args.Length)
                {
                    if (args[i] == "--daemon")
                    {
                        i++;
                        daemonPath = args[i];
                    }
                    else
                    {
                        i++;
                        homePath = args[i];
                    }
                }
                else
                {
                    error = "expected --daemon <path> and --home <path>, got: " + args[i];
                    return false;
                }
            }
        }
        else
        {
            if (args.Length != 2)
            {
                error = "expected <daemon-path> <home>, got " + args.Length + " argument(s)";
                return false;
            }
            daemonPath = args[0];
            homePath = args[1];
        }
        if (string.IsNullOrEmpty(daemonPath) || string.IsNullOrEmpty(homePath))
        {
            error = "the daemon path and the home directory are both required";
            return false;
        }
        if (daemonPath.Contains("\"") || homePath.Contains("\""))
        {
            error = "the daemon path and the home directory must not contain double quotes";
            return false;
        }
        return true;
    }
}

internal sealed class NexCabDaemonService : ServiceBase
{
    private const string EventSource = "NexCabDaemon";

    // Bounded waits; the daemon itself owns the resource release budget.
    private const int StartWaitSeconds = 30;
    private const int ProbeWaitMilliseconds = 5000;
    private const int StopWaitSeconds = 60;
    private const int KillWaitSeconds = 5;

    private const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint CTRL_BREAK_EVENT = 1;
    private const uint WAIT_OBJECT_0 = 0;
    private const uint WAIT_TIMEOUT = 258;
    private const uint STILL_ACTIVE = 259;

    private IntPtr childProcess;
    private IntPtr childThread;
    private uint childPid;
    private bool handlesClosed;
    private readonly string daemonPath;
    private readonly string homePath;

    public NexCabDaemonService(string daemonPath, string homePath)
    {
        ServiceName = "NexCabDaemon";
        this.daemonPath = daemonPath;
        this.homePath = homePath;
    }

    protected override void OnStart(string[] args)
    {
        // The daemon needs a private console for its directed stop signal.
        // FreeConsole also succeeds when this process has no console.
        if (!FreeConsole())
        {
            int error = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(
                "failed to detach from the current console: error " + error);
        }
        if (!AllocConsole())
        {
            int error = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(
                "failed to allocate the service console: error " + error);
        }
        // Console setup resets control handling. Set CTRL+C to be ignored
        // after allocation. CTRL+BREAK is directed to the daemon group.
        if (!SetConsoleCtrlHandler(IntPtr.Zero, true))
        {
            throw new InvalidOperationException(
                "failed to install the console signal filter: error " + Marshal.GetLastWin32Error());
        }

        // Start the daemon in a private process group so the stop signal can
        // be addressed to its PID alone; Process.Start cannot create a new
        // group and would leave the wrapper in the daemon's group.
        string commandLine = "\"" + daemonPath + "\" --home \"" + homePath + "\"";
        var startupInfo = new STARTUPINFO();
        startupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        PROCESS_INFORMATION processInformation = new PROCESS_INFORMATION();
        var startup = Stopwatch.StartNew();
        bool started = false;
        string failure = null;
        try
        {
            started = CreateProcess(
                null,
                new StringBuilder(commandLine),
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                CREATE_NEW_PROCESS_GROUP,
                IntPtr.Zero,
                null,
                ref startupInfo,
                out processInformation);
        }
        catch (Exception error)
        {
            failure = error.Message;
        }
        if (!started)
        {
            if (failure == null)
            {
                failure = "error " + Marshal.GetLastWin32Error();
            }
            throw new InvalidOperationException(
                "failed to start " + daemonPath + ": " + failure);
        }
        childProcess = processInformation.hProcess;
        childThread = processInformation.hThread;
        childPid = processInformation.dwProcessId;
        handlesClosed = false;

        try
        {
            if (childPid == 0)
            {
                throw new InvalidOperationException("nexcabd started without a process ID");
            }
            string cliPath = System.IO.Path.Combine(
                System.IO.Path.GetDirectoryName(daemonPath), "nexcab.exe");
            while (StartupTimeLeft(startup) > 0)
            {
                RequireRunningChild();
                if (ProbeReady(cliPath, startup))
                {
                    RequireRunningChild();
                    if (StartupTimeLeft(startup) > 0)
                    {
                        return;
                    }
                    break;
                }
                Thread.Sleep(Math.Min(500, StartupTimeLeft(startup)));
            }
            RequireRunningChild();
            throw new InvalidOperationException(
                "nexcabd did not become readable through the management endpoint within "
                + StartWaitSeconds + " seconds");
        }
        catch (Exception error)
        {
            try
            {
                if (!TerminateAndConfirm(childProcess))
                {
                    throw new InvalidOperationException(
                        "could not confirm that the daemon exited after startup failed", error);
                }
            }
            finally
            {
                CloseChildHandles();
                childPid = 0;
            }
            throw;
        }
    }

    private void RequireRunningChild()
    {
        uint state = WaitForSingleObject(childProcess, 0);
        if (state == WAIT_OBJECT_0)
        {
            throw new InvalidOperationException(
                "nexcabd exited during startup with code " + ChildExitCode());
        }
        if (state != WAIT_TIMEOUT)
        {
            throw new InvalidOperationException(
                "failed to check the daemon process during startup: error "
                + Marshal.GetLastWin32Error());
        }
    }

    private static int StartupTimeLeft(Stopwatch startup)
    {
        return (int)Math.Max(0, StartWaitSeconds * 1000 - startup.ElapsedMilliseconds);
    }

    private bool ProbeReady(string cliPath, Stopwatch startup)
    {
        if (StartupTimeLeft(startup) == 0)
        {
            return false;
        }
        // Include process creation in the probe budget. The separate bounded
        // cleanup wait is only for confirming termination after a failure.
        var probeTime = Stopwatch.StartNew();
        var info = new STARTUPINFO();
        info.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        PROCESS_INFORMATION probe;
        string commandLine = "\"" + cliPath + "\" --service-ready "
            + childPid.ToString(CultureInfo.InvariantCulture);
        if (!CreateProcess(
            cliPath, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false,
            CREATE_NO_WINDOW, IntPtr.Zero, null, ref info, out probe))
        {
            return false;
        }

        bool exited = false;
        try
        {
            int wait = (int)Math.Min(
                StartupTimeLeft(startup),
                Math.Max(0, ProbeWaitMilliseconds - probeTime.ElapsedMilliseconds));
            uint state = WaitForSingleObject(probe.hProcess, (uint)wait);
            if (state == WAIT_TIMEOUT)
            {
                return false;
            }
            if (state != WAIT_OBJECT_0)
            {
                throw new InvalidOperationException(
                    "failed to wait for the startup probe: error " + Marshal.GetLastWin32Error());
            }
            exited = true;
            uint code;
            return GetExitCodeProcess(probe.hProcess, out code) && code == 0
                && probeTime.ElapsedMilliseconds < ProbeWaitMilliseconds;
        }
        finally
        {
            try
            {
                if (!exited && !TerminateAndConfirm(probe.hProcess))
                {
                    throw new InvalidOperationException(
                        "could not confirm that the startup probe exited");
                }
            }
            finally
            {
                CloseHandle(probe.hThread);
                CloseHandle(probe.hProcess);
            }
        }
    }

    private static bool TerminateAndConfirm(IntPtr process)
    {
        if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0)
        {
            return true;
        }
        TerminateProcess(process, 1);
        return WaitForSingleObject(process, KillWaitSeconds * 1000) == WAIT_OBJECT_0;
    }

    protected override void OnStop()
    {
        if (childProcess == IntPtr.Zero)
        {
            // Start never reached the child, or the handles are already closed.
            return;
        }
        try
        {
            if (!ChildHasExited())
            {
                // CTRL_BREAK_EVENT maps to the daemon's graceful stop path and
                // is addressed to the daemon's private process group only.
                bool signaled = false;
                try
                {
                    signaled = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, childPid);
                }
                catch (Exception)
                {
                    signaled = false;
                }
                if (signaled)
                {
                    // Bounded stop wait so a wedged daemon can never block the
                    // SCM beyond the deadline.
                    var deadline = DateTime.UtcNow.AddSeconds(StopWaitSeconds);
                    while (DateTime.UtcNow < deadline && !ChildHasExited())
                    {
                        Thread.Sleep(250);
                    }
                }
                if (!ChildHasExited())
                {
                    // Only the daemon child is terminated, when signalling
                    // fails or the stop deadline expires.
                    TerminateChild();
                }
            }
            ReportChildExitCode();
        }
        finally
        {
            CloseChildHandles();
        }
    }

    protected override void OnShutdown()
    {
        OnStop();
    }

    private bool ChildHasExited()
    {
        if (childProcess == IntPtr.Zero)
        {
            return true;
        }
        return WaitForSingleObject(childProcess, 0) == WAIT_OBJECT_0;
    }

    private uint ChildExitCode()
    {
        uint code = STILL_ACTIVE;
        if (childProcess != IntPtr.Zero && !GetExitCodeProcess(childProcess, out code))
        {
            return 0;
        }
        return code;
    }

    // Terminate only the daemon child; the wrapper and the SCM are untouched.
    private void TerminateChild()
    {
        if (childProcess == IntPtr.Zero)
        {
            return;
        }
        try
        {
            TerminateProcess(childProcess, 1);
        }
        catch (Exception)
        {
            // Best effort only; the deadline already expired.
        }
        var deadline = DateTime.UtcNow.AddSeconds(KillWaitSeconds);
        while (DateTime.UtcNow < deadline && !ChildHasExited())
        {
            Thread.Sleep(100);
        }
    }

    // Map the daemon child exit code to an operator-visible signal: a
    // non-zero exit code is reported through the event log (best effort) and
    // the console; the SCM stop status is never falsified.
    private void ReportChildExitCode()
    {
        uint code = ChildExitCode();
        if (code == 0)
        {
            return;
        }
        string message = "nexcabd (pid " + childPid + ") stopped with exit code " + code;
        try
        {
            if (!EventLog.SourceExists(EventSource))
            {
                EventLog.CreateEventSource(EventSource, "Application");
            }
            EventLog.WriteEntry(EventSource, message, EventLogEntryType.Warning);
        }
        catch (Exception)
        {
            // Best effort only.
        }
        Console.WriteLine("NexCabService: " + message);
    }

    private void CloseChildHandles()
    {
        if (handlesClosed)
        {
            return;
        }
        handlesClosed = true;
        if (childThread != IntPtr.Zero)
        {
            CloseHandle(childThread);
            childThread = IntPtr.Zero;
        }
        if (childProcess != IntPtr.Zero)
        {
            CloseHandle(childProcess);
            childProcess = IntPtr.Zero;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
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
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public uint dwProcessId, dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcess(
        string lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeConsole();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AllocConsole();

    // A NULL routine with add=true makes the calling process ignore CTRL+C.
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCtrlHandler(IntPtr handlerRoutine, bool add);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll")]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

    [DllImport("kernel32.dll")]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}