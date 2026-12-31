using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

internal static class ServiceReadiness
{
    private const uint WaitTimeout = 258;
    private const BindingFlags HiddenInstance = BindingFlags.Instance | BindingFlags.NonPublic;
    private static string root;
    private static string caseDir;
    private static string realCli;
    private static string realDaemon;
    private static string faultExe;
    private static IntPtr job;

    private static int Main(string[] args)
    {
        root = args[1];
        realCli = Path.Combine(args[0], "nexcab.exe");
        realDaemon = Path.Combine(args[0], "nexcabd.exe");
        faultExe = Path.Combine(root, "ReadinessFault.exe");
        try
        {
            OwnProcessTree();
            RunPositive();
            RunOldInstance();
            RunWrongPid();
            VerifyBadResponseExit();
            VerifyHungResponse();
            RunFault("bad-response", false, "pipe-request", false);
            RunFault("hung-response", false, "pipe-request", false);
            RunFault("early-exit", false, "daemon-start", true);
            RunFault("exit-after-probe", true, "probe-zero", true);
            RunFault("late-probe", true, "probe-start", false);
            Log("PASS service readiness");
            return 0;
        }
        catch (Exception error)
        {
            Log("FAIL " + error);
            return 1;
        }
        // Keep the job handle until this process exits. Windows then reaps
        // any remaining descendants even on assertion failure or watchdog kill.
    }

    private static void RunPositive()
    {
        BeginCase("real-start-stop-restart");
        string home = MakeHome("home");
        using (var service = new NexCabDaemonService(realDaemon, home))
        {
            for (int round = 1; round <= 2; round++)
            {
                Exception error = StartService(service);
                Check(error == null, "real OnStart failed: " + error);
                int pid = ServicePid(service);
                Log("real-start-stop-restart round=" + round + " pid=" + Decimal(pid));
                using (var daemon = Process.GetProcessById(pid))
                {
                    Check(!daemon.HasExited, "real daemon has exited after successful OnStart");
                    Check(Cli("status") == 0, "public status failed");
                    Check(Cli("--service-ready " + Decimal(pid)) == 0, "matching private status failed");
                    AssertJob(daemon, null);
                    StopWithEvidence(service, daemon, "positive", "the daemon did not stop gracefully");
                }
                DetachConsole();
                AssertJob(null, null);
                Log("PASS real-start-stop-restart round=" + round);
            }
        }
    }

    private static void RunOldInstance()
    {
        BeginCase("old-instance");
        using (var service = new NexCabDaemonService(realDaemon, MakeHome("old home")))
        {
            Exception error = StartService(service);
            Check(error == null, "old daemon did not start: " + error);
            int oldPid = ServicePid(service);
            DetachConsole();
            using (var old = Process.GetProcessById(oldPid))
            {
                Check(!old.HasExited && Cli("status") == 0, "old daemon did not answer ordinary status");
                Log("old-instance public-status=0 pid=" + Decimal(oldPid));
                Check(Cli("--service-ready " + Decimal(oldPid)) == 0, "old daemon did not match its own PID");
                HashSet<int> oldMembers = AssertJob(old, null);
                RejectStart(MakeFaultBinaries(false), false);
                Check(!old.HasExited && Cli("status") == 0, "startup disturbed the old daemon");
                Check(Cli("--service-ready " + Decimal(oldPid)) == 0, "old daemon lost its pipe");
                RequireMarker("daemon-start");
                AssertJob(old, oldMembers);
                Check(AttachConsole((uint)oldPid), "fixture could not reattach to the old daemon console");
                StopWithEvidence(service, old, "old", "old daemon did not stop gracefully");
                DetachConsole();
            }
        }
        AssertJob(null, null);
        Log("PASS old-instance");
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr handle, out uint code);

    private static void StopWithEvidence(NexCabDaemonService service, Process daemon, string label, string message)
    {
        IntPtr handle = daemon.Handle;
        int pid = daemon.Id;
        var timer = Stopwatch.StartNew();
        Log("stop-before label=" + label + " pid=" + pid + " ticks=" + Stopwatch.GetTimestamp());
        try
        {
            Invoke(service, "OnStop");
            Log("stop-return label=" + label + " pid=" + pid + " elapsed-ms=" + timer.ElapsedMilliseconds);
        }
        catch (Exception error)
        {
            try { Log("stop-exception label=" + label + " pid=" + pid + " elapsed-ms=" + timer.ElapsedMilliseconds + " " + error); } catch (Exception) { }
            throw;
        }
        var wait = Stopwatch.StartNew();
        bool exited = daemon.WaitForExit(5000);
        long waitMs = wait.ElapsedMilliseconds;
        int? managed = exited ? (int?)daemon.ExitCode : null;
        uint state = WaitForSingleObject(handle, 0);
        int waitError = state == 0xffffffff ? Marshal.GetLastWin32Error() : 0;
        uint code;
        bool ok = GetExitCodeProcess(handle, out code);
        int codeError = ok ? 0 : Marshal.GetLastWin32Error();
        Log("stop-observation label=" + label + " pid=" + pid + " managed-exited=" + exited + " managed-code=" + (managed.HasValue ? managed.Value.ToString() : "unavailable") + " wait-ms=" + waitMs + " native-wait=" + state + " wait-error=" + waitError + " native-code-ok=" + ok + " native-code=" + code + " code-error=" + codeError);
        Check(exited && managed == 0, message);
    }

    private static void RunWrongPid()
    {
        BeginCase("wrong-pid");
        string daemonExe = MakeFaultBinaries(false);
        using (var daemon = Launch(daemonExe, "--home " + Quote(MakeHome("home"))))
        {
            WaitUntil(delegate { return MarkerExists("pipe-listening"); }, 5000,
                "fault helper did not start listening");
            int wrongPid = Process.GetCurrentProcess().Id;
            Check(Cli("--service-ready " + Decimal(wrongPid)) != 0, "mismatched PID was accepted");
            WaitUntil(delegate { return MarkerExists("pipe-eof"); }, 5000,
                "wrong-PID client did not close the connection");
            Check(!MarkerExists("pipe-request"), "wrong-PID client wrote an admin request");
            foreach (string argument in new[] { "", " 0", " -1", " +1", " 4294967296", " 1 extra" })
            {
                Check(Cli("--service-ready" + argument) != 0, "invalid private arguments were accepted");
            }
            daemon.Kill();
            Check(daemon.WaitForExit(5000), "fault helper did not stop");
        }
        AssertJob(null, null);
        Log("PASS wrong-pid");
    }

    private static void VerifyBadResponseExit()
    {
        BeginCase("bad-response-direct");
        Environment.SetEnvironmentVariable("NEXCAB_TEST_FAULT", "bad-response");
        string daemonExe = MakeFaultBinaries(false);
        using (var daemon = Launch(daemonExe, "--home " + Quote(MakeHome("direct home"))))
        {
            for (int round = 1; round <= 3; round++)
            {
                string listening = MarkerPath("pipe-listening-" + Decimal(round), daemon.Id);
                WaitUntil(delegate { return File.Exists(listening); }, 5000,
                    "bad-response helper did not start listening");
                Check(!daemon.HasExited, "bad-response helper exited before the direct probe");
                Check(Cli("--service-ready " + Decimal(daemon.Id)) == 5,
                    "direct CLI did not exit naturally with request failure 5");
                string nextListening = MarkerPath("pipe-listening-" + Decimal(round + 1), daemon.Id);
                WaitUntil(delegate { return File.Exists(nextListening); }, 5000,
                    "bad-response helper did not return to listening after direct CLI disconnect");
                RequireBadResponse();
                Check(!daemon.HasExited, "bad-response helper did not survive the direct probe");
                foreach (string marker in new[] { "pipe-request", "pipe-bad-written", "pipe-bad-eof" })
                {
                    File.Move(MarkerPath(marker, daemon.Id),
                        MarkerPath("direct-" + Decimal(round) + "-" + marker, daemon.Id));
                }
                Log("PASS bad-response direct exit=5 round=" + round + " pid=" + Decimal(daemon.Id));
            }
            daemon.Kill();
            Check(daemon.WaitForExit(5000), "bad-response helper did not stop");
        }
        AssertJob(null, null);
    }

    private static void VerifyHungResponse()
    {
        BeginCase("hung-response-direct");
        Environment.SetEnvironmentVariable("NEXCAB_TEST_FAULT", "hung-response");
        string daemonExe = MakeFaultBinaries(false);
        using (var daemon = Launch(daemonExe, "--home " + Quote(MakeHome("direct home"))))
        {
            WaitUntil(delegate { return MarkerExists("pipe-listening"); }, 5000,
                "hung-response helper did not start listening");
            using (var cli = Launch(realCli, "--service-ready " + Decimal(daemon.Id)))
            {
                WaitUntil(delegate { return MarkerExists("pipe-request"); }, 5000,
                    "hung-response helper did not receive a full direct request");
                Check(!cli.WaitForExit(1000) && !daemon.HasExited,
                    "hung-response direct request did not stay blocked");
                cli.Kill();
                Check(cli.WaitForExit(5000), "fixture could not stop the blocked direct CLI");
            }
            daemon.Kill();
            Check(daemon.WaitForExit(5000), "fixture could not stop the hung-response helper");
        }
        AssertJob(null, null);
        Log("PASS hung-response direct full request and blocked CLI");
    }

    private static void RequireBadResponse()
    {
        RequireMarker("pipe-request");
        RequireMarker("pipe-bad-written");
        RequireMarker("pipe-bad-eof");
    }

    private static string MarkerPath(string name, int pid)
    {
        return Path.Combine(caseDir, name + "-" + Decimal(pid));
    }

    private static void RunFault(string mode, bool fakeCli, string marker, bool early)
    {
        BeginCase(mode);
        RejectStart(MakeFaultBinaries(fakeCli), early);
        RequireMarker(marker);
        if (mode == "bad-response")
        {
            RequireBadResponse();
        }
        if (mode == "late-probe")
        {
            Check(!MarkerExists("probe-zero"), "a timed-out probe ran to completion");
            Check(Directory.GetFiles(caseDir, "probe-start-*").Length > 1,
                "the test did not observe separate timed-out probe attempts");
        }
        AssertJob(null, null);
        Log("PASS " + mode);
    }

    private static void RejectStart(string daemon, bool early)
    {
        using (var service = new NexCabDaemonService(daemon, MakeHome("home")))
        {
            var timer = Stopwatch.StartNew();
            Exception error = StartService(service);
            long elapsed = timer.ElapsedMilliseconds;
            DetachConsole();
            Check(error is InvalidOperationException, "OnStart did not reject with its startup error: " + error);
            Log("rejected case=" + Path.GetFileName(caseDir) + " elapsed-ms=" + elapsed + " " + error.Message);
            Check(early ? elapsed < 12000 : elapsed >= 27000 && elapsed < 40000,
                "startup rejection did not follow the expected timing");
        }
    }

    private static void BeginCase(string name)
    {
        caseDir = Directory.CreateDirectory(Path.Combine(root, name)).FullName;
        Environment.CurrentDirectory = caseDir;
        Environment.SetEnvironmentVariable("USERNAME", "nexcab-fixture-" + Guid.NewGuid().ToString("N"));
        Environment.SetEnvironmentVariable("NEXCAB_TEST_CASE", caseDir);
        Environment.SetEnvironmentVariable("NEXCAB_TEST_FAULT", name);
        Environment.SetEnvironmentVariable("NEXCAB_HOME", MakeHome("cli home"));
        Log("case " + name);
    }

    private static string MakeHome(string name)
    {
        string home = Directory.CreateDirectory(Path.Combine(caseDir, name)).FullName;
        var node = new TcpListener(IPAddress.Loopback, 0);
        var gateway = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            node.Start();
            gateway.Start();
            File.WriteAllText(Path.Combine(home, "config.toml"),
                "[daemon]\nport = " + Decimal(((IPEndPoint)node.LocalEndpoint).Port) +
                "\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:" +
                Decimal(((IPEndPoint)gateway.LocalEndpoint).Port) + "\"\n");
        }
        finally
        {
            gateway.Stop();
            node.Stop();
        }
        return home;
    }

    private static string MakeFaultBinaries(bool fakeCli)
    {
        string bin = Directory.CreateDirectory(Path.Combine(caseDir, "test binaries")).FullName;
        string daemon = Path.Combine(bin, "nexcabd.exe");
        File.Copy(faultExe, daemon);
        File.Copy(fakeCli ? faultExe : realCli, Path.Combine(bin, "nexcab.exe"));
        return daemon;
    }

    private static Process Launch(string exe, string arguments)
    {
        return Process.Start(new ProcessStartInfo(exe, arguments) {
            WorkingDirectory = caseDir,
            UseShellExecute = false,
            CreateNoWindow = true
        });
    }

    private static int Cli(string arguments)
    {
        using (var cli = Launch(realCli, arguments))
        {
            if (!cli.WaitForExit(5000))
            {
                cli.Kill();
                Check(cli.WaitForExit(5000), "fixture CLI was not reclaimed");
                throw new InvalidOperationException("direct CLI timed out: " + arguments);
            }
            return cli.ExitCode;
        }
    }

    private static Exception StartService(NexCabDaemonService service)
    {
        try
        {
            Invoke(service, "OnStart", (object)new string[0]);
            return null;
        }
        catch (TargetInvocationException error)
        {
            return error.InnerException;
        }
    }

    private static int ServicePid(NexCabDaemonService service)
    {
        var field = typeof(NexCabDaemonService).GetField("childPid", HiddenInstance);
        uint pid = (uint)field.GetValue(service);
        var handleField = typeof(NexCabDaemonService).GetField("childProcess", HiddenInstance);
        IntPtr handle = (IntPtr)handleField.GetValue(service);
        Check(pid != 0 && GetProcessId(handle) == pid && WaitForSingleObject(handle, 0) == WaitTimeout,
            "wrapper did not retain a live handle for its daemon PID");
        return checked((int)pid);
    }

    private static void Invoke(NexCabDaemonService service, string name, params object[] args)
    {
        typeof(NexCabDaemonService).GetMethod(name, HiddenInstance).Invoke(service, args);
    }

    private static bool MarkerExists(string name)
    {
        return Directory.GetFiles(caseDir, name + "-*").Length != 0;
    }

    private static void RequireMarker(string name)
    {
        Check(MarkerExists(name), "missing " + name + " marker in " + caseDir);
    }

    private static void WaitUntil(Func<bool> ready, int durationMs, string message)
    {
        var timer = Stopwatch.StartNew();
        while (timer.ElapsedMilliseconds < durationMs)
        {
            if (ready())
            {
                return;
            }
            Thread.Sleep(50);
        }
        throw new InvalidOperationException(message);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    private static string Quote(string path)
    {
        return "\"" + path + "\"";
    }

    private static string Decimal(int value)
    {
        return value.ToString(CultureInfo.InvariantCulture);
    }

    private static void Log(string message)
    {
        File.AppendAllText(Path.Combine(root, "readiness.log"), message + Environment.NewLine);
    }

    private static void OwnProcessTree()
    {
        job = CreateJobObject(IntPtr.Zero, null);
        Check(job != IntPtr.Zero, "could not create fixture job: " + Marshal.GetLastWin32Error());
        var limits = new ExtendedJobLimits();
        limits.Basic.LimitFlags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        Check(SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(ExtendedJobLimits))),
            "could not set job cleanup limit: " + Marshal.GetLastWin32Error());
        Check(AssignProcessToJobObject(job, GetCurrentProcess()),
            "could not isolate the process tree: " + Marshal.GetLastWin32Error());
    }

    private static void DetachConsole()
    {
        Check(FreeConsole(), "fixture could not release its console: " + Marshal.GetLastWin32Error());
    }

    private static HashSet<int> AssertJob(Process daemon, HashSet<int> baseline)
    {
        int self;
        using (var current = Process.GetCurrentProcess())
        {
            self = current.Id;
        }
        int daemonPid = daemon == null ? 0 : daemon.Id;
        HashSet<int> snapshot = null;
        string rejection = "";
        try
        {
            WaitUntil(delegate {
                snapshot = ReadJobPids();
                rejection = "pid-list=" + string.Join(",", snapshot);
                if (!snapshot.Contains(self))
                {
                    return false;
                }
                if (daemon == null)
                {
                    return snapshot.Count == 1;
                }
                bool daemonInJob;
                if (snapshot.Count > 3 || !snapshot.Contains(daemonPid)
                    || !IsProcessInJob(daemon.Handle, job, out daemonInJob) || !daemonInJob
                    || WaitForSingleObject(daemon.Handle, 0) != WaitTimeout)
                {
                    return false;
                }
                foreach (int pid in snapshot)
                {
                    if (pid != self && pid != daemonPid
                        && ((baseline != null && !baseline.Contains(pid)) || !IsSystemConsoleHost(pid)))
                    {
                        return false;
                    }
                }
                return true;
            }, 2000, "job membership did not converge");
        }
        catch (InvalidOperationException error)
        {
            throw new InvalidOperationException("unexpected job membership: " + rejection, error);
        }
        Log("job " + rejection);
        return snapshot;
    }

    private static HashSet<int> ReadJobPids()
    {
        const int capacity = 16;
        int size = 8 + capacity * IntPtr.Size;
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            Check(QueryInformationJobObject(job, 3, buffer, size, IntPtr.Zero),
                "could not read job process IDs: " + Marshal.GetLastWin32Error());
            int assigned = Marshal.ReadInt32(buffer, 0);
            int listed = Marshal.ReadInt32(buffer, 4);
            Check(assigned == listed && listed > 0 && listed <= capacity, "incomplete job PID list");
            var result = new HashSet<int>();
            for (int i = 0; i < listed; i++)
            {
                int pid = checked((int)Marshal.ReadIntPtr(buffer, 8 + i * IntPtr.Size).ToInt64());
                Check(pid > 0 && result.Add(pid), "invalid job process ID");
            }
            return result;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool IsSystemConsoleHost(int pid)
    {
        // Only a live job member at the exact system path can account for the
        // optional console host. A disappearing PID must pass a fresh snapshot.
        IntPtr handle = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if (handle == IntPtr.Zero)
        {
            return false;
        }
        try
        {
            bool inJob;
            var path = new StringBuilder(32768);
            int size = path.Capacity;
            return IsProcessInJob(handle, job, out inJob) && inJob
                && QueryFullProcessImageName(handle, 0, path, ref size)
                && string.Equals(path.ToString(), Path.Combine(Environment.SystemDirectory, "conhost.exe"),
                    StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicJobLimits
    {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedJobLimits
    {
        public BasicJobLimits Basic;
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
        public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int kind, ref ExtendedJobLimits limits, int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(IntPtr job, int kind, IntPtr info, int size, IntPtr returnedSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeConsole();
    [DllImport("kernel32.dll")]
    private static extern uint GetProcessId(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll")]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")]
    private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder path, ref int size);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")]
    private static extern bool AttachConsole(uint pid);
}
