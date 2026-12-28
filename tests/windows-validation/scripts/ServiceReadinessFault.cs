using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Threading;

internal static class ServiceReadinessFault
{
    private static string root;
    private static string mode;

    public static int Main(string[] args)
    {
        root = Environment.GetEnvironmentVariable("NEXCAB_TEST_CASE");
        mode = Environment.GetEnvironmentVariable("NEXCAB_TEST_FAULT");
        if (string.IsNullOrEmpty(root) || string.IsNullOrEmpty(mode) || args.Length != 2)
        {
            return 2;
        }

        if (args[0] == "--service-ready")
        {
            int pid;
            if (!int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out pid)
                || pid <= 0)
            {
                return 2;
            }
            Mark("probe-start", pid);
            if (mode == "exit-after-probe")
            {
                using (var daemon = Process.GetProcessById(pid))
                {
                    File.WriteAllText(Path.Combine(root, "exit-daemon"), "");
                    if (!daemon.WaitForExit(3000))
                    {
                        return 2;
                    }
                }
                Mark("probe-zero", pid);
                return 0;
            }
            if (mode == "late-probe")
            {
                // The wrapper must kill this attempt before it can return success.
                Thread.Sleep(45000);
                Mark("probe-zero", pid);
                return 0;
            }
            return 2;
        }
        if (args[0] != "--home")
        {
            return 2;
        }

        Mark("daemon-start", 0);
        switch (mode)
        {
            case "early-exit":
                return 23;
            case "exit-after-probe":
                var timer = Stopwatch.StartNew();
                while (timer.ElapsedMilliseconds < 10000)
                {
                    if (File.Exists(Path.Combine(root, "exit-daemon")))
                    {
                        return 23;
                    }
                    Thread.Sleep(20);
                }
                return 2;
            case "bad-response":
            case "hung-response":
            case "wrong-pid":
                return ServeFault();
            default:
                Thread.Sleep(60000);
                return 2;
        }
    }

    private static int ServeFault()
    {
        string pipeName = "nexcab-admin-" + Environment.GetEnvironmentVariable("USERNAME");
        int connection = 0;
        while (true)
        {
            using (var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1))
            {
                connection++;
                Mark("pipe-listening-" + connection.ToString(CultureInfo.InvariantCulture), 0);
                pipe.WaitForConnection();
                // A mismatched client closes before sending the frame header.
                int first = pipe.ReadByte();
                if (first == -1)
                {
                    Mark("pipe-eof", 0);
                    continue;
                }
                int length = first;
                for (int i = 1; i < 4; i++)
                {
                    int next = pipe.ReadByte();
                    if (next == -1)
                    {
                        throw new EndOfStreamException("truncated admin frame header");
                    }
                    length = unchecked((length << 8) | next);
                }
                if (length < 1 || length > 65536)
                {
                    throw new InvalidDataException("admin frame length outside fixture bounds");
                }
                byte[] payload = new byte[length];
                int offset = 0;
                while (offset < payload.Length)
                {
                    int read = pipe.Read(payload, offset, payload.Length - offset);
                    if (read == 0)
                    {
                        throw new EndOfStreamException("truncated admin frame payload");
                    }
                    offset += read;
                }
                Mark("pipe-request", 0);

                if (mode == "wrong-pid")
                {
                    throw new InvalidDataException("wrong-PID client sent an admin request");
                }
                if (mode == "hung-response")
                {
                    Thread.Sleep(60000);
                    continue;
                }

                // A one-byte admin frame with a reserved MessagePack value.
                byte[] response = { 0, 0, 0, 1, 0xc1 };
                pipe.Write(response, 0, response.Length);
                Mark("pipe-bad-written", 0);
                if (pipe.ReadByte() != -1)
                {
                    throw new InvalidDataException("unexpected client bytes after the admin request");
                }
                Mark("pipe-bad-eof", 0);
            }
        }
    }

    private static void Mark(string eventName, int targetPid)
    {
        // Probe and daemon each write their own file to avoid writer contention.
        int pid = Process.GetCurrentProcess().Id;
        string file = Path.Combine(root, eventName + "-" + pid.ToString(CultureInfo.InvariantCulture));
        File.WriteAllText(file, targetPid.ToString(CultureInfo.InvariantCulture));
    }
}
