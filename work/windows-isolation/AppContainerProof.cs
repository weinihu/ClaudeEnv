using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

internal static class AppContainerProof
{
    private const int ProcThreadAttributeSecurityCapabilities = 0x00020009;
    private const uint ExtendedStartupInfoPresent = 0x00080000;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint CreateSuspended = 0x00000004;
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;
    private const int JobObjectInfoExtendedLimitInformation = 9;
    private const uint RpcCAuthnWinnt = 10;
    private const uint FwpmSessionFlagDynamic = 1;
    private const uint FwpmFilterFlagClearActionRight = 0x00000008;
    private const uint FwpActionFlagTerminating = 0x00001000;
    private const uint FwpActionBlock = 0x00000001 | FwpActionFlagTerminating;
    private const uint FwpActionPermit = 0x00000002 | FwpActionFlagTerminating;
    private const uint FwpMatchEqual = 0;
    private const uint FwpUint8 = 1;
    private const uint FwpUint16 = 2;
    private const uint FwpUint32 = 3;
    private const uint FwpUint64 = 4;
    private const uint FwpSid = 13;
    private const uint FwpV4AddressMask = 0x00000100;
    private const uint SeGroupEnabled = 0x00000004;
    private const uint RelayLoopbackAddressHostOrder = 0x7f000001;
    private const int TokenAppContainerSid = 31;

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length > 0 && args[0] == "--self-test")
                return RunPolicySelfTest();
            if (args.Length > 1 && args[0] == "--recover")
                return RecoverInterruptedRun(args[1]);
            if (args.Length > 0 && args[0] == "--inside")
            {
                RunInside(args);
                return 0;
            }

            if (args.Length > 0 && args[0] == "--child")
            {
                WriteIdentityReport(args[1], "child");
                return 0;
            }

            return RunHost(args);
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine(exception.GetType().Name + ": " + exception.Message);
            return 2;
        }
    }

    private static int RunHost(string[] args)
    {
        if (args.Length < 2 || args[0] != "--run")
        {
            Console.WriteLine("Usage: AppContainerProof.exe --self-test | --recover <state-file> | --run <project-root> [claude.exe] [--wfp] [--inject-failure-after-policy|--simulate-interruption-after-policy]");
            return 2;
        }

        var customerProject = Path.GetFullPath(args[1]);
        string claudeSource = null;
        var wfpEnabled = false;
        var injectFailureAfterPolicy = false;
        var simulateInterruptionAfterPolicy = false;
        for (var i = 2; i < args.Length; i++)
        {
            if (args[i] == "--wfp")
            {
                wfpEnabled = true;
            }
            else if (args[i] == "--inject-failure-after-policy")
            {
                injectFailureAfterPolicy = true;
            }
            else if (args[i] == "--simulate-interruption-after-policy")
            {
                simulateInterruptionAfterPolicy = true;
            }
            else if (args[i].StartsWith("--", StringComparison.Ordinal))
            {
                throw new ArgumentException("Unknown AppContainer proof option: " + args[i]);
            }
            else if (claudeSource == null)
            {
                claudeSource = args[i];
            }
            else
            {
                throw new ArgumentException("Only one optional Claude executable path is supported.");
            }
        }
        if ((injectFailureAfterPolicy || simulateInterruptionAfterPolicy) && !wfpEnabled)
            throw new ArgumentException("The cleanup failure injections require --wfp.");
        if (wfpEnabled)
        {
            EnsureHostedWindowsRunner();
            EnsureAdministrator();
        }
        var sourceClaudePath = String.IsNullOrWhiteSpace(claudeSource) ? "" : Path.GetFullPath(claudeSource);
        var profileName = "ClaudeEnvProof-" + Guid.NewGuid().ToString("N");
        var testRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), profileName);
        var executablePath = Path.Combine(testRoot, "AppContainerProof.exe");
        var projectRoot = Path.Combine(testRoot, "project");
        var claudePath = String.IsNullOrWhiteSpace(sourceClaudePath)
            ? "" : Path.Combine(testRoot, "ClaudeCode.exe");
        IntPtr appContainerSid = IntPtr.Zero;
        var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        var udpListener = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        var deniedTcpListener = new TcpListener(IPAddress.Loopback, 0);
        var recoveryDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClaudeEnv-Wfp-Proof");
        var recoveryFile = Path.Combine(recoveryDirectory, profileName + ".txt");
        WfpSession wfpSession = null;
        Mutex loopbackConfigMutex = null;
        CapabilityInfo networkCapability = null;
        var ownsLoopbackConfigMutex = false;
        List<LoopbackEntry> priorLoopback = null;
        var createdRecoveryDirectory = false;

        try
        {
            Directory.CreateDirectory(testRoot);
            if (wfpEnabled)
            {
                loopbackConfigMutex = AcquireLoopbackConfigMutex();
                ownsLoopbackConfigMutex = true;
                createdRecoveryDirectory = !Directory.Exists(recoveryDirectory);
                Directory.CreateDirectory(recoveryDirectory);
                var directNetworkBefore = TryTcpConnect("1.1.1.1", 443);
                if (directNetworkBefore != "connected") throw new InvalidOperationException("Unrestricted host direct-network baseline is unavailable: " + directNetworkBefore);
                Console.WriteLine("Unrelated host direct IPv4 TCP before policy=connected.");
                priorLoopback = GetLoopbackExemptions();
                WriteRecoveryState(recoveryFile, profileName, testRoot, priorLoopback);
                networkCapability = CapabilityInfo.Create("privateNetworkClientServer");
            }
            CreateAppContainerProfile(profileName, networkCapability, out appContainerSid);
            if (wfpEnabled) WriteRecoveryState(recoveryFile, profileName, testRoot, priorLoopback, GetSidString(appContainerSid));
            GrantTestFolderAccess(testRoot, appContainerSid);
            File.Copy(Assembly.GetExecutingAssembly().Location, executablePath, true);
            Directory.CreateDirectory(projectRoot);
            File.WriteAllText(Path.Combine(projectRoot, ".gitignore"), "proof\n", Encoding.UTF8);
            if (!String.IsNullOrWhiteSpace(sourceClaudePath))
            {
                File.Copy(sourceClaudePath, claudePath, true);
                if (!String.Equals(FileHash(sourceClaudePath), FileHash(claudePath), StringComparison.OrdinalIgnoreCase))
                    throw new IOException("The temporary Claude Code copy does not match the installed executable.");
            }

            tcpListener.Start();
            var tcpPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;
            deniedTcpListener.Start();
            var deniedTcpPort = ((IPEndPoint)deniedTcpListener.LocalEndpoint).Port;
            if (TryTcpConnect("127.0.0.1", deniedTcpPort) != "connected")
                throw new InvalidOperationException("Unrelated host could not reach its direct loopback control listener before WFP policy.");
            udpListener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var udpPort = ((IPEndPoint)udpListener.LocalEndPoint).Port;
            udpListener.ReceiveTimeout = 500;

            var sidText = GetSidString(appContainerSid);
            Console.WriteLine("Profile SID: " + sidText);
            Console.WriteLine("Test directory: " + testRoot);
            if (wfpEnabled)
            {
                Console.WriteLine("Interrupted-run recovery: " +
                    Quote(Path.GetFullPath(Assembly.GetExecutingAssembly().Location)) + " --recover " + Quote(recoveryFile));
                AddLoopbackExemption(appContainerSid);
                AssertLoopbackExemptionPresent(GetSidString(appContainerSid));
                wfpSession = WfpSession.Open();
                ApplyPolicy(wfpSession.Handle, Guid.NewGuid(), appContainerSid, tcpPort);
                if (injectFailureAfterPolicy)
                    throw new InvalidOperationException("Injected cleanup failure after dynamic filters and exemption were installed.");
                if (simulateInterruptionAfterPolicy)
                    ExitProcess(87);
            }
            Console.WriteLine("Starting restricted process...");

            var arguments = "--inside " + Quote(testRoot) + " " + Quote(customerProject) + " " +
                Quote(projectRoot) + " " + Quote(claudePath) + " " + tcpPort + " " + deniedTcpPort + " " + udpPort;
            var exitCode = StartInAppContainer(executablePath, arguments, testRoot, appContainerSid, networkCapability, 30000);
            if (exitCode != 0)
                throw new InvalidOperationException("Restricted AppContainer process exited with code " + exitCode + ".");

            PrintReport(Path.Combine(testRoot, "parent.txt"));
            PrintReport(Path.Combine(testRoot, "child.txt"));
            var proofFailures = new List<string>();
            if (FindReport(File.ReadAllLines(Path.Combine(testRoot, "parent.txt")), "AppContainer SID=") != sidText ||
                FindReport(File.ReadAllLines(Path.Combine(testRoot, "child.txt")), "AppContainer SID=") != sidText)
                proofFailures.Add("Child process did not retain the temporary AppContainer SID.");
            if (wfpEnabled)
            {
                proofFailures.AddRange(AssertProofOutcomes(Path.Combine(testRoot, "parent.txt"), tcpListener, udpListener));
                if (TryTcpConnect("127.0.0.1", deniedTcpPort) != "connected")
                    proofFailures.Add("WFP proof changed unrelated host loopback access.");
                else Console.WriteLine("Unrelated host direct loopback TCP before and after policy=connected (pass).");
                var directNetworkAfter = TryTcpConnect("1.1.1.1", 443);
                if (directNetworkAfter != "connected") proofFailures.Add("WFP proof changed unrelated host direct networking: " + directNetworkAfter);
                else Console.WriteLine("Unrelated host direct IPv4 TCP after policy=connected (pass).");
            }
            Console.WriteLine("Restricted process exit code: " + exitCode);
            if (proofFailures.Count > 0)
                throw new InvalidOperationException("WFP proof failed: " + String.Join("; ", proofFailures.ToArray()));
            return 0;
        }
        finally
        {
            tcpListener.Stop();
            deniedTcpListener.Stop();
            udpListener.Close();
            Exception cleanupError = null;
            if (wfpEnabled)
            {
                try { if (wfpSession != null) wfpSession.Dispose(); }
                catch (Exception exception) { cleanupError = exception; }
                try
                {
                    if (appContainerSid != IntPtr.Zero)
                    {
                        var temporarySid = GetSidString(appContainerSid);
                        RemoveLoopbackExemption(temporarySid);
                        AssertExemptionCleanup(priorLoopback, temporarySid);
                    }
                }
                catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            }
            try
            {
                if (appContainerSid != IntPtr.Zero)
                {
                    LocalFree(appContainerSid);
                    appContainerSid = IntPtr.Zero;
                    var deleteResult = DeleteAppContainerProfile(profileName);
                    if (deleteResult < 0) Marshal.ThrowExceptionForHR(deleteResult);
                }
            }
            catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            try
            {
                if (Directory.Exists(testRoot)) Directory.Delete(testRoot, true);
                if (Directory.Exists(testRoot)) throw new IOException("The temporary AppContainer test directory remains after cleanup.");
            }
            catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            try { if (networkCapability != null) networkCapability.Dispose(); }
            catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            if (cleanupError == null)
            {
                if (wfpEnabled && File.Exists(recoveryFile)) File.Delete(recoveryFile);
                if (createdRecoveryDirectory && Directory.Exists(recoveryDirectory) &&
                    Directory.GetFileSystemEntries(recoveryDirectory).Length == 0)
                    Directory.Delete(recoveryDirectory);
            }
            else Console.Error.WriteLine("Recovery state retained at " + recoveryFile);
            if (ownsLoopbackConfigMutex)
            {
                loopbackConfigMutex.ReleaseMutex();
                ownsLoopbackConfigMutex = false;
            }
            if (loopbackConfigMutex != null) loopbackConfigMutex.Dispose();
            if (cleanupError != null) throw cleanupError;
        }
    }

    private static int RunPolicySelfTest()
    {
        if (IntPtr.Size != 8 ||
            Marshal.SizeOf(typeof(FwpValue0)) != 16 ||
            Marshal.SizeOf(typeof(FwpConditionValue0)) != 16 ||
            Marshal.SizeOf(typeof(FwpV4AddressAndMask)) != 8 ||
            Marshal.SizeOf(typeof(FwpmFilterCondition0)) != 40 ||
            Marshal.SizeOf(typeof(FwpmFilter0)) != 200 ||
            Marshal.SizeOf(typeof(FwpmSubLayer0)) != 72 ||
            Marshal.SizeOf(typeof(FwpmSession0)) != 72 ||
            Marshal.SizeOf(typeof(SidAndAttributes)) != 16 ||
            Marshal.SizeOf(typeof(SecurityCapabilities)) != 24 ||
            Marshal.SizeOf(typeof(JobObjectExtendedLimits)) != 144)
            throw new InvalidOperationException("The x64 native interop layouts do not match the WFP and Job Object definitions.");

        var plan = BuildPolicyPlan();
        if (FwpActionBlock != 0x00001001 || FwpActionPermit != 0x00001002 ||
            plan.Count != 3 || plan.FindAll(item => item.Permit).Count != 1 ||
            plan.FindAll(item => !item.Permit).Count != 2 ||
            plan.Find(item => item.Permit).Conditions.Length != 4 ||
            !plan.Find(item => item.Permit).IsHardAction ||
            plan.FindAll(item => !item.Permit && item.IsHardAction).Count != 2)
            throw new InvalidOperationException("The deterministic WFP filter plan is invalid.");
        if (IsBlockedProbeResult("Direct IPv4 TCP=", "missing") ||
            !IsBlockedProbeResult("Direct IPv4 TCP=", "SocketException") ||
            IsBlockedProbeResult("Direct IPv4 TCP=", "connected"))
            throw new InvalidOperationException("The WFP probe result classifier does not require explicit direct-network denial.");
        var loopbackCondition = V4AddressCondition(RemoteAddressCondition, RelayLoopbackAddressHostOrder, UInt32.MaxValue);
        try
        {
            var addressAndMask = (FwpV4AddressAndMask)Marshal.PtrToStructure(
                loopbackCondition.ConditionValue.Pointer, typeof(FwpV4AddressAndMask));
            if (addressAndMask.Address != RelayLoopbackAddressHostOrder || addressAndMask.Mask != UInt32.MaxValue)
                throw new InvalidOperationException("The WFP loopback address condition is not encoded in host order.");
        }
        finally { Marshal.FreeHGlobal(loopbackCondition.ConditionValue.Pointer); }
        using (var networkCapability = CapabilityInfo.Create("privateNetworkClientServer"))
        {
            var capabilitySid = GetSidString(networkCapability.Sid);
            if (!capabilitySid.StartsWith("S-1-15-3-", StringComparison.Ordinal))
                throw new InvalidOperationException("The privateNetworkClientServer capability did not produce an AppContainer capability SID.");
        }
        Console.WriteLine("WFP plan, x64 interop layouts, and privateNetworkClientServer capability SID self-test passed.");
        return 0;
    }

    private static bool IsAdministrator()
    {
        using (var identity = WindowsIdentity.GetCurrent())
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static void EnsureHostedWindowsRunner()
    {
        var workspace = Environment.GetEnvironmentVariable("GITHUB_WORKSPACE");
        var runnerTemp = Environment.GetEnvironmentVariable("RUNNER_TEMP");
        var runId = Environment.GetEnvironmentVariable("GITHUB_RUN_ID");
        long parsedRunId;
        if (!String.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.OrdinalIgnoreCase) ||
            !String.Equals(Environment.GetEnvironmentVariable("CLAUDEENV_GITHUB_RUNNER_ENVIRONMENT"), "github-hosted", StringComparison.OrdinalIgnoreCase) ||
            !String.Equals(Environment.GetEnvironmentVariable("RUNNER_OS"), "Windows", StringComparison.OrdinalIgnoreCase) ||
            !String.Equals(Environment.GetEnvironmentVariable("GITHUB_REPOSITORY"), "weinihu/ClaudeEnv", StringComparison.OrdinalIgnoreCase) ||
            !Int64.TryParse(runId, out parsedRunId) || parsedRunId <= 0 ||
            String.IsNullOrWhiteSpace(workspace) || !Directory.Exists(workspace) ||
            String.IsNullOrWhiteSpace(runnerTemp) || !Directory.Exists(runnerTemp))
            throw new InvalidOperationException("WFP feasibility mode runs only in the isolated ClaudeEnv GitHub Actions Windows runner.");

        var workspacePath = Path.GetFullPath(workspace).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var workingPath = Path.GetFullPath(Environment.CurrentDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (!String.Equals(workingPath, workspacePath, StringComparison.OrdinalIgnoreCase) &&
            !workingPath.StartsWith(workspacePath + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("WFP feasibility mode must run from inside the ClaudeEnv GitHub workspace.");
    }

    private static void EnsureAdministrator()
    {
        if (!IsAdministrator())
            throw new InvalidOperationException("WFP proof refused before mutation. Run from an elevated Administrator prompt.");
    }

    private static int RecoverInterruptedRun(string statePath)
    {
        EnsureHostedWindowsRunner();
        EnsureAdministrator();
        var fullStatePath = Path.GetFullPath(statePath);
        var recoveryDirectory = Path.GetFullPath(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClaudeEnv-Wfp-Proof"));
        if (!String.Equals(Path.GetDirectoryName(fullStatePath), recoveryDirectory, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Recovery state must be inside the ClaudeEnv WFP proof recovery directory.");
        var lines = File.ReadAllLines(fullStatePath);
        if (lines.Length < 3) throw new InvalidDataException("Recovery state is incomplete.");
        var profileName = Encoding.UTF8.GetString(Convert.FromBase64String(lines[0]));
        var testRoot = Encoding.UTF8.GetString(Convert.FromBase64String(lines[1]));
        Guid parsedProfileGuid;
        if (!profileName.StartsWith("ClaudeEnvProof-", StringComparison.Ordinal) ||
            !Guid.TryParseExact(profileName.Substring("ClaudeEnvProof-".Length), "N", out parsedProfileGuid))
            throw new InvalidDataException("Recovery state has an invalid AppContainer profile name.");
        var expectedTestRoot = Path.GetFullPath(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), profileName));
        if (!String.Equals(Path.GetFullPath(testRoot), expectedTestRoot, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Recovery state has an invalid test directory.");
        var prior = new List<LoopbackEntry>();
        var temporarySid = lines[2];
        if (!String.IsNullOrEmpty(temporarySid))
        {
            var sid = new SecurityIdentifier(temporarySid);
            if (!sid.Value.StartsWith("S-1-15-2-", StringComparison.Ordinal))
                throw new InvalidDataException("Recovery state has an invalid AppContainer SID.");
        }
        for (var i = 3; i < lines.Length; i++)
        {
            var fields = lines[i].Split('\t');
            prior.Add(new LoopbackEntry { Sid = fields[0], Attributes = UInt32.Parse(fields[1]) });
        }
        if (!String.IsNullOrEmpty(temporarySid))
        {
            RemoveLoopbackExemption(temporarySid);
            AssertExemptionCleanup(prior, temporarySid);
        }
        var deleteResult = DeleteAppContainerProfile(profileName);
        if (deleteResult < 0 && deleteResult != unchecked((int)0x80070002) && deleteResult != unchecked((int)0x80070490))
            Marshal.ThrowExceptionForHR(deleteResult);
        if (Directory.Exists(testRoot)) Directory.Delete(testRoot, true);
        if (File.Exists(fullStatePath)) File.Delete(fullStatePath);
        if (String.Equals(Path.GetDirectoryName(fullStatePath), recoveryDirectory, StringComparison.OrdinalIgnoreCase) &&
            Directory.Exists(recoveryDirectory) && Directory.GetFileSystemEntries(recoveryDirectory).Length == 0)
            Directory.Delete(recoveryDirectory);
        Console.WriteLine("Recovered loopback exemptions and removed the temporary AppContainer proof state.");
        return 0;
    }

    private static void WriteRecoveryState(string path, string profileName, string testRoot, List<LoopbackEntry> exemptions, string temporarySid = "")
    {
        var lines = new List<string> {
            Convert.ToBase64String(Encoding.UTF8.GetBytes(profileName)),
            Convert.ToBase64String(Encoding.UTF8.GetBytes(testRoot)),
            temporarySid
        };
        foreach (var entry in exemptions) lines.Add(entry.Sid + "\t" + entry.Attributes);
        File.WriteAllLines(path, lines.ToArray(), Encoding.UTF8);
    }

    private static List<LoopbackEntry> GetLoopbackExemptions()
    {
        uint count;
        IntPtr entries;
        var result = NetworkIsolationGetAppContainerConfig(out count, out entries);
        if (result != 0) throw new InvalidOperationException("NetworkIsolationGetAppContainerConfig failed. Error " + result);
        var snapshot = new List<LoopbackEntry>();
        try
        {
            var size = Marshal.SizeOf(typeof(SidAndAttributes));
            for (var i = 0; i < count; i++)
            {
                var item = (SidAndAttributes)Marshal.PtrToStructure(IntPtr.Add(entries, i * size), typeof(SidAndAttributes));
                snapshot.Add(new LoopbackEntry { Sid = GetSidString(item.Sid), Attributes = item.Attributes });
            }
            return snapshot;
        }
        finally { FreeSidAndAttributes(entries, count); }
    }

    private static void SetLoopbackExemptions(List<LoopbackEntry> entries)
    {
        var size = Marshal.SizeOf(typeof(SidAndAttributes));
        var array = Marshal.AllocHGlobal(Math.Max(size, size * entries.Count));
        var allocatedSids = new List<IntPtr>();
        try
        {
            for (var i = 0; i < entries.Count; i++)
            {
                var sid = IntPtr.Zero;
                if (!ConvertStringSidToSidW(entries[i].Sid, out sid))
                    throw new InvalidOperationException("ConvertStringSidToSidW failed. Error " + Marshal.GetLastWin32Error());
                allocatedSids.Add(sid);
                Marshal.StructureToPtr(new SidAndAttributes { Sid = sid, Attributes = entries[i].Attributes }, IntPtr.Add(array, i * size), false);
            }
            var result = NetworkIsolationSetAppContainerConfig((uint)entries.Count, array);
            if (result != 0) throw new InvalidOperationException("NetworkIsolationSetAppContainerConfig failed. Error " + result);
        }
        finally
        {
            foreach (var sid in allocatedSids) LocalFree(sid);
            Marshal.FreeHGlobal(array);
        }
    }

    private static void AddLoopbackExemption(IntPtr appContainerSid)
    {
        using (var mutex = AcquireLoopbackConfigMutex())
        {
            try
            {
                var sid = GetSidString(appContainerSid);
                var updated = GetLoopbackExemptions();
                updated.Add(new LoopbackEntry { Sid = sid, Attributes = 0 });
                SetLoopbackExemptions(updated);
            }
            finally { mutex.ReleaseMutex(); }
        }
    }

    private static void RemoveLoopbackExemption(string sid)
    {
        using (var mutex = AcquireLoopbackConfigMutex())
        {
            try
            {
                var current = GetLoopbackExemptions();
                current.RemoveAll(entry => String.Equals(entry.Sid, sid, StringComparison.OrdinalIgnoreCase));
                SetLoopbackExemptions(current);
            }
            finally { mutex.ReleaseMutex(); }
        }
    }

    private static Mutex AcquireLoopbackConfigMutex()
    {
        var mutex = new Mutex(false, @"Global\ClaudeEnv-AppContainerLoopbackProof");
        try
        {
            try
            {
                if (!mutex.WaitOne(TimeSpan.FromSeconds(30)))
                    throw new TimeoutException("Another ClaudeEnv WFP proof is still changing loopback exemptions.");
            }
            catch (AbandonedMutexException)
            {
                Console.Error.WriteLine("Recovered an abandoned ClaudeEnv loopback configuration lock.");
            }
            return mutex;
        }
        catch
        {
            mutex.Dispose();
            throw;
        }
    }

    private static void AssertExemptionCleanup(List<LoopbackEntry> prior, string temporarySid)
    {
        var current = GetLoopbackExemptions();
        if (current.Exists(entry => String.Equals(entry.Sid, temporarySid, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Temporary loopback exemption remains after cleanup.");
        foreach (var oldEntry in prior)
            if (!current.Exists(entry => String.Equals(entry.Sid, oldEntry.Sid, StringComparison.OrdinalIgnoreCase) && entry.Attributes == oldEntry.Attributes))
                throw new InvalidOperationException("A pre-existing loopback exemption changed during the proof: " + oldEntry.Sid);
    }

    private static void AssertLoopbackExemptionPresent(string temporarySid)
    {
        var current = GetLoopbackExemptions();
        var entry = current.Find(item => String.Equals(item.Sid, temporarySid, StringComparison.OrdinalIgnoreCase));
        if (entry == null)
            throw new InvalidOperationException("The temporary AppContainer SID was not added to the loopback exemption list.");
        Console.WriteLine("Temporary loopback exemption is present with SID attributes " + entry.Attributes + ".");
    }

    private static List<string> AssertProofOutcomes(string reportPath, TcpListener relayListener, Socket udpListener)
    {
        var failures = new List<string>();
        var report = File.ReadAllLines(reportPath);
        var relay = FindReport(report, "Loopback TCP relay=");
        var otherTcp = FindReport(report, "Other loopback TCP=");
        if (relay != "connected") failures.Add("Exact relay TCP permit was not observed (" + relay + ").");
        else Console.WriteLine("Exact relay TCP=pass.");
        if (otherTcp != "SocketException" && otherTcp != "timeout")
            failures.Add("Second loopback TCP result was not a blocked connection (" + otherTcp + ").");
        else Console.WriteLine("Second loopback TCP=blocked (" + otherTcp + ").");
        if (!relayListener.Pending()) failures.Add("Relay listener did not observe the allowed connection.");
        foreach (var key in new[] { "Direct IPv4 TCP=", "Direct IPv6 TCP=", "Direct UDP DNS=" })
        {
            var value = FindReport(report, key);
            if (!IsBlockedProbeResult(key, value))
                failures.Add(key + "unexpectedly succeeded or received a DNS response (" + value + ").");
            else Console.WriteLine(key + "blocked without a response (" + value + ").");
        }
        var packet = new byte[16];
        EndPoint sender = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            var count = udpListener.ReceiveFrom(packet, ref sender);
            failures.Add("Loopback UDP listener received " + count + " bytes.");
        }
        catch (SocketException exception)
        {
            if (exception.SocketErrorCode != SocketError.TimedOut) throw;
            Console.WriteLine("Loopback UDP listener received no datagram (pass).");
        }
        if (failures.Count == 0)
            Console.WriteLine("WFP observations: exact relay TCP, direct egress blocking, and loopback isolation passed.");
        return failures;
    }

    private static bool IsBlockedProbeResult(string key, string value)
    {
        if (String.IsNullOrEmpty(value) || value == "missing") return false;

        return value == "SocketException" || value == "timeout" ||
            value == "socket-TimedOut" || value == "socket-NetworkUnreachable" ||
            value == "socket-HostUnreachable" || value == "socket-AccessDenied" ||
            value == "socket-ConnectionRefused";
    }

    private static string FindReport(string[] report, string prefix)
    {
        foreach (var line in report) if (line.StartsWith(prefix, StringComparison.Ordinal)) return line.Substring(prefix.Length);
        return "missing";
    }

    private static void FreeSidAndAttributes(IntPtr entries, uint count)
    {
        if (entries == IntPtr.Zero) return;
        var heap = GetProcessHeap();
        var size = Marshal.SizeOf(typeof(SidAndAttributes));
        for (var i = 0; i < count; i++)
        {
            var item = (SidAndAttributes)Marshal.PtrToStructure(IntPtr.Add(entries, i * size), typeof(SidAndAttributes));
            if (item.Sid != IntPtr.Zero) HeapFree(heap, 0, item.Sid);
        }
        HeapFree(heap, 0, entries);
    }

    private static List<PolicyFilter> BuildPolicyPlan()
    {
        return new List<PolicyFilter> {
            new PolicyFilter { Permit = true, IsHardAction = true, Layer = LayerV4, Conditions = new[] { "package", "tcp", "127.0.0.1", "relay-port" } },
            new PolicyFilter { Permit = false, IsHardAction = true, Layer = LayerV4, Conditions = new[] { "package" } },
            new PolicyFilter { Permit = false, IsHardAction = true, Layer = LayerV6, Conditions = new[] { "package" } }
        };
    }

    private static void ApplyPolicy(IntPtr engine, Guid subLayerKey, IntPtr packageSid, int relayPort)
    {
        var subLayer = new FwpmSubLayer0 {
            SubLayerKey = subLayerKey,
            DisplayData = new FwpmDisplayData0 { Name = Marshal.StringToHGlobalUni("ClaudeEnv temporary proof"), Description = Marshal.StringToHGlobalUni("Dynamic AppContainer feasibility filters") },
            Weight = UInt16.MaxValue
        };
        try { ThrowWfpError(FwpmSubLayerAdd0(engine, ref subLayer, IntPtr.Zero), "FwpmSubLayerAdd0"); }
        finally { Marshal.FreeHGlobal(subLayer.DisplayData.Name); Marshal.FreeHGlobal(subLayer.DisplayData.Description); }

        foreach (var filter in BuildPolicyPlan()) AddFilter(engine, subLayerKey, packageSid, filter, relayPort);
    }

    private static void AddFilter(IntPtr engine, Guid subLayerKey, IntPtr packageSid, PolicyFilter policy, int relayPort)
    {
        var permit = policy.Permit;
        var conditionValues = new List<IntPtr>();
        var conditions = new List<FwpmFilterCondition0>();
        foreach (var condition in policy.Conditions)
        {
            if (condition == "package") conditions.Add(SidCondition(PackageCondition, packageSid));
            else if (condition == "tcp") conditions.Add(UInt8Condition(ProtocolCondition, 6));
            else if (condition == "127.0.0.1")
            {
                var addressCondition = V4AddressCondition(RemoteAddressCondition, RelayLoopbackAddressHostOrder, UInt32.MaxValue);
                conditions.Add(addressCondition);
                conditionValues.Add(addressCondition.ConditionValue.Pointer);
            }
            else if (condition == "relay-port") conditions.Add(UInt16Condition(RemotePortCondition, (ushort)relayPort));
            else throw new InvalidOperationException("Unknown deterministic WFP condition " + condition);
        }
        var array = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FwpmFilterCondition0)) * conditions.Count);
        var weightValue = Marshal.AllocHGlobal(sizeof(ulong));
        var name = Marshal.StringToHGlobalUni(permit ? "Permit exact relay TCP" : "Block other package egress");
        var description = Marshal.StringToHGlobalUni("Temporary dynamic AppContainer proof");
        try
        {
            for (var i = 0; i < conditions.Count; i++) Marshal.StructureToPtr(conditions[i], IntPtr.Add(array, i * Marshal.SizeOf(typeof(FwpmFilterCondition0))), false);
            Marshal.WriteInt64(weightValue, permit ? 0x0000ffffffffffffL : 1L);
            var filter = new FwpmFilter0 {
                FilterKey = Guid.NewGuid(),
                DisplayData = new FwpmDisplayData0 { Name = name, Description = description },
                Flags = policy.IsHardAction ? 0u : FwpmFilterFlagClearActionRight,
                LayerKey = policy.Layer,
                SubLayerKey = subLayerKey,
                Weight = new FwpValue0 { Type = FwpUint64, UInt64 = weightValue },
                NumFilterConditions = (uint)conditions.Count,
                FilterCondition = array,
                Action = new FwpmAction0 { Type = permit ? FwpActionPermit : FwpActionBlock }
            };
            ulong filterId;
            ThrowWfpError(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out filterId), "FwpmFilterAdd0");
            Console.WriteLine("Installed dynamic WFP filter " + filterId + ": " + (permit ? "exact relay permit" : "package deny"));
        }
        finally
        {
            Marshal.FreeHGlobal(array); Marshal.FreeHGlobal(weightValue); Marshal.FreeHGlobal(name); Marshal.FreeHGlobal(description);
            foreach (var value in conditionValues) Marshal.FreeHGlobal(value);
        }
    }

    private static FwpmFilterCondition0 SidCondition(Guid key, IntPtr sid)
    {
        return new FwpmFilterCondition0 { FieldKey = key, MatchType = FwpMatchEqual, ConditionValue = new FwpConditionValue0 { Type = FwpSid, Sid = sid } };
    }
    private static FwpmFilterCondition0 UInt8Condition(Guid key, byte value)
    {
        return new FwpmFilterCondition0 { FieldKey = key, MatchType = FwpMatchEqual, ConditionValue = new FwpConditionValue0 { Type = FwpUint8, UInt8 = value } };
    }
    private static FwpmFilterCondition0 UInt16Condition(Guid key, ushort value)
    {
        return new FwpmFilterCondition0 { FieldKey = key, MatchType = FwpMatchEqual, ConditionValue = new FwpConditionValue0 { Type = FwpUint16, UInt16 = value } };
    }
    private static FwpmFilterCondition0 UInt32Condition(Guid key, uint value)
    {
        return new FwpmFilterCondition0 { FieldKey = key, MatchType = FwpMatchEqual, ConditionValue = new FwpConditionValue0 { Type = FwpUint32, UInt32 = value } };
    }
    private static FwpmFilterCondition0 V4AddressCondition(Guid key, uint address, uint mask)
    {
        var value = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FwpV4AddressAndMask)));
        Marshal.StructureToPtr(new FwpV4AddressAndMask { Address = address, Mask = mask }, value, false);
        return new FwpmFilterCondition0 {
            FieldKey = key,
            MatchType = FwpMatchEqual,
            ConditionValue = new FwpConditionValue0 { Type = FwpV4AddressMask, Pointer = value }
        };
    }
    private static void ThrowWfpError(uint result, string api)
    {
        if (result != 0) throw new InvalidOperationException(api + " failed. Error " + result);
    }

    private static readonly Guid LayerV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid LayerV6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid PackageCondition = new Guid("71bc78fa-f17c-4997-a602-6abb261f351c");
    private static readonly Guid RemoteAddressCondition = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid RemotePortCondition = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid ProtocolCondition = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");

    private sealed class LoopbackEntry
    {
        public string Sid;
        public uint Attributes;
    }
    private sealed class PolicyFilter
    {
        public bool Permit;
        public bool IsHardAction;
        public Guid Layer;
        public string[] Conditions;
    }
    private sealed class CapabilityInfo : IDisposable
    {
        private IntPtr sid;
        private IntPtr attributes;
        public IntPtr AttributesPointer { get { return attributes; } }
        public IntPtr Sid { get { return sid; } }

        private CapabilityInfo(IntPtr capabilitySid, IntPtr attributesPointer)
        {
            sid = capabilitySid;
            attributes = attributesPointer;
        }

        public static CapabilityInfo Create(string capabilityName)
        {
            IntPtr groupSids = IntPtr.Zero;
            IntPtr capabilitySids = IntPtr.Zero;
            uint groupSidCount = 0;
            uint capabilitySidCount = 0;
            IntPtr capabilitySid = IntPtr.Zero;
            IntPtr capabilityAttributes = IntPtr.Zero;
            var capabilitySidTransferred = false;
            try
            {
                if (!DeriveCapabilitySidsFromName(capabilityName, out groupSids, out groupSidCount,
                    out capabilitySids, out capabilitySidCount))
                    throw new InvalidOperationException("Could not derive the " + capabilityName + " AppContainer capability SID. Error " + Marshal.GetLastWin32Error());
                if (capabilitySidCount != 1 || capabilitySids == IntPtr.Zero)
                    throw new InvalidOperationException("Expected one SID for AppContainer capability " + capabilityName + ".");

                capabilitySid = Marshal.ReadIntPtr(capabilitySids);
                capabilityAttributes = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SidAndAttributes)));
                Marshal.StructureToPtr(new SidAndAttributes { Sid = capabilitySid, Attributes = SeGroupEnabled }, capabilityAttributes, false);
                var result = new CapabilityInfo(capabilitySid, capabilityAttributes);
                capabilitySidTransferred = true;
                capabilitySid = IntPtr.Zero;
                capabilityAttributes = IntPtr.Zero;
                return result;
            }
            finally
            {
                FreeSidArray(groupSids, groupSidCount);
                if (capabilitySids != IntPtr.Zero)
                {
                    for (var i = 0; i < capabilitySidCount; i++)
                    {
                        if (capabilitySidTransferred && i == 0) continue;
                        var sid = Marshal.ReadIntPtr(capabilitySids, checked((int)(i * (uint)IntPtr.Size)));
                        if (sid != IntPtr.Zero) LocalFree(sid);
                    }
                    LocalFree(capabilitySids);
                    capabilitySid = IntPtr.Zero;
                }
                if (capabilitySid != IntPtr.Zero) LocalFree(capabilitySid);
                if (capabilityAttributes != IntPtr.Zero) Marshal.FreeHGlobal(capabilityAttributes);
            }
        }

        private static void FreeSidArray(IntPtr sidArray, uint sidCount)
        {
            if (sidArray == IntPtr.Zero) return;
            for (var i = 0; i < sidCount; i++)
            {
                var sid = Marshal.ReadIntPtr(sidArray, checked((int)(i * (uint)IntPtr.Size)));
                if (sid != IntPtr.Zero) LocalFree(sid);
            }
            LocalFree(sidArray);
        }

        public void Dispose()
        {
            if (sid != IntPtr.Zero)
            {
                LocalFree(sid);
                sid = IntPtr.Zero;
            }
            if (attributes != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(attributes);
                attributes = IntPtr.Zero;
            }
        }
    }
    private sealed class WfpSession : IDisposable
    {
        public IntPtr Handle { get; private set; }
        private WfpSession(IntPtr handle) { Handle = handle; }
        public static WfpSession Open()
        {
            var name = Marshal.StringToHGlobalUni("ClaudeEnv feasibility proof");
            var description = Marshal.StringToHGlobalUni("Dynamic-only test session");
            try
            {
                var session = new FwpmSession0 { DisplayData = new FwpmDisplayData0 { Name = name, Description = description }, Flags = FwpmSessionFlagDynamic };
                IntPtr engine;
                ThrowWfpError(FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, ref session, out engine), "FwpmEngineOpen0");
                return new WfpSession(engine);
            }
            finally { Marshal.FreeHGlobal(name); Marshal.FreeHGlobal(description); }
        }
        public void Dispose()
        {
            if (Handle == IntPtr.Zero) return;
            var handle = Handle; Handle = IntPtr.Zero;
            ThrowWfpError(FwpmEngineClose0(handle), "FwpmEngineClose0");
        }
    }

    private static void RunInside(string[] args)
    {
        var testRoot = args[1];
        var customerProject = args[2];
        var projectRoot = args[3];
        var claudePath = args[4];
        var tcpPort = Int32.Parse(args[5]);
        var deniedTcpPort = Int32.Parse(args[6]);
        var udpPort = Int32.Parse(args[7]);
        var lines = new List<string>();

        lines.Add("AppContainer SID=" + GetCurrentAppContainerSid());
        lines.Add("Customer project file access=" + TryRead(Path.Combine(customerProject, ".gitignore")));
        lines.Add("Granted project read/write=" + TryProjectReadWrite(projectRoot));
        lines.Add("Claude profile directory access=" + TryListDirectory(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude")));
        lines.Add("Loopback TCP relay=" + TryTcpConnect("127.0.0.1", tcpPort));
        lines.Add("Other loopback TCP=" + TryTcpConnect("127.0.0.1", deniedTcpPort));
        lines.Add("Loopback UDP send=" + TryUdpSend(udpPort));
        lines.Add("Direct IPv4 TCP=" + TryTcpConnect("1.1.1.1", 443));
        lines.Add("Direct IPv6 TCP=" + TryTcpConnect("2606:4700:4700::1111", 443));
        lines.Add("Direct UDP DNS=" + TryUdpDnsQuery("1.1.1.1", "example.com"));
        var systemDnsQueryName = Guid.NewGuid().ToString("N") + ".example.com";
        lines.Add("AppContainer process ID=" + Process.GetCurrentProcess().Id);
        lines.Add("System DNS query name=" + systemDnsQueryName);
        lines.Add("System DNS lookup=" + TryDnsLookup(systemDnsQueryName));
        lines.Add("Claude Code version=" + TryClaudeVersion(claudePath));

        File.WriteAllLines(Path.Combine(testRoot, "parent.txt"), lines.ToArray(), Encoding.UTF8);

        var self = Assembly.GetExecutingAssembly().Location;
        var start = new ProcessStartInfo(self, "--child " + Quote(testRoot));
        start.WorkingDirectory = testRoot;
        start.UseShellExecute = false;
        try
        {
            using (var child = Process.Start(start))
            {
                if (child == null || !child.WaitForExit(12000))
                {
                    if (child != null) child.Kill();
                    File.WriteAllText(Path.Combine(testRoot, "child-start.txt"), "child timed out");
                }
                else
                {
                    File.WriteAllText(Path.Combine(testRoot, "child-start.txt"), "child exit=" + child.ExitCode);
                }
            }
        }
        catch (Exception exception)
        {
            File.WriteAllText(Path.Combine(testRoot, "child-start.txt"),
                "child launch=" + exception.GetType().Name + ": " + exception.Message);
        }
    }

    private static void WriteIdentityReport(string testRoot, string name)
    {
        var lines = new[] { "AppContainer SID=" + GetCurrentAppContainerSid() };
        File.WriteAllLines(Path.Combine(testRoot, name + ".txt"), lines, Encoding.UTF8);
    }

    private static string TryRead(string path)
    {
        try { File.ReadAllText(path); return "readable"; }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryListDirectory(string path)
    {
        try { Directory.GetFileSystemEntries(path); return "listable"; }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryProjectReadWrite(string path)
    {
        try
        {
            var marker = Path.Combine(path, ".appcontainer-proof");
            var original = File.ReadAllText(Path.Combine(path, ".gitignore"));
            File.WriteAllText(marker, original, Encoding.UTF8);
            File.Delete(marker);
            return "passed";
        }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string FileHash(string path)
    {
        using (var input = File.OpenRead(path))
        using (var sha = System.Security.Cryptography.SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "");
    }

    private static string TryTcpConnect(string host, int port)
    {
        var family = host.IndexOf(':') >= 0 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        using (var client = new TcpClient(family))
        {
            IAsyncResult result = null;
            try
            {
                result = client.BeginConnect(host, port, null, null);
                if (!result.AsyncWaitHandle.WaitOne(2500)) return "timeout";
                client.EndConnect(result);
                return "connected";
            }
            catch (Exception exception) { return exception.GetType().Name; }
            finally { if (result != null) result.AsyncWaitHandle.Close(); }
        }
    }

    private static string TryUdpSend(int port)
    {
        try
        {
            using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                return "sent-" + socket.SendTo(new byte[] { 0x01 }, new IPEndPoint(IPAddress.Loopback, port));
        }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryDnsLookup(string host)
    {
        try { return "resolved-" + Dns.GetHostAddresses(host).Length; }
        catch (SocketException exception) { return "socket-" + exception.SocketErrorCode; }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryUdpDnsQuery(string resolver, string host)
    {
        var labels = host.Split('.');
        var query = new List<byte> { 0x5A, 0x31, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        foreach (var label in labels)
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            query.Add((byte)bytes.Length);
            query.AddRange(bytes);
        }
        query.AddRange(new byte[] { 0x00, 0x00, 0x01, 0x00, 0x01 });
        try
        {
            using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                socket.ReceiveTimeout = 1500;
                socket.SendTimeout = 1500;
                socket.Connect(IPAddress.Parse(resolver), 53);
                socket.Send(query.ToArray());
                var response = new byte[512];
                var count = socket.Receive(response);
                return count >= 12 && response[0] == 0x5A && response[1] == 0x31
                    ? "received-response" : "received-unexpected-response";
            }
        }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryClaudeVersion(string claudePath)
    {
        if (String.IsNullOrWhiteSpace(claudePath)) return "Claude CLI not found on host";
        try
        {
            var start = new ProcessStartInfo(claudePath, "--version");
            start.UseShellExecute = false;
            start.RedirectStandardOutput = true;
            start.RedirectStandardError = true;
            start.CreateNoWindow = true;
            using (var process = Process.Start(start))
            {
                if (process == null) return "process creation failed";
                if (!process.WaitForExit(10000)) { process.Kill(); return "timeout"; }
                var output = (process.StandardOutput.ReadToEnd() + " " + process.StandardError.ReadToEnd()).Trim();
                return "exit-" + process.ExitCode + " " + (output.Length > 160 ? output.Substring(0, 160) : output);
            }
        }
        catch (Exception exception) { return exception.GetType().Name + ": " + exception.Message; }
    }

    private static int StartInAppContainer(string executablePath, string arguments, string workingDirectory,
        IntPtr appContainerSid, CapabilityInfo networkCapability, int timeoutMilliseconds)
    {
        IntPtr attributeList = IntPtr.Zero;
        IntPtr attributeValue = IntPtr.Zero;
        IntPtr commandLine = IntPtr.Zero;
        IntPtr job = IntPtr.Zero;
        var startup = new StartupInfoEx();
        startup.StartupInfo.Cb = Marshal.SizeOf(typeof(StartupInfoEx));
        var process = new ProcessInformation();
        var resumed = false;
        try
        {
            job = CreateProofJob();
            var attributeSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attributeSize);
            attributeList = Marshal.AllocHGlobal(attributeSize);
            if (!InitializeProcThreadAttributeList(attributeList, 1, 0, ref attributeSize))
                throw new InvalidOperationException("InitializeProcThreadAttributeList failed. Error " + Marshal.GetLastWin32Error());

            var capabilities = new SecurityCapabilities();
            capabilities.AppContainerSid = appContainerSid;
            capabilities.Capabilities = networkCapability == null ? IntPtr.Zero : networkCapability.AttributesPointer;
            capabilities.CapabilityCount = networkCapability == null ? 0u : 1u;
            attributeValue = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecurityCapabilities)));
            Marshal.StructureToPtr(capabilities, attributeValue, false);
            if (!UpdateProcThreadAttribute(attributeList, 0, (IntPtr)ProcThreadAttributeSecurityCapabilities,
                attributeValue, (IntPtr)Marshal.SizeOf(typeof(SecurityCapabilities)), IntPtr.Zero, IntPtr.Zero))
                throw new InvalidOperationException("UpdateProcThreadAttribute failed. Error " + Marshal.GetLastWin32Error());

            startup.AttributeList = attributeList;
            commandLine = Marshal.StringToHGlobalUni(Quote(executablePath) + " " + arguments);
            var created = CreateProcessW(executablePath, commandLine, IntPtr.Zero, IntPtr.Zero, false,
                ExtendedStartupInfoPresent | CreateUnicodeEnvironment | CreateSuspended, IntPtr.Zero, workingDirectory,
                ref startup, out process);
            if (!created) throw new InvalidOperationException("CreateProcessW failed. Error " + Marshal.GetLastWin32Error());
            if (!AssignProcessToJobObject(job, process.Process))
                throw new InvalidOperationException("AssignProcessToJobObject failed. Error " + Marshal.GetLastWin32Error());
            if (ResumeThread(process.Thread) == UInt32.MaxValue)
                throw new InvalidOperationException("ResumeThread failed. Error " + Marshal.GetLastWin32Error());
            resumed = true;

            var wait = WaitForSingleObject(process.Process, (uint)timeoutMilliseconds);
            if (wait == 0x00000102)
            {
                TerminateProcess(process.Process, 124);
                WaitForSingleObject(process.Process, 5000);
                return 124;
            }
            uint exitCode;
            if (!GetExitCodeProcess(process.Process, out exitCode)) return 125;
            return unchecked((int)exitCode);
        }
        finally
        {
            if (process.Process != IntPtr.Zero && !resumed)
                TerminateProcess(process.Process, 125);
            if (job != IntPtr.Zero) CloseHandle(job);
            if (process.Thread != IntPtr.Zero) CloseHandle(process.Thread);
            if (process.Process != IntPtr.Zero) CloseHandle(process.Process);
            if (attributeList != IntPtr.Zero)
            {
                DeleteProcThreadAttributeList(attributeList);
                Marshal.FreeHGlobal(attributeList);
            }
            if (attributeValue != IntPtr.Zero) Marshal.FreeHGlobal(attributeValue);
            if (commandLine != IntPtr.Zero) Marshal.FreeHGlobal(commandLine);
        }
    }

    private static IntPtr CreateProofJob()
    {
        var job = CreateJobObjectW(IntPtr.Zero, null);
        if (job == IntPtr.Zero)
            throw new InvalidOperationException("CreateJobObjectW failed. Error " + Marshal.GetLastWin32Error());

        var limits = new JobObjectExtendedLimits();
        limits.BasicLimitInformation.LimitFlags = JobObjectLimitKillOnJobClose;
        var buffer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(JobObjectExtendedLimits)));
        try
        {
            Marshal.StructureToPtr(limits, buffer, false);
            if (!SetInformationJobObject(job, JobObjectInfoExtendedLimitInformation, buffer,
                (uint)Marshal.SizeOf(typeof(JobObjectExtendedLimits))))
                throw new InvalidOperationException("SetInformationJobObject failed. Error " + Marshal.GetLastWin32Error());
            return job;
        }
        catch
        {
            CloseHandle(job);
            throw;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static void CreateAppContainerProfile(string name, CapabilityInfo networkCapability, out IntPtr sid)
    {
        var capabilities = networkCapability == null ? IntPtr.Zero : networkCapability.AttributesPointer;
        var capabilityCount = networkCapability == null ? 0u : 1u;
        var result = CreateAppContainerProfile(name, "Temporary ClaudeEnv proof", "Temporary test profile",
            capabilities, capabilityCount, out sid);
        if (result < 0) Marshal.ThrowExceptionForHR(result);
    }

    private static void GrantTestFolderAccess(string path, IntPtr sid)
    {
        var identity = new SecurityIdentifier(GetSidString(sid));
        var security = Directory.GetAccessControl(path);
        security.AddAccessRule(new FileSystemAccessRule(identity,
            FileSystemRights.Modify | FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        Directory.SetAccessControl(path, security);
    }

    private static string GetCurrentAppContainerSid()
    {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x0008, out token))
            throw new InvalidOperationException("OpenProcessToken failed. Error " + Marshal.GetLastWin32Error());
        try
        {
            uint length;
            GetTokenInformation(token, TokenAppContainerSid, IntPtr.Zero, 0, out length);
            var buffer = Marshal.AllocHGlobal((int)length);
            try
            {
                if (!GetTokenInformation(token, TokenAppContainerSid, buffer, length, out length))
                    throw new InvalidOperationException("GetTokenInformation failed. Error " + Marshal.GetLastWin32Error());
                var info = (AppContainerInformation)Marshal.PtrToStructure(buffer, typeof(AppContainerInformation));
                return GetSidString(info.TokenAppContainer);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { CloseHandle(token); }
    }

    private static string GetSidString(IntPtr sid)
    {
        IntPtr text;
        if (!ConvertSidToStringSidW(sid, out text))
            throw new InvalidOperationException("ConvertSidToStringSidW failed. Error " + Marshal.GetLastWin32Error());
        try { return Marshal.PtrToStringUni(text); }
        finally { LocalFree(text); }
    }

    private static void PrintReport(string path)
    {
        if (!File.Exists(path))
        {
            Console.WriteLine(Path.GetFileName(path) + ": unavailable");
            var startPath = Path.Combine(Path.GetDirectoryName(path), "child-start.txt");
            if (File.Exists(startPath)) Console.WriteLine(File.ReadAllText(startPath));
            return;
        }
        Console.WriteLine(Path.GetFileName(path) + ":");
        foreach (var line in File.ReadAllLines(path)) Console.WriteLine("  " + line);
    }

    private static string Quote(string value)
    {
        var text = value ?? "";
        var result = new StringBuilder("\"");
        var slashCount = 0;
        foreach (var character in text)
        {
            if (character == '\\')
            {
                slashCount++;
                continue;
            }
            if (character == '"')
            {
                result.Append('\\', slashCount * 2 + 1);
                result.Append('"');
                slashCount = 0;
                continue;
            }
            result.Append('\\', slashCount);
            slashCount = 0;
            result.Append(character);
        }
        result.Append('\\', slashCount * 2);
        result.Append('"');
        return result.ToString();
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Cb;
        public string Reserved;
        public string Desktop;
        public string Title;
        public int X;
        public int Y;
        public int XSize;
        public int YSize;
        public int XCountChars;
        public int YCountChars;
        public int FillAttribute;
        public int Flags;
        public short ShowWindow;
        public short Reserved2;
        public IntPtr Reserved2Pointer;
        public IntPtr StandardInput;
        public IntPtr StandardOutput;
        public IntPtr StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        public StartupInfo StartupInfo;
        public IntPtr AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr Process;
        public IntPtr Thread;
        public uint ProcessId;
        public uint ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityCapabilities
    {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AppContainerInformation
    {
        public IntPtr TokenAppContainer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes { public IntPtr Sid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmDisplayData0 { public IntPtr Name; public IntPtr Description; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpByteBlob { public uint Size; public IntPtr Data; }
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpValue0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public IntPtr UInt64;
    }
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpConditionValue0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public byte UInt8;
        [FieldOffset(8)] public ushort UInt16;
        [FieldOffset(8)] public uint UInt32;
        [FieldOffset(8)] public IntPtr Pointer;
        [FieldOffset(8)] public IntPtr Sid;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpV4AddressAndMask { public uint Address; public uint Mask; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilterCondition0 { public Guid FieldKey; public uint MatchType; public FwpConditionValue0 ConditionValue; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmAction0 { public uint Type; public Guid CalloutKey; }
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpmFilterContext0
    {
        [FieldOffset(0)] public ulong RawContext;
        [FieldOffset(0)] public Guid ProviderContextKey;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilter0
    {
        public Guid FilterKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FwpByteBlob ProviderData;
        public Guid LayerKey;
        public Guid SubLayerKey;
        public FwpValue0 Weight;
        public uint NumFilterConditions;
        public IntPtr FilterCondition;
        public FwpmAction0 Action;
        public FwpmFilterContext0 Context;
        public IntPtr Reserved;
        public ulong FilterId;
        public FwpValue0 EffectiveWeight;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSubLayer0
    {
        public Guid SubLayerKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FwpByteBlob ProviderData;
        public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FwpmSession0
    {
        public Guid SessionKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public uint TxnWaitTimeoutInMSec;
        public uint ProcessId;
        public IntPtr Sid;
        public string Username;
        [MarshalAs(UnmanagedType.Bool)] public bool KernelMode;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimitInformation
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectExtendedLimits
    {
        public JobObjectBasicLimitInformation BasicLimitInformation;
        public IoCounters IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int CreateAppContainerProfile(string appContainerName, string displayName, string description,
        IntPtr capabilities, uint capabilityCount, out IntPtr appContainerSid);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int DeleteAppContainerProfile(string appContainerName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr attributeList, int attributeCount,
        int flags, ref IntPtr size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr attributeList, uint flags, IntPtr attribute,
        IntPtr value, IntPtr size, IntPtr previousValue, IntPtr returnSize);

    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(IntPtr attributeList);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string applicationName, IntPtr commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags,
        IntPtr environment, string currentDirectory, ref StartupInfoEx startupInfo,
        out ProcessInformation processInformation);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr jobAttributes, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr jobObjectInformation, uint jobObjectInformationLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll")]
    private static extern void ExitProcess(uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int tokenInformationClass, IntPtr tokenInformation,
        uint tokenInformationLength, out uint returnLength);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr stringSid);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(string serverName, uint authnService, IntPtr authIdentity,
        ref FwpmSession0 session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FwpmSubLayer0 subLayer, IntPtr securityDescriptor);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FwpmFilter0 filter, IntPtr securityDescriptor, out ulong id);

    [DllImport("FirewallAPI.dll")]
    private static extern uint NetworkIsolationGetAppContainerConfig(out uint count, out IntPtr appContainerSids);

    [DllImport("FirewallAPI.dll")]
    private static extern uint NetworkIsolationSetAppContainerConfig(uint count, IntPtr appContainerSids);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSidToSidW(string stringSid, out IntPtr sid);

    [DllImport("KernelBase.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeriveCapabilitySidsFromName(string capabilityName,
        out IntPtr capabilityGroupSids, out uint capabilityGroupSidCount,
        out IntPtr capabilitySids, out uint capabilitySidCount);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetProcessHeap();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool HeapFree(IntPtr heap, uint flags, IntPtr memory);
}
