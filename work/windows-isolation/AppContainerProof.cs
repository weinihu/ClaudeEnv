using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

internal static class AppContainerProof
{
    private const int ProcThreadAttributeSecurityCapabilities = 0x00020009;
    private const int ProcThreadAttributeHandleList = 0x00020002;
    private const int ErrorInsufficientBuffer = 122;
    private const uint HandleFlagInherit = 0x00000001;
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
            if (args.Length > 1 && args[0] == "--verify-policy")
                return VerifyInterruptedPolicy(args[1]);
            if (args.Length > 0 && args[0] == "--inside")
            {
                RunInside(args);
                return 0;
            }

            if (args.Length > 0 && args[0] == "--child")
            {
                return RunChild(args);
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
            Console.WriteLine("Usage: AppContainerProof.exe --self-test | --recover <state-file> | --run <project-root> [claude.exe] [--wfp] [--wfp-no-loopback-exemption] [--cross-process-loopback] [--inject-failure-after-policy|--simulate-interruption-after-policy]");
            return 2;
        }

        var customerProject = Path.GetFullPath(args[1]);
        string claudeSource = null;
        var wfpEnabled = false;
        var skipLoopbackExemption = false;
        var crossProcessLoopback = false;
        var injectFailureAfterPolicy = false;
        var simulateInterruptionAfterPolicy = false;
        for (var i = 2; i < args.Length; i++)
        {
            if (args[i] == "--wfp")
            {
                wfpEnabled = true;
            }
            else if (args[i] == "--wfp-no-loopback-exemption")
            {
                wfpEnabled = true;
                skipLoopbackExemption = true;
            }
            else if (args[i] == "--cross-process-loopback")
            {
                crossProcessLoopback = true;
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
        if (crossProcessLoopback && wfpEnabled && !skipLoopbackExemption)
            throw new ArgumentException("The cross-process adapter probe with WFP requires --wfp-no-loopback-exemption.");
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
        var expectedAppContainerSid = "";
        WfpSession wfpSession = null;
        WindowsWfpPolicySession protectedPolicySession = null;
        WindowsWfpPolicyIdentity protectedPolicyIdentity = null;
        WindowsWfpPolicyCleanupException protectedPolicyCleanup = null;
        var protectedPolicyMayExist = false;
        var protectedPolicyCleanupConfirmed = true;
        var appContainerProfileCleanupConfirmed = false;
        AnonymousPipeServerStream pipeToContainer = null;
        AnonymousPipeServerStream pipeFromContainer = null;
        Task pipeBridgeExchange = null;
        Mutex loopbackConfigMutex = null;
        var ownsLoopbackConfigMutex = false;
        List<LoopbackEntry> priorLoopback = null;
        var createdRecoveryDirectory = false;

        try
        {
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
                expectedAppContainerSid = DeriveAppContainerSid(profileName);
                WriteRecoveryState(recoveryFile, profileName, testRoot, priorLoopback, "", expectedAppContainerSid);
            }
            Directory.CreateDirectory(testRoot);
            CreateAppContainerProfile(profileName, out appContainerSid);
            if (wfpEnabled && !String.Equals(GetSidString(appContainerSid), expectedAppContainerSid, StringComparison.Ordinal))
                throw new InvalidOperationException("The created AppContainer SID does not match the SID committed to its recovery journal.");
            if (wfpEnabled) Console.WriteLine("WFP AppContainer privateNetworkClientServer capability=absent.");
            if (wfpEnabled && !skipLoopbackExemption)
                WriteRecoveryState(recoveryFile, profileName, testRoot, priorLoopback,
                    GetSidString(appContainerSid), GetSidString(appContainerSid));
            GrantTestFolderAccess(testRoot, appContainerSid);
            pipeToContainer = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
            pipeFromContainer = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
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
            var adapterFixture = skipLoopbackExemption || crossProcessLoopback;
            var testUnpermittedAdapterPort = wfpEnabled && skipLoopbackExemption;
            var adapterPort = 0;
            var unpermittedAdapterPort = 0;
            if (adapterFixture)
            {
                var adapterPortReservation = new TcpListener(IPAddress.Loopback, 0);
                adapterPortReservation.Start();
                adapterPort = ((IPEndPoint)adapterPortReservation.LocalEndpoint).Port;
                adapterPortReservation.Stop();
                if (testUnpermittedAdapterPort)
                {
                    var unpermittedPortReservation = new TcpListener(IPAddress.Loopback, 0);
                    unpermittedPortReservation.Start();
                    unpermittedAdapterPort = ((IPEndPoint)unpermittedPortReservation.LocalEndpoint).Port;
                    unpermittedPortReservation.Stop();
                }
            }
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
                if (!skipLoopbackExemption)
                {
                    WriteRecoveryState(recoveryFile, profileName, testRoot, priorLoopback,
                        GetSidString(appContainerSid), GetSidString(appContainerSid));
                    AddLoopbackExemption(appContainerSid);
                    AssertLoopbackExemptionPresent(GetSidString(appContainerSid));
                }
                else Console.WriteLine("Temporary AppContainer loopback exemption=not installed (experimental proof mode).");
                if (skipLoopbackExemption)
                {
                    protectedPolicyIdentity = WindowsWfpPolicySession.Prepare(GetSidString(appContainerSid), adapterPort);
                    WriteRecoveryPolicy(recoveryFile, protectedPolicyIdentity);
                    protectedPolicyMayExist = true;
                    protectedPolicyCleanupConfirmed = false;
                    protectedPolicySession = WindowsWfpPolicySession.Create(protectedPolicyIdentity);
                    try { protectedPolicySession.Install(); }
                    catch (WindowsWfpPolicyCleanupException cleanupFailure)
                    {
                        protectedPolicyCleanup = cleanupFailure;
                        throw;
                    }
                    catch
                    {
                        protectedPolicyMayExist = false;
                        protectedPolicyCleanupConfirmed = true;
                        throw;
                    }
                }
                else
                {
                    wfpSession = WfpSession.Open();
                    ApplyPolicy(wfpSession.Handle, Guid.NewGuid(), appContainerSid, tcpPort);
                }
                if (injectFailureAfterPolicy)
                {
                    Console.WriteLine("CLAUDEENV_WFP_POLICY_ACTIVE_INJECTION=PASS");
                    throw new InvalidOperationException("Injected cleanup failure after the WFP package blocks and exact adapter permit were installed.");
                }
                if (simulateInterruptionAfterPolicy)
                    ExitProcess(87);
            }
            Console.WriteLine("Starting restricted process...");

            var arguments = "--inside " + Quote(testRoot) + " " + Quote(customerProject) + " " +
                Quote(projectRoot) + " " + Quote(claudePath) + " " + tcpPort + " " + deniedTcpPort + " " + udpPort + " " +
                Quote(pipeToContainer.GetClientHandleAsString()) + " " + Quote(pipeFromContainer.GetClientHandleAsString()) + " " +
                (skipLoopbackExemption || testUnpermittedAdapterPort ? "1" : "0") + " " + (adapterFixture ? "1" : "0") + " " + adapterPort + " " +
                (testUnpermittedAdapterPort ? unpermittedAdapterPort : 0);
            var inheritedPipeHandles = new[] {
                pipeToContainer.ClientSafePipeHandle.DangerousGetHandle(),
                pipeFromContainer.ClientSafePipeHandle.DangerousGetHandle()
            };
            pipeBridgeExchange = Task.Run(() => ExchangeProofPipeBytes(pipeFromContainer, pipeToContainer));
            var exitCode = StartInAppContainer(executablePath, arguments, testRoot, appContainerSid,
                inheritedPipeHandles, () =>
                {
                    pipeToContainer.DisposeLocalCopyOfClientHandle();
                    pipeFromContainer.DisposeLocalCopyOfClientHandle();
                }, 30000);
            if (exitCode != 0)
                throw new InvalidOperationException("Restricted AppContainer process exited with code " + exitCode + ".");
            if (!pipeBridgeExchange.Wait(5000))
            {
                PrintReport(Path.Combine(testRoot, "parent.txt"));
                throw new TimeoutException("The AppContainer named-pipe round trip timed out.");
            }
            pipeBridgeExchange.GetAwaiter().GetResult();

            PrintReport(Path.Combine(testRoot, "parent.txt"));
            PrintReport(Path.Combine(testRoot, "child.txt"));
            var proofFailures = new List<string>();
            if (crossProcessLoopback) PrintReport(Path.Combine(testRoot, "adapter-child.txt"));
            if (FindReport(File.ReadAllLines(Path.Combine(testRoot, "parent.txt")), "AppContainer SID=") != sidText ||
                FindReport(File.ReadAllLines(Path.Combine(testRoot, "child.txt")), "AppContainer SID=") != sidText)
                proofFailures.Add("Child process did not retain the temporary AppContainer SID.");
            var parentReport = File.ReadAllLines(Path.Combine(testRoot, "parent.txt"));
            if (!String.IsNullOrWhiteSpace(sourceClaudePath))
            {
                var claudeVersion = FindReport(parentReport, "Claude Code version=");
                if (!IsSuccessfulClaudeVersionReport(claudeVersion))
                    proofFailures.Add("The byte-identical Claude Code CLI did not return a successful version inside its AppContainer: " + claudeVersion);
                else
                {
                    Console.WriteLine("Claude CLI AppContainer version=" + claudeVersion);
                    Console.WriteLine("CLAUDE_NATIVE_APPCONTAINER_VERSION=PASS");
                }
            }
            if (crossProcessLoopback && FindReport(parentReport, "Cross-process AppContainer loopback adapter=") != "connected")
                proofFailures.Add("The requested cross-process AppContainer adapter loopback proof failed.");
            if (skipLoopbackExemption &&
                FindReport(parentReport, "Unpermitted same-AppContainer loopback port=") != "timeout" &&
                FindReport(parentReport, "Unpermitted same-AppContainer loopback port=") != "SocketException-AccessDenied")
                proofFailures.Add("The requested second same-AppContainer-port denial proof did not pass.");
            if (wfpEnabled)
            {
                proofFailures.AddRange(AssertProofOutcomes(Path.Combine(testRoot, "parent.txt"), tcpListener, udpListener,
                    requireRelayConnection: !skipLoopbackExemption, requireUnpermittedAdapterBlock: skipLoopbackExemption));
                if (TryTcpConnect("127.0.0.1", deniedTcpPort) != "connected")
                    proofFailures.Add("WFP proof changed unrelated host loopback access.");
                else Console.WriteLine("Unrelated host direct loopback TCP before and after policy=connected (pass).");
                var directNetworkAfter = TryTcpConnect("1.1.1.1", 443);
                if (directNetworkAfter != "connected") proofFailures.Add("WFP proof changed unrelated host direct networking: " + directNetworkAfter);
                else Console.WriteLine("Unrelated host direct IPv4 TCP after policy=connected (pass).");
            }
            Console.WriteLine("Restricted process exit code: " + exitCode);
            if (proofFailures.Count > 0)
                throw new InvalidOperationException("AppContainer proof failed: " + String.Join("; ", proofFailures.ToArray()));
            if (skipLoopbackExemption) Console.WriteLine("Experimental no-exemption WFP guard checks=passed.");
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
                catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
                try { if (protectedPolicySession != null) protectedPolicySession.Dispose(); }
                catch (Exception exception)
                {
                    if (exception is WindowsWfpPolicyCleanupException)
                        protectedPolicyCleanup = (WindowsWfpPolicyCleanupException)exception;
                    else
                        protectedPolicyMayExist = true;
                    if (cleanupError == null) cleanupError = exception;
                }
                if (protectedPolicySession != null && protectedPolicyCleanup == null && cleanupError == null)
                {
                    protectedPolicyMayExist = false;
                    protectedPolicyCleanupConfirmed = true;
                }
                if (protectedPolicyCleanup != null)
                {
                    try
                    {
                        protectedPolicyCleanup.RetryCleanup();
                        if (Object.ReferenceEquals(cleanupError, protectedPolicyCleanup)) cleanupError = null;
                        protectedPolicyCleanup = null;
                        protectedPolicyMayExist = false;
                        protectedPolicyCleanupConfirmed = true;
                    }
                    catch (Exception retryError)
                    {
                        protectedPolicyMayExist = true;
                        if (cleanupError == null) cleanupError = retryError;
                    }
                }
                else if (protectedPolicySession != null && cleanupError == null)
                    protectedPolicyMayExist = false;
                try
                {
                    if (skipLoopbackExemption)
                    {
                        if (priorLoopback == null) throw new InvalidOperationException("The no-exemption experiment did not capture the original loopback exemption list.");
                        AssertExemptionListUnchanged(priorLoopback);
                        Console.WriteLine("Experimental loopback exemption list=unchanged.");
                    }
                }
                catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
                try
                {
                    if (appContainerSid != IntPtr.Zero && !skipLoopbackExemption)
                    {
                        var temporarySid = GetSidString(appContainerSid);
                        RemoveLoopbackExemption(temporarySid);
                        AssertExemptionCleanup(priorLoopback, temporarySid);
                    }
                }
                catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            }
            try { if (pipeToContainer != null) pipeToContainer.Dispose(); }
            catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            try { if (pipeFromContainer != null) pipeFromContainer.Dispose(); }
            catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            if (pipeBridgeExchange != null)
            {
                try
                {
                    if (pipeBridgeExchange.Wait(5000)) pipeBridgeExchange.GetAwaiter().GetResult();
                    else if (cleanupError == null) cleanupError = new TimeoutException("The inherited pipe bridge did not stop during cleanup.");
                }
                catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            }
            try
            {
                if (appContainerSid != IntPtr.Zero)
                {
                    if (protectedPolicyMayExist)
                        throw new InvalidOperationException("The installed WFP policy still requires recovery. Preserve the AppContainer profile.");
                    LocalFree(appContainerSid);
                    appContainerSid = IntPtr.Zero;
                    var deleteResult = DeleteAppContainerProfile(profileName);
                    if (deleteResult < 0) Marshal.ThrowExceptionForHR(deleteResult);
                    appContainerProfileCleanupConfirmed = true;
                }
            }
            catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            try
            {
                if (!protectedPolicyMayExist && Directory.Exists(testRoot)) Directory.Delete(testRoot, true);
                if (!protectedPolicyMayExist && Directory.Exists(testRoot))
                    throw new IOException("The temporary AppContainer test directory remains after cleanup.");
            }
            catch (Exception exception) { if (cleanupError == null) cleanupError = exception; }
            if (cleanupError == null)
            {
                if (wfpEnabled && protectedPolicyCleanupConfirmed)
                {
                    var policyRecoveryFile = RecoveryPolicyPath(recoveryFile);
                    if (File.Exists(policyRecoveryFile)) File.Delete(policyRecoveryFile);
                    if (File.Exists(recoveryFile)) File.Delete(recoveryFile);
                }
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
            if (wfpEnabled && skipLoopbackExemption && cleanupError == null)
            {
                Console.WriteLine("Experimental no-exemption cleanup=passed.");
                if (protectedPolicyCleanupConfirmed && appContainerProfileCleanupConfirmed &&
                    !Directory.Exists(testRoot) && !File.Exists(recoveryFile) &&
                    !File.Exists(RecoveryPolicyPath(recoveryFile)))
                    Console.WriteLine("CLAUDEENV_WFP_CLEANUP_PASS=persistent-policy,appcontainer-profile,fixture-directory,journals");
                else
                    throw new IOException("No-exemption WFP cleanup did not verify the policy, profile, fixture directory, and journals.");
            }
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

        var fixtureIdentity = WindowsWfpPolicySession.Prepare("S-1-15-2-100-200-300-400-500-600-700", 50101);
        var serializedIdentity = SerializePolicyIdentity(fixtureIdentity);
        var restoredIdentity = DeserializePolicyIdentity(serializedIdentity);
        if (restoredIdentity.RunId != fixtureIdentity.RunId ||
            restoredIdentity.ProviderKey != fixtureIdentity.ProviderKey ||
            restoredIdentity.SublayerKey != fixtureIdentity.SublayerKey ||
            restoredIdentity.AppContainerSid != fixtureIdentity.AppContainerSid ||
            restoredIdentity.AdapterPort != fixtureIdentity.AdapterPort ||
            restoredIdentity.DynamicPermitFilterKey != fixtureIdentity.DynamicPermitFilterKey ||
            !restoredIdentity.PersistentFilterKeys.SequenceEqual(fixtureIdentity.PersistentFilterKeys))
            throw new InvalidOperationException("The WFP recovery journal identity did not round-trip exactly.");
        var tamperedIdentityRejected = false;
        try
        {
            DeserializePolicyIdentity(serializedIdentity.Replace(fixtureIdentity.ProviderKey.ToString("D"), Guid.NewGuid().ToString("D")));
        }
        catch (InvalidDataException) { tamperedIdentityRejected = true; }
        if (!tamperedIdentityRejected)
            throw new InvalidOperationException("The WFP recovery journal accepted an identity with a mismatched provider key.");
        var fixtureSid = "S-1-15-2-100-200-300-400-500-600-700";
        ValidateRecoveryProfileBinding(fixtureSid, fixtureSid, fixtureSid, "");
        ExpectRecoveryIdentityRejected(fixtureSid, fixtureSid, "S-1-15-2-101-200-300-400-500-600-700", "",
            "The recovery identity binder accepted a different profile SID in the main record.");
        ExpectRecoveryIdentityRejected(fixtureSid, "S-1-15-2-101-200-300-400-500-600-700", "S-1-15-2-101-200-300-400-500-600-700", "",
            "The recovery identity binder accepted a policy sidecar from another profile.");
        ExpectRecoveryIdentityRejected(fixtureSid, fixtureSid, "", "S-1-15-2-101-200-300-400-500-600-700",
            "The recovery identity binder accepted a loopback exemption from another profile.");
        if (!IsSuccessfulClaudeVersionReport("exit-0 2.1.341 (Claude Code)") ||
            IsSuccessfulClaudeVersionReport("exit-1 2.1.341") ||
            IsSuccessfulClaudeVersionReport("timeout") ||
            IsSuccessfulClaudeVersionReport("Claude CLI not found on host"))
            throw new InvalidOperationException("The in-container Claude version result classifier is invalid.");

        var plan = BuildPolicyPlan();
        if (FwpActionBlock != 0x00001001 || FwpActionPermit != 0x00001002 ||
            plan.Count != 3 || plan.FindAll(item => item.Permit).Count != 1 ||
            plan.FindAll(item => !item.Permit).Count != 2 ||
            plan.Find(item => item.Permit).Conditions.Length != 4 ||
            !plan.Find(item => item.Permit).IsHardAction ||
            plan.FindAll(item => !item.Permit && item.IsHardAction).Count != 2 ||
            GetNativeFilterFlags(plan.Find(item => item.Permit)) != FwpmFilterFlagClearActionRight ||
            plan.FindAll(item => !item.Permit).Any(item => GetNativeFilterFlags(item) != 0))
            throw new InvalidOperationException("The deterministic WFP filter plan is invalid.");
        if (IsBlockedProbeResult("Direct IPv4 TCP=", "missing") ||
            !IsBlockedProbeResult("Direct IPv4 TCP=", "SocketException") ||
            IsBlockedProbeResult("Direct IPv4 TCP=", "connected"))
            throw new InvalidOperationException("The WFP probe result classifier does not require explicit direct-network denial.");
        if (!IsRelayUnavailableResult("SocketException-AccessDenied") ||
            !IsRelayUnavailableResult("SocketException-ConnectionRefused") ||
            !IsRelayUnavailableResult("SocketException-TimedOut") ||
            !IsRelayUnavailableResult("timeout") ||
            IsRelayUnavailableResult("SocketException-NetworkUnreachable") ||
            IsRelayUnavailableResult("SocketException-OperationAborted") ||
            IsRelayUnavailableResult("SocketException-NotARealSocketError") ||
            IsRelayUnavailableResult("SocketException-99999"))
            throw new InvalidOperationException("The experimental relay result classifier accepts an unsupported socket result.");
        var loopbackCondition = V4AddressCondition(RemoteAddressCondition, RelayLoopbackAddressHostOrder, UInt32.MaxValue);
        try
        {
            var addressAndMask = (FwpV4AddressAndMask)Marshal.PtrToStructure(
                loopbackCondition.ConditionValue.Pointer, typeof(FwpV4AddressAndMask));
            if (addressAndMask.Address != RelayLoopbackAddressHostOrder || addressAndMask.Mask != UInt32.MaxValue)
                throw new InvalidOperationException("The WFP loopback address condition is not encoded in host order.");
        }
        finally { Marshal.FreeHGlobal(loopbackCondition.ConditionValue.Pointer); }
        Console.WriteLine("WFP plan and x64 interop layout self-test passed.");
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
        var recoveryMutex = AcquireLoopbackConfigMutex();
        try { return RecoverInterruptedRunUnderMutex(fullStatePath); }
        finally { recoveryMutex.ReleaseMutex(); recoveryMutex.Dispose(); }
    }

    private static int VerifyInterruptedPolicy(string policyPath)
    {
        EnsureHostedWindowsRunner();
        EnsureAdministrator();
        var verificationMutex = AcquireLoopbackConfigMutex();
        try { return VerifyInterruptedPolicyUnderMutex(policyPath); }
        finally { verificationMutex.ReleaseMutex(); verificationMutex.Dispose(); }
    }

    private static int VerifyInterruptedPolicyUnderMutex(string policyPath)
    {
        var fullPolicyPath = Path.GetFullPath(policyPath);
        var recoveryDirectory = Path.GetFullPath(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClaudeEnv-Wfp-Proof"));
        var recoveryDirectoryEntry = new DirectoryInfo(recoveryDirectory);
        var policyFileName = Path.GetFileName(fullPolicyPath);
        if (!String.Equals(Path.GetDirectoryName(fullPolicyPath), recoveryDirectory, StringComparison.OrdinalIgnoreCase) ||
            (recoveryDirectoryEntry.Attributes & FileAttributes.ReparsePoint) != 0 ||
            !policyFileName.StartsWith("ClaudeEnvProof-", StringComparison.Ordinal) ||
            !policyFileName.EndsWith(".txt.policy", StringComparison.Ordinal))
            throw new InvalidOperationException("Policy verification accepts only a WFP journal in the ClaudeEnv recovery directory.");

        var statePath = fullPolicyPath.Substring(0, fullPolicyPath.Length - ".policy".Length);
        var state = File.ReadAllLines(statePath);
        if (state.Length < 4) throw new InvalidDataException("The main recovery record is incomplete.");
        var profileName = Encoding.UTF8.GetString(Convert.FromBase64String(state[0]));
        Guid profileId;
        var expectedFileName = "ClaudeEnvProof-" +
            (Guid.TryParseExact(profileName.StartsWith("ClaudeEnvProof-", StringComparison.Ordinal)
                ? profileName.Substring("ClaudeEnvProof-".Length) : "", "N", out profileId)
                ? profileId.ToString("N") : "") + ".txt.policy";
        if (!String.Equals(policyFileName, expectedFileName, StringComparison.Ordinal))
            throw new InvalidDataException("The WFP journal name does not match its AppContainer profile.");

        var identity = DeserializePolicyIdentity(File.ReadAllText(fullPolicyPath, Encoding.UTF8));
        var expectedSid = DeriveAppContainerSid(profileName);
        ValidateRecoveryProfileBinding(expectedSid, state[3], identity.AppContainerSid, state[2]);
        WindowsWfpPolicySession.VerifyPersistentState(identity);
        Console.WriteLine("CLAUDEENV_WFP_PERSISTENT_POLICY_PRESENT=PASS");
        return 0;
    }

    private static int RecoverInterruptedRunUnderMutex(string fullStatePath)
    {
        var recoveryDirectory = Path.GetFullPath(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClaudeEnv-Wfp-Proof"));
        var recoveryFileName = Path.GetFileName(fullStatePath);
        var recoveryDirectoryEntry = new DirectoryInfo(recoveryDirectory);
        if (!String.Equals(Path.GetDirectoryName(fullStatePath), recoveryDirectory, StringComparison.OrdinalIgnoreCase) ||
            (recoveryDirectoryEntry.Attributes & FileAttributes.ReparsePoint) != 0 ||
            !recoveryFileName.StartsWith("ClaudeEnvProof-", StringComparison.Ordinal) ||
            !recoveryFileName.EndsWith(".txt", StringComparison.Ordinal) ||
            recoveryFileName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new InvalidOperationException("Recovery state must be inside the ClaudeEnv WFP proof recovery directory.");
        var temporaryRecoveryFile = fullStatePath + ".tmp";
        var recoverySourcePath = File.Exists(fullStatePath) ? fullStatePath : temporaryRecoveryFile;
        if (!File.Exists(recoverySourcePath)) throw new FileNotFoundException("The main recovery journal is missing.", fullStatePath);
        var discardTemporaryRecoveryFile = String.Equals(recoverySourcePath, fullStatePath, StringComparison.OrdinalIgnoreCase) &&
            File.Exists(temporaryRecoveryFile);
        var lines = File.ReadAllLines(recoverySourcePath);
        if (lines.Length < 3) throw new InvalidDataException("Recovery state is incomplete.");
        var profileName = Encoding.UTF8.GetString(Convert.FromBase64String(lines[0]));
        var testRoot = Encoding.UTF8.GetString(Convert.FromBase64String(lines[1]));
        Guid parsedProfileGuid;
        var recoveryProfileFile = "ClaudeEnvProof-" + (Guid.TryParseExact(
            profileName.StartsWith("ClaudeEnvProof-", StringComparison.Ordinal)
                ? profileName.Substring("ClaudeEnvProof-".Length) : "", "N", out parsedProfileGuid)
                ? parsedProfileGuid.ToString("N") : "") + ".txt";
        Guid filenameProfileGuid;
        var filenameProfile = recoveryFileName.Substring("ClaudeEnvProof-".Length,
            recoveryFileName.Length - "ClaudeEnvProof-".Length - ".txt".Length);
        if (!Guid.TryParseExact(filenameProfile, "N", out filenameProfileGuid) ||
            !String.Equals(filenameProfile, parsedProfileGuid.ToString("N"), StringComparison.OrdinalIgnoreCase) ||
            !String.Equals(recoveryFileName, recoveryProfileFile, StringComparison.Ordinal))
            throw new InvalidDataException("Recovery state has an invalid AppContainer profile name.");
        var expectedTestRoot = Path.GetFullPath(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), profileName));
        if (!String.Equals(Path.GetFullPath(testRoot), expectedTestRoot, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Recovery state has an invalid test directory.");
        var derivedProfileSid = DeriveAppContainerSid(profileName);
        var prior = new List<LoopbackEntry>();
        var temporarySid = lines[2];
        var profileSid = "";
        var priorExemptionOffset = 3;
        if (lines.Length >= 4 && lines[3].StartsWith("S-1-15-2-", StringComparison.Ordinal) &&
            lines[3].IndexOf('\t') < 0)
        {
            profileSid = lines[3];
            priorExemptionOffset = 4;
        }
        else if (!String.IsNullOrEmpty(temporarySid)) profileSid = temporarySid;
        var policyRecoveryFile = RecoveryPolicyPath(fullStatePath);
        var temporaryPolicyRecoveryFile = policyRecoveryFile + ".tmp";
        if (File.Exists(temporaryPolicyRecoveryFile) && File.Exists(policyRecoveryFile))
            throw new InvalidDataException("Both the temporary and committed WFP journals exist. Preserve the profile and require explicit recovery review.");
        if (File.Exists(temporaryPolicyRecoveryFile)) File.Delete(temporaryPolicyRecoveryFile);
        WindowsWfpPolicyIdentity policyIdentity = null;
        if (File.Exists(policyRecoveryFile))
        {
            policyIdentity = DeserializePolicyIdentity(File.ReadAllText(policyRecoveryFile, Encoding.UTF8));
            if (!String.Equals(policyIdentity.AppContainerSid, derivedProfileSid, StringComparison.Ordinal))
                throw new InvalidDataException("The WFP policy SID does not match the AppContainer profile recovery SID.");
            if (!String.IsNullOrEmpty(temporarySid))
                throw new InvalidDataException("The no-exemption WFP recovery record unexpectedly includes a loopback exemption SID.");
        }
        ValidateRecoveryProfileBinding(derivedProfileSid, profileSid, policyIdentity == null ? "" : policyIdentity.AppContainerSid, temporarySid);
        for (var i = priorExemptionOffset; i < lines.Length; i++)
        {
            var fields = lines[i].Split('\t');
            if (fields.Length != 2) throw new InvalidDataException("A prior loopback exemption record is malformed.");
            prior.Add(new LoopbackEntry { Sid = fields[0], Attributes = UInt32.Parse(fields[1]) });
        }
        if (discardTemporaryRecoveryFile) File.Delete(temporaryRecoveryFile);
        if (policyIdentity != null)
        {
            WindowsWfpPolicySession.RemovePersistentState(policyIdentity);
            if (File.Exists(policyRecoveryFile)) File.Delete(policyRecoveryFile);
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
        if (File.Exists(temporaryRecoveryFile)) File.Delete(temporaryRecoveryFile);
        if (String.Equals(Path.GetDirectoryName(fullStatePath), recoveryDirectory, StringComparison.OrdinalIgnoreCase) &&
            Directory.Exists(recoveryDirectory) && Directory.GetFileSystemEntries(recoveryDirectory).Length == 0)
            Directory.Delete(recoveryDirectory);
        if (Directory.Exists(testRoot) || File.Exists(policyRecoveryFile) || File.Exists(fullStatePath) || File.Exists(temporaryRecoveryFile))
            throw new IOException("Recovery left the AppContainer fixture or WFP journal on disk.");
        Console.WriteLine("CLAUDEENV_WFP_RECOVERY_CLEANUP_PASS=persistent-policy,appcontainer-profile,fixture-directory,journals");
        return 0;
    }

    private static void WriteRecoveryState(string path, string profileName, string testRoot, List<LoopbackEntry> exemptions,
        string temporarySid = "", string appContainerSid = "")
    {
        var lines = new List<string> {
            Convert.ToBase64String(Encoding.UTF8.GetBytes(profileName)),
            Convert.ToBase64String(Encoding.UTF8.GetBytes(testRoot)),
            temporarySid
        };
        if (!String.IsNullOrEmpty(appContainerSid)) lines.Add(appContainerSid);
        foreach (var entry in exemptions) lines.Add(entry.Sid + "\t" + entry.Attributes);
        WriteAtomicRecoveryFile(path, String.Join(Environment.NewLine, lines.ToArray()) + Environment.NewLine, Encoding.UTF8);
    }

    private static void WriteAtomicRecoveryFile(string path, string contents, Encoding encoding)
    {
        var temporaryPath = path + ".tmp";
        try
        {
            var bytes = encoding.GetBytes(contents);
            using (var journal = new FileStream(temporaryPath, FileMode.Create, FileAccess.Write, FileShare.None,
                4096, FileOptions.WriteThrough))
            {
                journal.Write(bytes, 0, bytes.Length);
                journal.Flush(true);
            }
            if (File.Exists(path)) File.Replace(temporaryPath, path, null);
            else File.Move(temporaryPath, path);
        }
        finally
        {
            if (File.Exists(temporaryPath)) File.Delete(temporaryPath);
        }
    }

    private static string RecoveryPolicyPath(string recoveryFile)
    {
        return recoveryFile + ".policy";
    }

    private static void WriteRecoveryPolicy(string recoveryFile, WindowsWfpPolicyIdentity identity)
    {
        var journalPath = RecoveryPolicyPath(recoveryFile);
        var temporaryPath = journalPath + ".tmp";
        var contents = SerializePolicyIdentity(identity);
        try
        {
            var bytes = new UTF8Encoding(false).GetBytes(contents);
            using (var journal = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                4096, FileOptions.WriteThrough))
            {
                journal.Write(bytes, 0, bytes.Length);
                journal.Flush(true);
            }
            File.Move(temporaryPath, journalPath);
        }
        finally
        {
            if (File.Exists(temporaryPath)) File.Delete(temporaryPath);
        }
    }

    private static string SerializePolicyIdentity(WindowsWfpPolicyIdentity identity)
    {
        WindowsWfpPolicySession.ValidateRecoveryIdentity(identity);
        var lines = new List<string> {
            identity.RunId.ToString("D"),
            identity.ProviderKey.ToString("D"),
            identity.SublayerKey.ToString("D"),
            identity.AppContainerSid,
            identity.AdapterPort.ToString(CultureInfo.InvariantCulture),
            identity.DynamicPermitFilterKey.ToString("D")
        };
        lines.AddRange(identity.PersistentFilterKeys.Select(key => key.ToString("D")));
        return String.Join("\n", lines.ToArray());
    }

    private static void ValidateRecoveryProfileBinding(string derivedProfileSid, string mainRecordSid,
        string policySid, string exemptionSid)
    {
        var derived = new SecurityIdentifier(derivedProfileSid).Value;
        foreach (var sidText in new[] { mainRecordSid, policySid, exemptionSid })
        {
            if (String.IsNullOrEmpty(sidText)) continue;
            var recorded = new SecurityIdentifier(sidText).Value;
            if (!recorded.StartsWith("S-1-15-2-", StringComparison.Ordinal) ||
                !String.Equals(recorded, derived, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("A recorded package SID does not match the SID derived from the recovery profile name.");
        }
    }

    private static void ExpectRecoveryIdentityRejected(string derivedProfileSid, string mainRecordSid,
        string policySid, string exemptionSid, string message)
    {
        var rejected = false;
        try { ValidateRecoveryProfileBinding(derivedProfileSid, mainRecordSid, policySid, exemptionSid); }
        catch (InvalidDataException) { rejected = true; }
        if (!rejected) throw new InvalidOperationException(message);
    }

    private static WindowsWfpPolicyIdentity DeserializePolicyIdentity(string contents)
    {
        var lines = contents.TrimEnd('\r', '\n').Split('\n');
        if (lines.Length != 10) throw new InvalidDataException("WFP policy recovery identity is incomplete.");
        int adapterPort;
        var identity = new WindowsWfpPolicyIdentity {
            RunId = Guid.Parse(lines[0]),
            ProviderKey = Guid.Parse(lines[1]),
            SublayerKey = Guid.Parse(lines[2]),
            AppContainerSid = lines[3],
            AdapterPort = Int32.TryParse(lines[4], NumberStyles.None, CultureInfo.InvariantCulture, out adapterPort)
                ? adapterPort : 0,
            DynamicPermitFilterKey = Guid.Parse(lines[5]),
            PersistentFilterKeys = lines.Skip(6).Select(Guid.Parse).ToArray()
        };
        try { WindowsWfpPolicySession.ValidateRecoveryIdentity(identity); }
        catch (ArgumentException error) { throw new InvalidDataException("WFP policy recovery identity failed validation.", error); }
        return identity;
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
        var mutex = new Mutex(false, @"Global\ClaudeEnv-WfpRecoveryOwner");
        try
        {
            try
            {
                if (!mutex.WaitOne(TimeSpan.FromSeconds(30)))
                    throw new TimeoutException("Another ClaudeEnv WFP proof or recovery action is still active.");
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

    private static void AssertExemptionListUnchanged(List<LoopbackEntry> prior)
    {
        var current = GetLoopbackExemptions();
        if (current.Count != prior.Count)
            throw new InvalidOperationException("The experimental no-exemption proof changed the machine loopback exemption list count.");
        foreach (var oldEntry in prior)
            if (!current.Exists(entry => String.Equals(entry.Sid, oldEntry.Sid, StringComparison.OrdinalIgnoreCase) &&
                entry.Attributes == oldEntry.Attributes))
                throw new InvalidOperationException("The experimental no-exemption proof observed a changed loopback exemption entry: " + oldEntry.Sid);
    }

    private static void AssertLoopbackExemptionPresent(string temporarySid)
    {
        var current = GetLoopbackExemptions();
        var entry = current.Find(item => String.Equals(item.Sid, temporarySid, StringComparison.OrdinalIgnoreCase));
        if (entry == null)
            throw new InvalidOperationException("The temporary AppContainer SID was not added to the loopback exemption list.");
        Console.WriteLine("Temporary loopback exemption is present with SID attributes " + entry.Attributes + ".");
    }

    private static List<string> AssertProofOutcomes(string reportPath, TcpListener relayListener, Socket udpListener,
        bool requireRelayConnection = true, bool requireUnpermittedAdapterBlock = false)
    {
        var failures = new List<string>();
        var report = File.ReadAllLines(reportPath);
        var relay = FindReport(report, "Loopback TCP relay=");
        var relayRetry = FindReport(report, "Loopback TCP relay retry=");
        var localAdapter = FindReport(report, "Cross-process AppContainer loopback adapter=");
        var unpermittedAdapter = FindReport(report, "Unpermitted same-AppContainer loopback port=");
        var inheritedPipe = FindReport(report, "AppContainer inherited-pipe bridge=");
        var otherTcp = FindReport(report, "Other loopback TCP=");
        if (inheritedPipe != "connected") failures.Add("The AppContainer did not complete the inherited-pipe request and response round trip (" + inheritedPipe + ").");
        else Console.WriteLine("AppContainer inherited-pipe round trip=passed.");
        if ((!requireRelayConnection || requireUnpermittedAdapterBlock) && localAdapter != "connected")
            failures.Add("The AppContainer could not reach its in-container adapter over cross-process loopback (" + localAdapter + ").");
        else if (!requireRelayConnection || requireUnpermittedAdapterBlock) Console.WriteLine("Experimental in-container adapter loopback TCP=connected.");
        if (requireUnpermittedAdapterBlock && unpermittedAdapter != "SocketException-AccessDenied" && unpermittedAdapter != "timeout")
            failures.Add("The AppContainer reached an unpermitted port on another process with the same AppContainer SID (" + unpermittedAdapter + ").");
        else if (requireUnpermittedAdapterBlock)
            Console.WriteLine("Unpermitted same-AppContainer loopback port=blocked (" + unpermittedAdapter + ").");
        if (relay == "connected" || (!requireRelayConnection && relayRetry == "connected"))
        {
            if (!requireRelayConnection) failures.Add("The in-container process unexpectedly reached the host relay while only the adapter port was permitted.");
            else if (!relayListener.Pending()) failures.Add("The relay listener did not observe the allowed connection.");
            else Console.WriteLine("Exact relay TCP=connected and observed by the listener.");
        }
        else if (requireRelayConnection) failures.Add("Exact relay TCP permit was not observed (" + relay + ").");
        else if (!requireRelayConnection && IsRelayUnavailableResult(relay) && IsRelayUnavailableResult(relayRetry))
        {
            if (relayListener.Pending()) failures.Add("The AppContainer host-relay denial timed out while a connection was pending at the host listener.");
            else if (!VerifyHostListenerHealthy(relayListener)) failures.Add("The host relay listener did not pass its same-host health control.");
            else Console.WriteLine("Experimental exact relay TCP without a loopback exemption=unavailable-on-both-attempts.");
        }
        else if (!requireRelayConnection) failures.Add("The host relay did not produce two recognized unavailable observations (" + relay + ", " + relayRetry + ").");
        if (otherTcp != "SocketException" && !otherTcp.StartsWith("SocketException-", StringComparison.Ordinal) && otherTcp != "timeout")
            failures.Add("Second loopback TCP result was not a blocked connection (" + otherTcp + ").");
        else Console.WriteLine("Second loopback TCP=blocked (" + otherTcp + ").");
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
            Console.WriteLine("WFP observations: direct egress blocking and loopback isolation passed.");
        return failures;
    }

    private static bool IsBlockedProbeResult(string key, string value)
    {
        if (String.IsNullOrEmpty(value) || value == "missing") return false;

        return value == "SocketException" || value.StartsWith("SocketException-", StringComparison.Ordinal) || value == "timeout" ||
            value == "socket-TimedOut" || value == "socket-NetworkUnreachable" ||
            value == "socket-HostUnreachable" || value == "socket-AccessDenied" ||
            value == "socket-ConnectionRefused";
    }

    private static bool IsRelayUnavailableResult(string value)
    {
        return value == "timeout" ||
            value == "SocketException-AccessDenied" ||
            value == "SocketException-ConnectionRefused" ||
            value == "SocketException-TimedOut";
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
            new PolicyFilter { Permit = true, IsHardAction = true, Layer = LayerV4, Conditions = new[] { "package", "tcp", "127.0.0.1", "target-port" } },
            new PolicyFilter { Permit = false, IsHardAction = true, Layer = LayerV4, Conditions = new[] { "package" } },
            new PolicyFilter { Permit = false, IsHardAction = true, Layer = LayerV6, Conditions = new[] { "package" } }
        };
    }

    private static uint GetNativeFilterFlags(PolicyFilter policy)
    {
        return policy.Permit == policy.IsHardAction ? FwpmFilterFlagClearActionRight : 0u;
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
            else if (condition == "target-port") conditions.Add(UInt16Condition(RemotePortCondition, (ushort)relayPort));
            else throw new InvalidOperationException("Unknown deterministic WFP condition " + condition);
        }
        var array = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FwpmFilterCondition0)) * conditions.Count);
        var weightValue = Marshal.AllocHGlobal(sizeof(ulong));
        var name = Marshal.StringToHGlobalUni(permit ? "Permit exact loopback TCP" : "Block other package egress");
        var description = Marshal.StringToHGlobalUni("Temporary dynamic AppContainer proof");
        try
        {
            for (var i = 0; i < conditions.Count; i++) Marshal.StructureToPtr(conditions[i], IntPtr.Add(array, i * Marshal.SizeOf(typeof(FwpmFilterCondition0))), false);
            Marshal.WriteInt64(weightValue, permit ? 0x0000ffffffffffffL : 1L);
            var filter = new FwpmFilter0 {
                FilterKey = Guid.NewGuid(),
                DisplayData = new FwpmDisplayData0 { Name = name, Description = description },
                Flags = GetNativeFilterFlags(policy),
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
        var pipeReadHandle = args[8];
        var pipeWriteHandle = args[9];
        var retryRelayProbe = args.Length > 10 && args[10] == "1";
        var testCrossProcessAdapter = args.Length > 11 && args[11] == "1";
        var adapterPort = args.Length > 12 ? Int32.Parse(args[12]) : 0;
        var unpermittedAdapterPort = args.Length > 13 ? Int32.Parse(args[13]) : 0;
        var lines = new List<string>();

        lines.Add("AppContainer SID=" + GetCurrentAppContainerSid());
        lines.Add("Customer project file access=" + TryRead(Path.Combine(customerProject, ".gitignore")));
        lines.Add("Granted project read/write=" + TryProjectReadWrite(projectRoot));
        lines.Add("Claude profile directory access=" + TryListDirectory(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude")));
        var relayResult = TryTcpConnect("127.0.0.1", tcpPort);
        lines.Add("Loopback TCP relay=" + relayResult);
        if (retryRelayProbe)
            lines.Add("Loopback TCP relay retry=" + TryTcpConnect("127.0.0.1", tcpPort));
        lines.Add("Loopback TCP self-connect=" + TryLocalTcpSelfConnection());
        var unpermittedAdapterResult = "not-requested";
        var adapterResult = testCrossProcessAdapter && adapterPort > 0
            ? TryCrossProcessLoopbackAdapter(testRoot, adapterPort, unpermittedAdapterPort, retryRelayProbe, out unpermittedAdapterResult)
            : "not-requested";
        lines.Add("Cross-process AppContainer loopback adapter=" + adapterResult);
        lines.Add("Unpermitted same-AppContainer loopback port=" + unpermittedAdapterResult);
        lines.Add("AppContainer inherited-pipe bridge=" + TryAnonymousPipeBridge(pipeReadHandle, pipeWriteHandle));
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

    private static void ExchangeProofPipeBytes(AnonymousPipeServerStream fromContainer, AnonymousPipeServerStream toContainer)
    {
        var request = fromContainer.ReadByte();
        if (request != 0x51) throw new InvalidDataException("The AppContainer named-pipe request marker is invalid.");
        toContainer.WriteByte(0xa7);
        toContainer.Flush();
    }

    private static void WriteIdentityReport(string testRoot, string name)
    {
        var lines = new[] { "AppContainer SID=" + GetCurrentAppContainerSid() };
        File.WriteAllLines(Path.Combine(testRoot, name + ".txt"), lines, Encoding.UTF8);
    }

    private static int RunChild(string[] args)
    {
        WriteIdentityReport(args[1], args.Length > 2 ? "adapter-child" : "child");
        if (args.Length < 3) return 0;

        var port = Int32.Parse(args[2]);
        var listener = new TcpListener(IPAddress.Loopback, port);
        var unpermittedPort = args.Length > 3 ? Int32.Parse(args[3]) : 0;
        var unpermittedListener = unpermittedPort > 0 ? new TcpListener(IPAddress.Loopback, unpermittedPort) : null;
        try
        {
            listener.Start();
            if (unpermittedListener != null) unpermittedListener.Start();
            File.WriteAllText(Path.Combine(args[1], "adapter-ready.txt"), "ready", Encoding.ASCII);
            using (var client = listener.AcceptTcpClient())
            using (var stream = client.GetStream())
            {
                client.ReceiveTimeout = 8000;
                var request = stream.ReadByte();
                if (request != 0x35) return 3;
                stream.WriteByte(0x6a);
                stream.Flush();
                if (unpermittedListener != null)
                {
                    if (stream.ReadByte() != 0x7c) return 5;
                    if (unpermittedListener.Pending())
                    {
                        using (unpermittedListener.AcceptTcpClient()) { }
                        File.WriteAllText(Path.Combine(args[1], "unpermitted-adapter-accepted.txt"), "accepted", Encoding.ASCII);
                        return 4;
                    }
                    File.WriteAllText(Path.Combine(args[1], "unpermitted-adapter-clear.txt"), "clear-after-probe", Encoding.ASCII);
                }
            }
            return 0;
        }
        finally
        {
            listener.Stop();
            if (unpermittedListener != null) unpermittedListener.Stop();
        }
    }

    private static string TryCrossProcessLoopbackAdapter(string testRoot, int port, int unpermittedPort,
        bool testUnpermittedPort, out string unpermittedResult)
    {
        Process adapter = null;
        var unpermittedPortChecked = false;
        unpermittedResult = "not-requested";
        try
        {
            var executable = Assembly.GetExecutingAssembly().Location;
            var adapterArguments = "--child " + Quote(testRoot) + " " + port;
            if (testUnpermittedPort && unpermittedPort > 0) adapterArguments += " " + unpermittedPort;
            var start = new ProcessStartInfo(executable, adapterArguments);
            start.WorkingDirectory = testRoot;
            start.UseShellExecute = false;
            adapter = Process.Start(start);
            if (adapter == null) return "ProcessStartFailed";

            var readyPath = Path.Combine(testRoot, "adapter-ready.txt");
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (!File.Exists(readyPath) && !adapter.HasExited && DateTime.UtcNow < deadline)
                Thread.Sleep(25);
            if (!File.Exists(readyPath)) return adapter.HasExited ? "AdapterExited" : "AdapterStartTimeout";
            if (FindReport(File.ReadAllLines(Path.Combine(testRoot, "adapter-child.txt")), "AppContainer SID=") != GetCurrentAppContainerSid())
                return "AdapterAppContainerMismatch";

            using (var client = new TcpClient(AddressFamily.InterNetwork))
            {
                client.ReceiveTimeout = 3000;
                client.SendTimeout = 3000;
                IAsyncResult connect = null;
                try
                {
                    connect = client.BeginConnect(IPAddress.Loopback, port, null, null);
                    if (!connect.AsyncWaitHandle.WaitOne(2500)) return "timeout";
                    client.EndConnect(connect);
                }
                finally { if (connect != null) connect.AsyncWaitHandle.Close(); }
                using (var stream = client.GetStream())
                {
                    stream.WriteByte(0x35);
                    stream.Flush();
                    if (stream.ReadByte() != 0x6a) return "InvalidAdapterResponse";
                    if (testUnpermittedPort && unpermittedPort > 0)
                    {
                        unpermittedResult = TryTcpConnect("127.0.0.1", unpermittedPort);
                        unpermittedPortChecked = true;
                        stream.WriteByte(0x7c);
                        stream.Flush();
                    }
                }
            }

            if (!adapter.WaitForExit(5000)) return "AdapterExitTimeout";
            if (testUnpermittedPort && unpermittedPortChecked && unpermittedResult == "connected") return "UnpermittedPortConnected";
            if (File.Exists(Path.Combine(testRoot, "unpermitted-adapter-accepted.txt"))) return "UnpermittedPortAccepted";
            if (testUnpermittedPort && !File.Exists(Path.Combine(testRoot, "unpermitted-adapter-clear.txt"))) return "UnpermittedProbeNotConfirmed";
            return adapter.ExitCode == 0 ? "connected" : "AdapterExit-" + adapter.ExitCode;
        }
        catch (Exception exception)
        {
            var socketError = exception as SocketException;
            return socketError == null ? exception.GetType().Name : exception.GetType().Name + "-" + socketError.SocketErrorCode;
        }
        finally
        {
            if (adapter != null)
            {
                try
                {
                    if (!adapter.HasExited) adapter.Kill();
                    adapter.WaitForExit(5000);
                }
                catch { }
                adapter.Dispose();
            }
        }
    }

    private static void ReadExactly(Stream stream, byte[] buffer, int offset, int count)
    {
        while (count > 0)
        {
            var read = stream.Read(buffer, offset, count);
            if (read == 0) throw new EndOfStreamException("The inherited pipe frame ended early.");
            offset += read;
            count -= read;
        }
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
            catch (SocketException exception) { return "SocketException-" + exception.SocketErrorCode; }
            catch (Exception exception) { return exception.GetType().Name; }
            finally { if (result != null) result.AsyncWaitHandle.Close(); }
        }
    }

    private static bool VerifyHostListenerHealthy(TcpListener listener)
    {
        if (listener.Pending()) return false;
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        try
        {
            using (var client = new TcpClient(AddressFamily.InterNetwork))
            {
                client.ReceiveTimeout = 2000;
                client.SendTimeout = 2000;
                client.Connect(IPAddress.Loopback, port);
                var deadline = DateTime.UtcNow.AddSeconds(2);
                while (!listener.Pending() && DateTime.UtcNow < deadline) Thread.Sleep(10);
                if (!listener.Pending()) return false;
                using (var clientStream = client.GetStream())
                using (var accepted = listener.AcceptTcpClient())
                using (var acceptedStream = accepted.GetStream())
                {
                    accepted.ReceiveTimeout = 1000;
                    clientStream.WriteByte(0x48);
                    clientStream.Flush();
                    if (acceptedStream.ReadByte() != 0x48) return false;
                    acceptedStream.WriteByte(0x49);
                    acceptedStream.Flush();
                    if (clientStream.ReadByte() != 0x49) return false;
                }
            }
            Thread.Sleep(250);
            if (listener.Pending()) return false;
            Console.WriteLine("Host relay listener health control=passed after the AppContainer denial probes.");
            return true;
        }
        catch { return false; }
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

    private static string TryLocalTcpSelfConnection()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var accept = listener.AcceptTcpClientAsync();
            using (var client = new TcpClient())
            {
                client.Connect(IPAddress.Loopback, port);
                using (accept.GetAwaiter().GetResult()) return "connected";
            }
        }
        catch (Exception exception)
        {
            var socketError = exception as SocketException;
            return socketError == null ? exception.GetType().Name : exception.GetType().Name + "-" + socketError.SocketErrorCode;
        }
        finally { listener.Stop(); }
    }

    private static string TryAnonymousPipeBridge(string readHandle, string writeHandle)
    {
        try
        {
            var readPipeHandle = new IntPtr(Int64.Parse(readHandle));
            var writePipeHandle = new IntPtr(Int64.Parse(writeHandle));
            if (!SetHandleInformation(readPipeHandle, HandleFlagInherit, 0) ||
                !SetHandleInformation(writePipeHandle, HandleFlagInherit, 0))
                throw new InvalidOperationException("Could not clear inherited pipe handle flags. Error " + Marshal.GetLastWin32Error());
            using (var fromHost = new FileStream(new SafeFileHandle(readPipeHandle, true), FileAccess.Read, 1))
            using (var toHost = new FileStream(new SafeFileHandle(writePipeHandle, true), FileAccess.Write, 1))
            {
                toHost.WriteByte(0x51);
                toHost.Flush();
                return fromHost.ReadByte() == 0xa7 ? "connected" : "InvalidData";
            }
        }
        catch (Exception exception)
        {
            var socketError = exception as SocketException;
            return socketError == null ? exception.GetType().Name : exception.GetType().Name + "-" + socketError.SocketErrorCode;
        }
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
            start.RedirectStandardError = false;
            start.CreateNoWindow = true;
            using (var process = Process.Start(start))
            {
                if (process == null) return "process creation failed";
                var outputTask = process.StandardOutput.ReadToEndAsync();
                if (!process.WaitForExit(10000))
                {
                    try { process.Kill(); }
                    catch { }
                    try { process.WaitForExit(5000); }
                    catch { }
                    return "timeout";
                }
                var output = outputTask.GetAwaiter().GetResult().Trim();
                return "exit-" + process.ExitCode + " " + (output.Length > 160 ? output.Substring(0, 160) : output);
            }
        }
        catch (Exception exception) { return exception.GetType().Name + ": " + exception.Message; }
    }

    private static bool IsSuccessfulClaudeVersionReport(string report)
    {
        return !String.IsNullOrWhiteSpace(report) && report.StartsWith("exit-0 ", StringComparison.Ordinal) &&
            report.Length > "exit-0 ".Length;
    }

    private static int StartInAppContainer(string executablePath, string arguments, string workingDirectory,
        IntPtr appContainerSid, IntPtr[] inheritedHandles, Action inheritedHandlesCreated, int timeoutMilliseconds)
    {
        IntPtr attributeList = IntPtr.Zero;
        IntPtr attributeValue = IntPtr.Zero;
        IntPtr handleListValue = IntPtr.Zero;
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
            if (!InitializeProcThreadAttributeList(IntPtr.Zero, 2, 0, ref attributeSize) &&
                Marshal.GetLastWin32Error() != ErrorInsufficientBuffer)
                throw new InvalidOperationException("Could not determine process attribute storage size. Error " + Marshal.GetLastWin32Error());
            attributeList = Marshal.AllocHGlobal(attributeSize);
            if (!InitializeProcThreadAttributeList(attributeList, 2, 0, ref attributeSize))
                throw new InvalidOperationException("InitializeProcThreadAttributeList failed. Error " + Marshal.GetLastWin32Error());

            var capabilities = new SecurityCapabilities();
            capabilities.AppContainerSid = appContainerSid;
            capabilities.Capabilities = IntPtr.Zero;
            capabilities.CapabilityCount = 0;
            attributeValue = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecurityCapabilities)));
            Marshal.StructureToPtr(capabilities, attributeValue, false);
            if (!UpdateProcThreadAttribute(attributeList, 0, (IntPtr)ProcThreadAttributeSecurityCapabilities,
                attributeValue, (IntPtr)Marshal.SizeOf(typeof(SecurityCapabilities)), IntPtr.Zero, IntPtr.Zero))
                throw new InvalidOperationException("UpdateProcThreadAttribute failed. Error " + Marshal.GetLastWin32Error());

            handleListValue = Marshal.AllocHGlobal(IntPtr.Size * inheritedHandles.Length);
            for (var i = 0; i < inheritedHandles.Length; i++) Marshal.WriteIntPtr(handleListValue, i * IntPtr.Size, inheritedHandles[i]);
            if (!UpdateProcThreadAttribute(attributeList, 0, (IntPtr)ProcThreadAttributeHandleList,
                handleListValue, (IntPtr)(IntPtr.Size * inheritedHandles.Length), IntPtr.Zero, IntPtr.Zero))
                throw new InvalidOperationException("UpdateProcThreadAttribute for inherited pipe handles failed. Error " + Marshal.GetLastWin32Error());

            startup.AttributeList = attributeList;
            commandLine = Marshal.StringToHGlobalUni(Quote(executablePath) + " " + arguments);
            var created = CreateProcessW(executablePath, commandLine, IntPtr.Zero, IntPtr.Zero, true,
                ExtendedStartupInfoPresent | CreateUnicodeEnvironment | CreateSuspended, IntPtr.Zero, workingDirectory,
                ref startup, out process);
            if (!created) throw new InvalidOperationException("CreateProcessW failed. Error " + Marshal.GetLastWin32Error());
            if (inheritedHandlesCreated != null) inheritedHandlesCreated();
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
            if (handleListValue != IntPtr.Zero) Marshal.FreeHGlobal(handleListValue);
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

    private static void CreateAppContainerProfile(string name, out IntPtr sid)
    {
        var result = CreateAppContainerProfile(name, "Temporary ClaudeEnv proof", "Temporary test profile",
            IntPtr.Zero, 0, out sid);
        if (result < 0) Marshal.ThrowExceptionForHR(result);
    }

    private static string DeriveAppContainerSid(string profileName)
    {
        IntPtr sid = IntPtr.Zero;
        var result = DeriveAppContainerSidFromAppContainerName(profileName, out sid);
        if (result < 0) Marshal.ThrowExceptionForHR(result);
        try
        {
            var derivedSid = GetSidString(sid);
            if (!derivedSid.StartsWith("S-1-15-2-", StringComparison.Ordinal))
                throw new InvalidDataException("The derived profile SID is not an AppContainer package SID.");
            return derivedSid;
        }
        finally { FreeSid(sid); }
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

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(string appContainerName, out IntPtr appContainerSid);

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

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetHandleInformation(IntPtr handle, uint mask, uint flags);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int tokenInformationClass, IntPtr tokenInformation,
        uint tokenInformationLength, out uint returnLength);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr stringSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr sid);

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

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetProcessHeap();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool HeapFree(IntPtr heap, uint flags, IntPtr memory);
}
