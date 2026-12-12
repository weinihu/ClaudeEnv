# Windows Protected Claude Code Session Implementation Plan

> **For agentic workers:** Use inline execution with review after every task. Each task is independently tested before the next starts.

**Goal:** Integrate the accepted no-capability AppContainer and WFP boundary into the Windows Claude Code launch button, with one-click install, trip, stop, and restore.

**Status:** The broker plan is provisional until hosted no-exemption WFP proves cross-process adapter loopback. Do not add or remove machine-wide AppContainer loopback exemptions.

**Architecture:** Keep the WinForms client at standard privilege. A client-owned, signed setup helper requests explicit UAC approval to install or remove the fixed LocalSystem service package. The service authenticates the caller, creates the user's AppContainer profile, owns persistent WFP deny filters and the dynamic exact-adapter-port permit, and starts a signed broker in the caller's interactive session. The broker launches a signed HTTP CONNECT adapter and Claude in one no-capability AppContainer and kill-on-close Job Object. Only the adapter receives two anonymous pipe handles through an explicit handle list. It multiplexes tunnel data to the broker, which forwards streams through the client-owned local relay. The service removes only its own state after broker-confirmed process exit or recovery verification.

**Tech Stack:** C# targeting the repository's .NET Framework 4.8 Windows client, Windows service, and interactive-session broker, `ServiceBase`, `WTSQueryUserToken`, `CreateProcessAsUser`, AppContainer `SECURITY_CAPABILITIES`, Windows Filtering Platform APIs, authenticated named pipes, inherited anonymous pipes, existing `SalesTests.exe` acceptance harness, GitHub Actions hosted Windows runner.

**Spec:** `docs/superpowers/specs/2026-12-10-windows-protected-claude-session-design.md`

## Global Constraints

- Protect Claude Code only in this phase. Do not change unrelated process proxy, DNS, firewall, or network settings.
- Create the AppContainer with zero network capabilities.
- Allow protected AppContainer TCP only to `127.0.0.1:<exact in-container adapter port>`. Block other IPv4/IPv6 TCP and UDP flows.
- Keep proxy credentials in the client runtime. The adapter receives only bounded stream frames, and the broker receives the local relay port and validated Claude paths.
- Leave the global AppContainer loopback exemption list untouched.
- Create adapter and Claude processes only from a broker in the same interactive session. The LocalSystem service passes no inheritable handles across sessions.
- Pass anonymous pipe handles only to the adapter through the broker's explicit handle list. Claude inherits no pipe handles. Keep the broker control pipe separate from adapter data frames.
- Assign adapter and Claude to the same kill-on-close Job Object before either resumes. Kill and wait for the full job before closing its dynamic WFP session on stop or disconnect.
- Validate executable, project, and Claude config paths before adding ACL entries. Remove only this product's ACL entries during restore.
- Refuse Protected status unless route health and host state are both verified.
- Build and test with the existing pinned .NET Framework compiler and GitHub Windows runner.

---

### Task 1: Managed Claude process abstraction and host message framing

**Files:**
- Create: `work/sales/ProtectedHostProtocol.cs`
- Modify: `work/sales/ManagedClaudeSession.cs`
- Modify: `work/sales/ManagedProcessJob.cs`
- Modify: `work/sales/SalesTests.cs`
- Modify: `work/sales/build.ps1`

**Interfaces:**
- `IClaudeProcessLease` exposes `int ProcessId`, `bool HasExited`, `int ExitCode`, and `void Dispose()`.
- `ManagedProcessJob` implements `IClaudeProcessLease` for the existing in-process launcher.
- `ProtectedHostProtocol.ReadMessage(Stream, int maximumLength = 65536)` reads a four-byte little-endian length and one UTF-8 JSON payload. Length zero or above 65536 throws `InvalidDataException`.
- `ProtectedHostProtocol.WriteMessage(Stream, string)` writes the same framing and flushes the stream.
- `ManagedClaudeSession.Start` accepts `Func<int, Action<Action>, IClaudeProcessLease>`.

- [x] **Step 1: Add protocol tests in `SalesTests`**

Add `TestProtectedHostProtocol` and run it through a new `--protected-host-protocol` mode. Verify exact round-trip for `Start`, `Prepared`, `Resume`, `Running`, and `Stop` JSON messages. Verify a zero length, a 65537-byte declared length, truncated header, truncated body, and invalid UTF-8 each throws `InvalidDataException` before returning a message.

- [x] **Step 2: Run the protocol fixture and confirm it fails before implementation**

Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\work\sales\build.ps1 -StandaloneTrial -Output $env:TEMP\ClaudeEnv-Protocol.exe -TestsOutput $env:TEMP\ClaudeEnv-ProtocolTests.exe`.
Run `$env:TEMP\ClaudeEnv-ProtocolTests.exe --protected-host-protocol`.
Expected: the build or test compile fails because `ProtectedHostProtocol` does not exist.

- [x] **Step 3: Implement bounded framing and the process lease interface**

Implement the parser and writer with exact length checks before allocating a payload buffer. Change `ManagedClaudeSession` to consume only `IClaudeProcessLease`. Make the existing `ManagedProcessJob` implement the interface without changing its Job Object behavior.

- [x] **Step 4: Run protocol and managed-session tests**

Rebuild and run `$env:TEMP\ClaudeEnv-ProtocolTests.exe --protected-host-protocol`. Then run `$env:TEMP\ClaudeEnv-ProtocolTests.exe (Join-Path (Get-Location).Path 'work\sales\policy.json') managed-claude`.
Expected: both pass, including existing health-trip, process-tree shutdown, and relay cancellation checks.

- [x] **Step 5: Review the task**

Review the diff for unbounded allocation, malformed length handling, credentials in errors, and behavior changes to `ManagedProcessJob`. Fix findings before Task 2.

### Task 2: Windows AppContainer WFP policy owner

**Files:**
- Create: `work/sales/WindowsWfpPolicySession.cs`
- Create: `work/sales/WindowsWfpPolicySessionTests.cs`
- Modify: `work/sales/build.ps1`
- Modify: `work/sales/SalesTests.cs`
- Modify: `work/sales/Test-WindowsSource.ps1`

**Interfaces:**
- `WindowsWfpPolicySession.Prepare(string appContainerSid, int adapterPort)` creates the run-scoped provider, sublayer, filter, AppContainer SID, and port identifiers before the service writes its recovery journal. The service retains `WindowsWfpPolicySession.Create(identity)` before calling `Install()` so failure cleanup can still access it.
- The policy session exposes its provider, sublayer, filter, run, AppContainer SID, and adapter-port identifiers for the service recovery journal.
- Cleanup closes the broker Job Object first, closes the dynamic permit second, then removes only this run's persistent filters, ACL entries, profile, and recovery state.

- [x] **Step 1: Extract policy interop into the service source**

Move the minimal native WFP structures and methods from `work/windows-isolation/AppContainerProof.cs` into `WindowsWfpPolicySession`. Consume the AppContainer SID created by the service for a profile with zero network capabilities. The filter plan must have one exact loopback TCP hard permit and hard package blocks for IPv4 and IPv6 TCP/UDP. Prepare and persist the recovery identity before adding any WFP object. Reuse the existing session IDs, run ID, loopback SID, and relay port validation from the proof harness.

The offline fixture confirms the exact filter plan, native hard/soft action flags, profile SID shape, recovery identity, and x64 structure sizes and offsets. The proof harness self-test uses the same hard-permit flag mapping. These checks do not exercise WFP installation or egress enforcement.

- [x] **Step 2: Add hosted WFP session fixtures**

Extend the hosted `AppContainerProof` fixture. Use an in-container adapter server under the same AppContainer SID and a byte-identical copy of the native Claude CLI. Assert the AppContainer reaches only the exact adapter port without changing the global loopback exemption list, cannot reach the host relay, a second loopback TCP listener, loopback UDP, direct IPv4/IPv6 TCP, or direct UDP DNS, and retains its AppContainer SID in every Job Object child. Keep unrelated host loopback and direct IPv4 probes available before and after.

- [x] **Step 3: Verify exception and abrupt-exit cleanup**

Inject failure after persistent WFP denies and the exact adapter-port permit are active and verify profile, filters, ACL entries, Job Object processes, and recovery directory return to their baseline. Assert the machine-wide loopback exemption list remains unchanged. Then terminate a proof owner process after activation and run the one-click recovery command.

- [x] **Step 4: Run the hosted WFP fixture**

Run the existing `windows-source.yml` elevated WFP step with the new client class and proof. It must preserve the no-network-capability DNS ETW result from `docs/windows-wfp-proof-harness.md`.

- [x] **Step 5: Review the task**

Review native struct layouts, persistent state ownership, cleanup order, process lifetime, profile ACLs, and no-capability DNS behavior. Do not proceed until the hosted proof passes.

### Task 3: Elevated Protection Service and interactive-session broker

**Files:**
- Create: `work/sales/ProtectionService.cs`
- Create: `work/sales/ProtectionServiceInstaller.cs`
- Create: `work/sales/ProtectionServicePackage.cs`
- Create: `work/sales/ProtectionServiceRunCoordinator.cs`
- Create: `work/sales/ProtectionSessionJournal.cs`
- Create: `work/sales/ProtectionSessionJournalStore.cs`
- Create: `work/sales/ProtectionServiceRecoveryCoordinator.cs`
- Create: `work/sales/WindowsProtectionServiceOperations.cs`
- Create: `work/sales/ProtectionServiceFileStore.cs`
- Create: `work/sales/ProtectionPipeServer.cs`
- Create: `work/sales/ProtectionHostClient.cs`
- Create: `work/sales/ProtectionBroker.cs`
- Create: `work/sales/ProtectionBrokerClient.cs`
- Modify: `work/sales/SalesWindow.cs`
- Modify: `work/sales/build.ps1`
- Modify: `work/sales/SalesTests.cs`
- Modify: `work/sales/Test-WindowsSource.ps1`

**Interfaces:**
- `ProtectionService : ServiceBase` runs as LocalSystem, recovers stale ClaudeEnv session records during `OnStart`, accepts authenticated UI and broker control pipes, and coordinates WFP policy and broker lifetime.
- `ProtectionPipeServer` accepts only one current-user UI client per run, obtains the client process ID with `GetNamedPipeClientProcessId`, verifies its session using `ProcessIdToSessionId`, and obtains the caller's primary token with `WTSQueryUserToken`.
- `ProtectionBroker` runs under that verified interactive-session token. It creates the AppContainer adapter and Claude processes in the same session, passes only two anonymous pipe handles to the adapter through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and owns the shared kill-on-close Job Object. Claude inherits no pipe handles. A service control-pipe disconnect closes the Job Object.
- `ProtectionHostClient.InstallOrRepair()` and `Remove()` start the client-owned signed setup helper with an explicit UAC prompt and narrow `install-protection-service` or `remove-protection-service` action. The helper verifies its embedded package manifest and binary hash, installs only service `ClaudeEnvProtection` under `%ProgramFiles%\ClaudeEnv`, and creates a LocalSystem service entry. It rejects caller-selected service names and paths. The card administration executable and its `AdminRuntime` worker do not participate in customer protection installation.
- `ProtectionHostClient.Start(string executable, string workingDirectory, string claudeConfigDirectory, int relayPort, Action<Action> authorizeResume)` connects to the service over a random pipe, sends a run token and validated launch paths, waits for `Prepared`, invokes `authorizeResume`, sends `Resume`, and returns an `IClaudeProcessLease` that sends `Stop` and closes the pipe on `Dispose`.
- The service creates the AppContainer profile and user-owned ACL entries while impersonating the verified UI caller. It uses the corresponding WTS primary token with `CreateProcessAsUser` only to launch the broker, with handle inheritance disabled across sessions.
- The broker control pipe is limited to the service and verified caller logon SID, and the service matches its kernel-reported peer PID to the retained broker process handle. The adapter and broker exchange bounded multiplexed data frames over inherited anonymous pipes. The adapter is the only inherited-pipe recipient.
- `ProtectionServiceRunCoordinator` orders each run through `Starting`, `Prepared`, `Resuming`, `Running`, and `Stopped`. It only permits Claude resume after preparation, renews a monotonic heartbeat lease, and kills and waits for the broker before closing the dynamic permit and removing persistent WFP blocks. The strict journal format, protected ProgramData store, and cleanup-order coordinator are implemented. The `ServiceBase` still needs to persist a record before WFP mutation and invoke recovery on startup.
- `ProtectionRelayTunnel` opens only the local relay port selected for the protected session. It validates HTTPS authorities, sends CONNECT requests, forwards multiplexed request and response bytes, preserves half-close behavior, bounds handshake time, and closes individual streams on relay failures.

- [x] **Step 1: Test named-pipe identity and token validation**

Add fixture modes for same-user acceptance, wrong-user rejection, wrong-session rejection, invalid run token rejection, a second client rejection, malformed message rejection, and client disconnect. Verify broker disconnect closes the AppContainer Job Object before the service removes WFP state. Verify service disconnect makes the broker close the Job Object. Match the broker pipe peer PID to the retained process handle and verify its logon SID and session.

- [x] **Step 2: Implement host command dispatch and pipe ACL**

Use separate cryptographically random named pipes for UI-to-service and broker-to-service connections. Their ACLs allow LocalSystem and the verified caller logon SID. Bind each pipe to a 256-bit per-run token. Host commands are limited to `Start`, `Prepared`, `Resume`, `Running`, `Heartbeat`, and `Stop`. Reject fields not in each command schema. Do not write pipe payloads, environment settings, executable command lines, tokens, or SOCKS5 credentials to logs. The service checks the broker pipe's kernel-reported PID against its retained process handle and expected session token.

- [x] **Step 3: Test authenticated service installation and restore**

Add `ProtectionServicePackage`, `ProtectionServiceInstaller`, and a narrow `IProtectionServiceOperations` seam to the Windows client source. `ProtectionServicePackage` contains the manifest's service name, install root, executable name, and SHA-256. The production package factory reads one fixed embedded manifest. The fixture factory exists only in the `PROTECTION_SERVICE_INSTALL_TESTS` compilation of `SalesTests`, uses an isolated temporary service name/path and known image bytes, and is absent from the production client/helper build.

Add a strict setup-action parser that accepts only one argument, either `install-protection-service` or `remove-protection-service`. It rejects every extra argument, so callers cannot choose the service name, installation path, or image hash. The installer validates the package manifest and the source image digest before performing any service operation. Installation creates the manifest's exact service with LocalSystem and automatic start, or succeeds idempotently when the existing service configuration and installed image hash match. It refuses a conflicting service or image. Restore stops and removes only the matching manifest-owned service and image.

Add `--protection-service-install` to `SalesTests` and run it from `Test-WindowsSource.ps1`. The observable Service Control Manager fixture verifies unknown/extra action arguments are rejected, caller-supplied names and paths are rejected, image hash mismatch is rejected before SCM mutation, matching install is idempotent, conflicting service entries survive, and restore removes only the fixture service and its registered binary.

- [x] **Step 4: Install the one-time Windows service**

Use the signed service binary under `%ProgramFiles%\ClaudeEnv`, exact service name `ClaudeEnvProtection`, LocalSystem logon, and automatic start. The dedicated elevated setup helper creates this service only when the embedded package manifest's fixed path and SHA-256 match. Restore stops only this service, removes its service registration, deletes its install directory, and removes product-owned profiles, WFP state, ACL entries, and recovery records. Restore leaves the machine-wide loopback exemption list unchanged.

- [ ] **Step 5: Test startup, health resume, and disconnect**

Verify the process remains suspended until the local relay and health lease pass, then resumes after `Resume`. Trip the existing health lease and verify the helper closes the process tree and relay. Close the UI pipe without `Stop` and verify the same cleanup.

Completed substeps include the `ServiceBase` startup/stop/shutdown wrapper, a separate service image build, startup journal recovery, lifecycle ordering, monotonic lease renewal and expiry, resume failure, UI and broker disconnect fixtures, concurrent cleanup retry, strict per-run recovery journal parsing, atomic persistence, interrupted-write recovery, WFP/profile/journal cleanup ordering, owner-user SID validation for domain and Entra ID accounts, and deferred profile cleanup when the owner has no live session token. Step 5 remains open until the service is wired to authenticated UI and broker pipes, the interactive-session process job, and its health monitor, then exercised with real service-controlled Claude startup and disconnect behavior. The service currently handles startup recovery and has no UI/broker listener.

- [ ] **Step 6: Review the task**

Review UAC handling, LocalSystem service rights, named-pipe ACLs, caller token and session comparison, WTS token lifetime, service binary ACLs, message framing, and fail-closed disconnect behavior before wiring the main button.

### Task 4: Implement the in-container HTTP CONNECT adapter

**Files:**
- Create: `work/sales/ProtectedHttpConnectAdapter.cs`
- Create: `work/sales/AdapterTunnelProtocol.cs`
- Modify: `work/sales/SalesTests.cs`
- Modify: `work/sales/build.ps1`

**Interfaces:**
- `ProtectedHttpConnectAdapter.Run(int listenPort, Func<ProtectedConnectRequest, Stream, CancellationToken, Task> openTunnel, CancellationToken stop)` binds only `127.0.0.1`, accepts HTTP CONNECT, and passes validated requests plus the client stream to the tunnel callback.
- `AdapterTunnelProtocol` encodes a four-byte little-endian frame length followed by a one-byte type, eight-byte little-endian stream ID, and payload. The total frame is limited to 65,536 bytes, including the nine-byte type/id header. At most 64 streams may be active. Each stream sends one bounded frame at a time, with the adapter enforcing a 4 MiB aggregate queue budget.
- `Open` carries a strict UTF-8 authority up to 4,096 bytes. `Opened` carries a two-byte big-endian HTTP status. `Data` carries opaque bytes. `Close` uses `0x01` to close the sender's write direction. `Error` carries a strict UTF-8 message up to 1,024 bytes. Stream IDs are nonzero, strictly increasing, and never reused within a session.
- `ProtectionBroker` opens one local relay connection per adapter stream, sends an HTTP CONNECT to the configured Mihomo loopback proxy, and multiplexes tunnel bytes to the adapter.

- [x] **Step 1: Add protocol framing and concurrency tests**

Write the `SalesTests` mode before implementation and confirm compilation fails because the adapter protocol types are missing. Then test truncated and oversized frames, invalid UTF-8, wrong-endpoint, unknown and duplicate stream IDs, out-of-order Open/Opened/Data/Close frames, the 64-stream cap, concurrent writes, bidirectional half-close, the maximum frame size, and refusal of data after an unsuccessful `Opened` status. The frame decoder validates the length before allocating payload storage. The codec tests passed on Windows with the repository's pinned .NET Framework compiler. Queue-budget enforcement, broker forwarding, and relay failures remain in Steps 3–4.

- [x] **Step 2: Implement the loopback-only CONNECT listener**

`ProtectedHttpConnectAdapter.Run` binds exclusively to `127.0.0.1`, admits at most 64 clients, reads at most 16 KiB of CONNECT headers, preserves any tunnel bytes read past the header terminator, and invokes a tunnel callback only after request validation. The parser accepts bracketed IPv6 authority syntax, limits connections to HTTPS port 443, rejects duplicate or mismatched Host headers, request-body framing, proxy credentials, malformed methods, folded headers, and excessive header counts, and never resolves destination names. Parser and listener tests cover loopback binding, CONNECT handoff, payload preservation, 405 rejection, the 64-client cap, cancellation cleanup, canceled saturation responses, and propagation of callback I/O failures. Broker frame coordination remains in Step 3.

- [x] **Step 3: Implement broker-to-relay stream forwarding**

For each `Open`, connect only to the client-supplied local relay port recorded by the service. Send CONNECT with the requested authority, validate a successful 2xx response, and forward opaque bytes through the bounded frame protocol. On lease expiry, control-pipe EOF, service stop, or either stream failure, close active local-relay sockets and adapter streams immediately.

The relay tunnel implementation and its local stream fixtures are complete. Hosted end-to-end protected Claude HTTPS verification remains Step 4.

The Windows source suite runs a separate service image build and relay fixtures for CONNECT forwarding, connection failure, stream errors, and sequential stream churn. An independent diff review passed. The implementation does not prove a real Claude HTTPS transaction until the service broker and UI path are connected in Task 3 and Task 6.

- [ ] **Step 4: Test real Claude HTTPS and fail-closed behavior on the hosted runner**

Launch the installed byte-identical Claude CLI inside the AppContainer with both proxy variables set to the adapter. Complete a Claude HTTPS request through the SOCKS5-backed local relay. Then inject an unavailable route, upstream disconnect, stalled tunnel, adapter hard kill, broker hard kill, and service hard kill. Require the full Job Object and relay tunnels to stop within the fixture deadline, with direct egress still blocked.

- [ ] **Step 5: Review the task**

Review HTTP parsing, CONNECT authority handling, frame bounds, concurrency, secret handling, DNS behavior, and cancellation ordering before wiring the UI.

### Task 6: Wire Claude Code UI to the protected host

**Files:**
- Modify: `work/sales/SalesWindow.cs`
- Modify: `work/sales/ClaudeCodeLauncher.cs`
- Modify: `work/sales/ManagedClaudeSession.cs`
- Modify: `work/sales/SalesTests.cs`
- Modify: `work/sales/Test-WindowsSource.ps1`

**Interfaces:**
- `OpenManagedClaude` retains the current activation, SOCKS5 probe, route verification, exit check, and health lease setup.
- Its process callback calls `ProtectionHostClient.Start` with the validated executable, selected working directory, existing `.claude` path, and `GuardedSession.Port`.
- `ManagedClaudeSession` monitors and disposes the returned `IClaudeProcessLease` without needing to know whether the process runs locally or in the Protection Host.

- [ ] **Step 1: Add UI state tests for protected, tripped, completed, and restored states**

Use a fixture host to drive the existing accessible button and inspect `claude-status`, `environment-status`, `claude-overview`, and activity records. The UI must show Protected only after `Running` and must return to stopped or tripped status after host exit.

- [ ] **Step 2: Replace direct Claude launch with the protected host**

Pass the same validated `ClaudeCodeLauncher` paths and relay URL. Preserve the current policy that Claude cannot launch until both provider exit witnesses and DNS health checks pass. Remove environment-only launch as a path that can set Protected.

- [ ] **Step 3: Run the complete Windows source suite**

Run `.\work\sales\Test-WindowsSource.ps1`, then the hosted no-capability WFP acceptance and ETW DNS trace. Verify a local `Claude Code` installation returns version 2.1.218 or the installed version within the AppContainer.

- [ ] **Step 4: Review the task**

Review UI state transitions, secret handling, stop and restore behavior, and whether every error path leaves the user-visible state unprotected.

### Task 7: Record Windows customer gaps and release blockers

**Files:**
- Modify: `docs/superpowers/plans/2026-12-09-customer-deployment-completion.md`
- Modify: `docs/windows-wfp-proof-harness.md`

- [ ] **Step 1: Record exact verified Windows coverage**

Include hosted WFP proof, local Claude Code `--version` launch, local proxy fixtures, local card activation, and their limitations.

- [ ] **Step 2: Record the remaining environmental requirements**

List local administrator consent, Authenticode certificate, actual Claude Desktop/browser installs, real customer `.claude` profile, designated SOCKS5 acceptance endpoint, and Windows 10/11 customer fixtures separately.

- [ ] **Step 3: Run repository checks and review the whole Windows slice**

Run `git diff --check` and `.\work\sales\Test-WindowsSource.ps1`. Confirm hosted Windows source and WFP jobs pass for the same commit. Request an independent code review before merging to `main`.
