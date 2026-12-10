# Windows Protected Claude Code Session Implementation Plan

> **For agentic workers:** Use inline execution with review after every task. Each task is independently tested before the next starts.

**Goal:** Integrate the accepted no-capability AppContainer and WFP boundary into the Windows Claude Code launch button, with one-click install, trip, stop, and restore.

**Architecture:** Keep the WinForms client at standard privilege and move privileged WFP/AppContainer operations to a per-user elevated Windows service. The service authenticates a named-pipe caller, obtains that interactive user's token, creates a no-capability AppContainer, installs an exact loopback relay permit and direct-egress blocks in a dynamic WFP session, launches Claude in a kill-on-close Job Object, and removes only its own state after process exit, client disconnect, or service stop.

**Tech Stack:** C# targeting the repository's .NET Framework 4.8 Windows client and Windows service, `ServiceBase`, `WTSQueryUserToken`, `CreateProcessAsUser`, AppContainer `SECURITY_CAPABILITIES`, Windows Filtering Platform APIs, authenticated named pipes, existing `SalesTests.exe` acceptance harness, GitHub Actions hosted Windows runner.

**Spec:** `docs/superpowers/specs/2026-12-10-windows-protected-claude-session-design.md`

## Global Constraints

- Protect Claude Code only in this phase. Do not change unrelated process proxy, DNS, firewall, or network settings.
- Create the AppContainer with zero network capabilities.
- Allow protected AppContainer TCP only to `127.0.0.1:<active relay port>`. Block other IPv4/IPv6 TCP and UDP flows.
- Keep proxy credentials in the client runtime. The helper receives only the local relay port and Claude paths.
- Add and remove only the AppContainer SID owned by this run from the loopback exemption list.
- Kill the AppContainer process tree before closing its dynamic WFP session on stop or disconnect.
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

### Task 2: Windows AppContainer WFP session owner

**Files:**
- Create: `work/sales/WindowsAppContainerSession.cs`
- Create: `work/sales/WindowsAppContainerSessionTests.cs`
- Modify: `work/sales/build.ps1`
- Modify: `work/sales/SalesTests.cs`

**Interfaces:**
- `WindowsAppContainerSession.Start(string executable, string arguments, string workingDirectory, string claudeConfigDirectory, int relayPort, Action<Action> authorizeResume)` returns a session after creating a suspended process, profile, WFP filters, loopback exemption, and scoped ACL entries.
- The session exposes `int ProcessId`, `bool HasExited`, `int ExitCode`, and `void Dispose()` through `IClaudeProcessLease`.
- `Dispose` terminates and waits for the Job Object, closes the dynamic WFP session, restores only its loopback SID and ACL entries, deletes the profile, and removes recovery state in that order.

- [ ] **Step 1: Extract WFP/AppContainer interop into the client source**

Move the minimal native structures and methods from `work/windows-isolation/AppContainerProof.cs` into `WindowsAppContainerSession`. The profile must pass `IntPtr.Zero` and `0` capabilities. The filter plan must have one exact loopback TCP permit and hard package blocks for IPv4 and IPv6 TCP/UDP. Reuse the existing session IDs, run ID, loopback SID, and relay port validation from the proof harness.

- [ ] **Step 2: Add hosted WFP session fixtures**

Add `--windows-appcontainer-session` to `SalesTests`. Use a local relay listener and a byte-identical copy of the native Claude CLI. Assert that the AppContainer reaches only the exact relay port, cannot reach a second loopback TCP listener, loopback UDP, direct IPv4/IPv6 TCP, or direct UDP DNS, and retains its AppContainer SID in a child process. Keep the unrelated host loopback and direct IPv4 probes available before and after.

- [ ] **Step 3: Verify exception and abrupt-exit cleanup**

Inject failure after loopback exemption and WFP filters are active and verify profile, filters, ACL entries, exemption, Job Object processes, and recovery directory return to their baseline. Then terminate a proof owner process after activation and run the one-click recovery command.

- [ ] **Step 4: Run the hosted WFP fixture**

Run the existing `windows-source.yml` elevated WFP step with the new client class and proof. It must preserve the no-network-capability DNS ETW result from `docs/windows-wfp-proof-harness.md`.

- [ ] **Step 5: Review the task**

Review native struct layouts, persistent state ownership, cleanup order, process lifetime, profile ACLs, and no-capability DNS behavior. Do not proceed until the hosted proof passes.

### Task 3: Elevated Protection Host and restricted named pipe

**Files:**
- Create: `work/sales/ProtectionService.cs`
- Create: `work/sales/ProtectionPipeServer.cs`
- Create: `work/sales/ProtectionHostClient.cs`
- Modify: `work/sales/SalesWindow.cs`
- Modify: `work/sales/build.ps1`
- Modify: `work/sales/admin-worker.mjs`
- Modify: `work/sales/AdminRuntime.cs`
- Modify: `work/sales/SalesTests.cs`

**Interfaces:**
- `ProtectionService : ServiceBase` runs as LocalSystem, recovers stale ClaudeEnv session records during `OnStart`, accepts authenticated named-pipe clients, and stops active AppContainer jobs before closing WFP sessions during `OnStop`.
- `ProtectionPipeServer` accepts only one current-user pipe client per run, obtains the client process ID with `GetNamedPipeClientProcessId`, verifies its session using `ProcessIdToSessionId`, duplicates the caller's primary token with `WTSQueryUserToken`, and passes the verified user token to the AppContainer launch helper.
- `ProtectionHostClient.InstallOrRepair()` and `Remove()` send narrow `install-protection-service` and `remove-protection-service` actions to the elevated AdminRuntime worker. The worker installs the signed service under `%ProgramFiles%\ClaudeEnv` and registers its LocalSystem service entry. It never accepts caller-selected service names or paths.
- `ProtectionHostClient.Start(string executable, string workingDirectory, string claudeConfigDirectory, int relayPort, Action<Action> authorizeResume)` connects to the existing service over a random pipe, sends a run token and validated launch paths, waits for `Prepared`, invokes `authorizeResume`, sends `Resume`, and returns an `IClaudeProcessLease` that sends `Stop` and closes the pipe on `Dispose`.
- The service creates the AppContainer profile and user-owned ACL entries while impersonating the verified pipe caller. It uses the corresponding WTS primary token with `CreateProcessAsUser` and the AppContainer `SECURITY_CAPABILITIES` attribute list.

- [ ] **Step 1: Test named-pipe identity and token validation**

Add fixture modes for same-user acceptance, wrong-user rejection, wrong-session rejection, invalid run token rejection, a second client rejection, malformed message rejection, and client disconnect. Verify disconnect disposes the AppContainer Job Object before WFP and exemption state.

- [ ] **Step 2: Implement host command dispatch and pipe ACL**

Use a named pipe ACL that allows LocalSystem and the verified interactive user, with a cryptographically random name and 256-bit run token. Host commands are limited to `Start`, `Resume`, `Heartbeat`, and `Stop`. Reject fields not in each command schema. Do not write pipe payloads, environment settings, executable command lines, tokens, or SOCKS5 credentials to logs.

- [ ] **Step 3: Test authenticated service installation and restore**

Extend `AdminTests` with fixture actions for `install-protection-service` and `remove-protection-service`. Use a temporary fixture service name and image hash only in a test build. Assert the worker rejects an unknown action, a caller-supplied service name, a path outside its signed installation directory, and a mismatched service image hash. Verify install is idempotent and restore removes only the fixture service and its registered binary.

- [ ] **Step 4: Install the one-time Windows service**

Use the signed service binary under `%ProgramFiles%\ClaudeEnv`, exact service name `ClaudeEnvProtection`, LocalSystem logon, and automatic start. The elevated AdminRuntime worker creates this service only when the package manifest's fixed path and embedded SHA-256 match. Restore stops only this service, removes its service registration, deletes its install directory, and removes product-owned profiles, WFP state, loopback entries, ACL entries, and recovery records.

- [ ] **Step 5: Test startup, health resume, and disconnect**

Verify the process remains suspended until the local relay and health lease pass, then resumes after `Resume`. Trip the existing health lease and verify the helper closes the process tree and relay. Close the UI pipe without `Stop` and verify the same cleanup.

- [ ] **Step 6: Review the task**

Review UAC handling, LocalSystem service rights, named-pipe ACLs, caller token and session comparison, WTS token lifetime, service binary ACLs, message framing, and fail-closed disconnect behavior before wiring the main button.

### Task 4: Wire Claude Code UI to the protected host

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

### Task 5: Record Windows customer gaps and release blockers

**Files:**
- Modify: `docs/superpowers/plans/2026-12-09-customer-deployment-completion.md`
- Modify: `docs/windows-wfp-proof-harness.md`

- [ ] **Step 1: Record exact verified Windows coverage**

Include hosted WFP proof, local Claude Code `--version` launch, local proxy fixtures, local card activation, and their limitations.

- [ ] **Step 2: Record the remaining environmental requirements**

List local administrator consent, Authenticode certificate, actual Claude Desktop/browser installs, real customer `.claude` profile, designated SOCKS5 acceptance endpoint, and Windows 10/11 customer fixtures separately.

- [ ] **Step 3: Run repository checks and review the whole Windows slice**

Run `git diff --check` and `.\work\sales\Test-WindowsSource.ps1`. Confirm hosted Windows source and WFP jobs pass for the same commit. Request an independent code review before merging to `main`.
