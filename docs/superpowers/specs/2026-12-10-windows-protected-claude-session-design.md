# Windows Protected Claude Code Session Design

## Status

This design is provisional until the hosted no-exemption proof confirms that a no-capability AppContainer can reach an exact-port loopback adapter running in another process under the same AppContainer SID. The earlier hosted proof validated a direct host-relay connection only after adding the machine-wide loopback exemption. The current experiment tests a different adapter path. It does not yet prove a real Claude HTTPS request through that adapter.

## Goal

Start the customer's installed Windows Claude Code inside a no-network AppContainer and allow it to connect only to an HTTP CONNECT adapter port inside the same AppContainer. The adapter carries Claude's streams to the host-owned local relay. Keep the licensing UI and unrelated applications on their ordinary network paths.

## Accepted Windows evidence

The accepted hosted WFP proof passed with no `privateNetworkClientServer` capability. It used an AppContainer SID loopback exemption and an exact host-relay port permit. Direct IPv4/IPv6 TCP, direct UDP DNS, another loopback TCP listener, and loopback UDP stayed blocked. The hosted runner retained unrelated loopback and IPv4 access. DNS Client ETW tied the A and AAAA queries to the AppContainer caller, marked both `IsNetworkQuery=0`, reported zero lost events, and emitted no DNS or DoH response event. A capability-enabled variant received status 9501 from the DNS Client broker and is rejected.

The updated hosted no-exemption workflow is configured to permit one exact loopback port, start a second process under the same AppContainer SID as a fixture adapter, and verify the parent can exchange data with that adapter while a second same-SID port and the host relay remain blocked. The local non-WFP fixture passed same-SID cross-process loopback on this Windows 11 host. The hosted WFP experiment has not run for this change. Even a passing WFP fixture would not establish HTTP CONNECT parsing, multiplexing, upstream relay, Claude compatibility, or fail-closed behavior.

## Components

The standard-privilege WinForms client continues to own card activation, proxy parsing, SOCKS5 health checks, exit verification, the local relay, and the health lease. A one-time UAC-approved install registers a small Windows service running as LocalSystem. The service authenticates the active client, owns WFP policy and recovery records, and starts a signed broker under the verified caller's interactive-session token.

The service identifies the client PID and Windows session, validates the caller token, obtains the interactive user's primary token with `WTSQueryUserToken`, and creates the per-user AppContainer profile while impersonating that caller. It transactionally installs hard package-scoped persistent IPv4/IPv6 block filters in a ClaudeEnv-owned provider and sublayer, then gives the AppContainer SID and policy lease to the session broker. The broker runs in the same interactive session as Claude, creates two anonymous pipes, and launches a signed adapter suspended inside the no-capability AppContainer with only those pipe handles inherited through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`. The adapter binds an exclusive `127.0.0.1:<adapter-port>` listener and reports readiness. The service opens a dynamic WFP session and installs one hard TCP permit for that exact AppContainer loopback port. Claude is launched in the same AppContainer and Job Object without inheriting pipe handles. Its `HTTP_PROXY` and `HTTPS_PROXY` point to the adapter. The adapter accepts HTTP CONNECT requests, assigns a bounded stream ID to each tunnel, and carries the streams over the anonymous-pipe protocol to the broker. The broker forwards each stream through the existing host-owned local relay, where the SOCKS5 credentials remain.

The client shows Protected only after the adapter reports readiness, the service confirms the exact package and adapter-port policy, and the upstream route health lease passes. Any UI, service, broker, adapter, Claude, relay, heartbeat, or health-lease failure closes active tunnels immediately and terminates the shared Job Object. The broker confirms all AppContainer processes exited before the service removes the dynamic permit and then the persistent package filters. A service crash closes the dynamic permit while persistent package blocks remain for recovery. The design does not add or remove any global loopback exemption entry.

This split follows two Windows IPC constraints. Process handle inheritance is restricted to processes in the same Terminal Services session, and AppContainer named pipes are scoped to a matching app-container. The LocalSystem service therefore launches a no-inherited-handle broker in the interactive session. That broker is the AppContainer's process parent and gives anonymous pipe handles only to the adapter. Claude receives neither pipe. The adapter tunnel uses bounded multiplexed frames with unique stream IDs, strict per-stream and aggregate byte limits, and concurrent reads and writes. A separate control signal lets lease expiry or EOF close a stalled tunnel without waiting for a blocked data read. See Microsoft's [CreateProcessAsUser](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw) and [CreateNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea) API remarks.

The design keeps the global loopback exemption list untouched. WFP permits only the exact adapter port for the AppContainer SID, while the broker carries data to the host relay through inherited anonymous pipes. This is a provisional path until the hosted experiment proves cross-process AppContainer loopback with the exact WFP filters.

The host passes a proxy-only Claude settings document and environment variables that point to the in-container adapter. The client's SOCKS5 credentials remain in its own runtime and never enter the host command line, broker control pipe, adapter arguments, or AppContainer. The package filter remains the network boundary if Claude ignores those proxy settings.

## Pipe contract

The client connects to the LocalSystem service through a random named pipe whose ACL includes LocalSystem and the verified caller logon SID. The service starts the signed broker with a separate random control-pipe name and a per-run token. The broker's pipe ACL includes LocalSystem and the verified caller logon SID, and the service verifies its peer PID from the retained process handle. Control messages use UTF-8 JSON with a 32-bit length prefix and a 64 KiB maximum. The adapter and broker exchange multiplexed binary data frames through explicitly inherited anonymous pipe handles. Claude receives neither pipe.

The client sends `Start` with the executable path, working directory, Claude config directory, relay port, and run token. The service validates absolute paths and confirms both signed binaries against the installation manifest. It starts the broker, adapter, and WFP policy, then responds with `Prepared` containing the AppContainer SID, adapter and Claude PIDs, adapter port, and installed policy identifiers. The client rechecks the active health lease and sends `Resume`. The service forwards the command to the broker, which resumes Claude and returns `Running`. Stop and heartbeat messages are scoped to the run token. Both privileged components reject extra fields and never log the settings document.

## Files and state

The installed Windows service, service executable, and signed broker/adapter executable are persistent product-owned integration state. During a protected session, the AppContainer profile, ACL entries, persistent WFP deny filters, dynamic adapter-port permit, process job, pipe names, and recovery record are tracked as product-owned state. A one-click restore terminates every protected child job, removes dynamic permits, persistent filters/provider and sublayer, user ACL entries, AppContainer profiles, and recovery state, then removes service and broker/adapter registrations and files. Interrupted cleanup keeps the persistent deny filters until recovery verifies that no protected process remains. Global loopback exemption settings are never changed.

## Acceptance

- Unit and fixture tests prove message framing limits, user SID ACL, run-token matching, state transitions, and rejection of malformed paths and relay ports.
- Hosted Windows WFP feasibility proves the same no-capability AppContainer reaches an exact-port adapter fixture without a machine-wide loopback exemption, while the host relay port, other loopback listener, direct IPv4/IPv6 TCP, loopback UDP, and direct UDP DNS remain blocked.
- Hosted session acceptance launches the signed adapter and byte-identical Claude Code in the same protected Job Object, completes a real Claude HTTPS request through the adapter and SOCKS5 relay, and verifies provider exit and DNS health before launch.
- An injected service crash during an active stalled tunnel terminates the AppContainer Job Object, closes relay tunnels immediately, and leaves persistent package blocks until recovery verifies the complete process tree has exited.
- Persistent provider, sublayer, and filters survive a hosted-runner BFE restart/reboot simulation; unrelated traffic remains available.
- Killing the UI, service, broker, Claude parent, or a child process closes the full protected process tree and relay tunnels. A restart or one-click restore removes only this product's state.
- Unrelated process loopback, IPv4, DNS, and Internet access remain available throughout the session.
- Local Windows 11 administrator acceptance runs the same flow against the installed Claude Code and an actual customer `.claude` profile before this integration is marked release-ready.

## Boundaries

This design initially covers Claude Code only. Claude Desktop and enrolled browsers require separate process identity and helper-process tests before they can be listed as protected. macOS Network Extension work is a separate platform phase. Authenticode signing, a signed installer, update and rollback, and Windows 10 compatibility remain release requirements.

## Windows API constraints

`WTSQueryUserToken` requires a LocalSystem caller with `SE_TCB_NAME` and is documented for highly trusted services. The service closes every returned token handle. `CreateAppContainerProfile` creates per-user, per-app storage and therefore runs while impersonating the verified pipe caller. `CreateProcessAsUser` uses the primary token from that caller's session and enables required privileges only for process creation. It passes no inherited handles across sessions. The broker creates the adapter and Claude processes in its own interactive session. Only the adapter receives the two anonymous pipe handles listed in `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`; Claude is created with inheritance disabled. The service never accepts a user name, session ID, AppContainer SID, or arbitrary executable from an untrusted caller without verifying it against the pipe client token, signed installation manifest, and selected Claude path.

Persistent WFP providers, sublayers, and package block filters use deterministic product-owned GUIDs and are written in one BFE transaction before launching the broker. The exact adapter-port permit belongs to a dynamic session and disappears when the service host exits. Recovery validates the journal's product marker, user SID, AppContainer SID, provider key, and filter keys before deleting owned objects. Concurrent sessions use unique per-run filters or reference-counted product provider state. The implementation does not call `NetworkIsolationSetAppContainerConfig`.
