# Windows Protected Claude Code Session Design

## Goal

Start the customer's installed Windows Claude Code inside a no-network AppContainer and allow only its loopback connection to the validated local relay. Keep the licensing UI and unrelated applications on their ordinary network paths.

## Accepted Windows evidence

The hosted WFP proof passed with no `privateNetworkClientServer` capability. An AppContainer SID loopback exemption plus an exact relay-port permit allowed HTTP relay access while direct IPv4/IPv6 TCP, direct UDP DNS, another loopback TCP listener, and loopback UDP stayed blocked. The hosted runner kept its unrelated loopback and IPv4 access. DNS Client ETW tied the A and AAAA queries to the AppContainer caller, marked both `IsNetworkQuery=0`, reported zero lost events, and emitted no DNS or DoH response event. A capability-enabled variant received status 9501 from the DNS Client broker and is rejected.

## Components

The standard-privilege WinForms client continues to own card activation, proxy parsing, SOCKS5 health checks, exit verification, the local relay, and the health lease. A one-time UAC-approved install registers a small Windows service running as LocalSystem. The service accepts only the active client's local named-pipe requests and runs the protected session under the caller's logged-on user token.

The service identifies the named-pipe client PID and Windows session, validates the client SID, obtains that session's primary token with `WTSQueryUserToken`, and impersonates the client while creating its per-user AppContainer profile and preparing user-owned ACLs. It creates a unique AppContainer without network capabilities, records a recoverable loopback-exemption snapshot, adds the AppContainer SID exemption, opens a dynamic WFP session, and installs hard package-scoped IPv4/IPv6 blocks plus one hard TCP permit for `127.0.0.1:<validated-relay-port>`. It launches the real `claude.exe` suspended inside a Job Object with `KILL_ON_JOB_CLOSE`, then resumes only after the client confirms the route health lease is still valid.

The service keeps each AppContainer Job Object and WFP session alive together. If the UI stops the session, its pipe disconnects, the health lease trips, or the service stops, it closes the job first so Claude and its descendants terminate before it closes WFP filters. It then removes only its own loopback exemption and ACL entries, deletes the temporary profile, and clears its recovery record. The client will not show Protected until the service confirms the process identity, relay port, and guard state.

The host passes a proxy-only Claude settings document and environment variables that point to the local HTTP relay. The client's SOCKS5 credentials remain in its own runtime and never enter the host command line or pipe. The AppContainer filter remains the network boundary if Claude ignores those proxy settings.

## Pipe contract

The client creates a random local named pipe with an ACL for the current user's SID and starts the registered task on demand. A per-run random token authenticates the host connection. Messages use UTF-8 JSON with a 32-bit length prefix and a 64 KiB maximum.

The client sends `Start` with the executable path, working directory, Claude config directory, relay port, and run token. The host validates absolute paths, verifies the executable basename and file identity, and responds with `Prepared` containing the AppContainer SID, child PID, and installed policy identifiers. The client rechecks the active health lease and sends `Resume`. The host responds with `Running`. Stop and heartbeat messages are scoped to the run token. The host rejects extra fields and never logs the settings document.

## Files and state

The installed Windows service and service executable are the only persistent product-owned Windows integration state in this phase. Per-session AppContainer profiles, ACL entries, WFP filters, loopback exemptions, process jobs, pipe names, and recovery records are temporary. A one-click restore stops the service, closes every child job before WFP sessions, removes product-owned WFP objects and loopback entries, reverts product ACL entries, deletes recovery state, and removes the service registration and files.

## Acceptance

- Unit and fixture tests prove message framing limits, user SID ACL, run-token matching, state transitions, and rejection of malformed paths and relay ports.
- Hosted Windows WFP acceptance launches a byte-identical Claude Code executable in the protected profile, reads and writes a fixture project, reaches the exact local relay, and cannot reach another loopback service or direct IPv4/IPv6/UDP DNS destinations.
- Killing the UI, host, Claude parent, or a child process closes the full protected process tree and relay tunnels. A restart or one-click restore removes only this product's state.
- Unrelated process loopback, IPv4, DNS, and Internet access remain available throughout the session.
- Local Windows 11 administrator acceptance runs the same flow against the installed Claude Code and an actual customer `.claude` profile before this integration is marked release-ready.

## Boundaries

This design initially covers Claude Code only. Claude Desktop and enrolled browsers require separate process identity and helper-process tests before they can be listed as protected. macOS Network Extension work is a separate platform phase. Authenticode signing, a signed installer, update and rollback, and Windows 10 compatibility remain release requirements.

## Windows API constraints

`WTSQueryUserToken` requires a LocalSystem caller with `SE_TCB_NAME` and is documented for highly trusted services. The service closes every returned token handle. `CreateAppContainerProfile` creates per-user, per-app storage and therefore runs while impersonating the verified pipe caller. `CreateProcessAsUser` uses the primary token from that caller's session and enables required privileges only for the process creation call. The service never accepts a user name, session ID, AppContainer SID, or arbitrary executable from an untrusted caller without verifying it against the pipe client token and the installed Claude path.
