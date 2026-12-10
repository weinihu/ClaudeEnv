# Customer Deployment Completion Plan

## Objective

Deliver a Windows and macOS client for card activation, one-click SOCKS5 setup, Claude-only routing, fail-closed trip and recovery, and one-click removal of owned system state. Establish reproducible source builds and signed customer releases. Report platform gaps with evidence.

## Approved product boundary

- Protect Claude Code, Claude Desktop, and explicitly enrolled browsers. A protected browser sends all browser traffic through SOCKS5 while protection is active.
- Keep unrelated applications on their ordinary network path.
- Do not report a protected state until the OS guard, local bridge, SOCKS5 authentication, exit checks, and DNS checks pass.
- Preserve the existing license server protocol where possible. Keep proxy credentials out of license requests and diagnostic logs.
- A failed runtime, guard, health lease, or route check must block protected application egress until verified recovery.
- Stop, crash, reboot, update, and uninstall paths must leave unrelated network state intact and restore only state owned by this product.

## Execution and review cadence

Complete each phase, inspect its code and evidence, then record a review before starting the next phase. A simulated protocol test cannot substitute for a real provider or OS integration test. A Windows result cannot substitute for a Mac result.

## Phase 1: Windows identity containment feasibility

**Deliverable:** A reversible, local-only proof that Claude Code, Claude Desktop, browser network processes, and their network-capable descendants can be assigned an enforceable Windows identity while unrelated processes retain direct networking.

- [x] Build a temporary AppContainer launch harness without admin elevation or persistent machine firewall changes.
- [x] Confirm the launched parent and a child process carry the same AppContainer identity.
- [x] Check executable launch using a byte-identical copy of native Claude Code with a scoped ACL, sample project read/write access, loopback relay, direct IPv4/IPv6, system DNS, direct UDP DNS, and loopback UDP.
- [x] Test that cleanup removes the temporary AppContainer profile and all test files.
- [ ] Review the AppContainer and WFP approach against a real Windows customer workflow. If file permissions, Claude helpers, or loopback cannot be supported safely, record the blocker and evaluate a separate Windows logon identity with per-user filtering.

**Review gate:** No product firewall rules are installed in this phase. Claude CLI startup and scoped sample-project access pass. Do not start Claude routing integration until a WFP proof permits the local relay while blocking every other protected-app network path.

**Phase 1 Review: NETWORK GATE INCOMPLETE.** The temporary no-capability AppContainer blocked direct IPv4/IPv6 TCP and external UDP DNS. Its Windows DNS API probe returned `HostNotFound`, which did not establish whether an upstream DNS request was sent. The parent and child shared the same AppContainer SID. A byte-identical copy of Claude Code returned version `2.1.218` after an explicit test-folder ACL. A sample project directory supported read/write after a separate ACL. The user's actual `.claude` profile was absent. The local HTTP relay TCP connection timed out, and a loopback UDP datagram reached the fixture. Temporary profile and files were removed. No firewall rules or loopback exemptions were installed. A signed Windows service and WFP prototype must prove an AppContainer-SID-scoped allow rule for TCP to the relay's loopback port and a block rule for every other TCP and UDP flow. If a scoped WFP rule cannot narrow the loopback exemption safely, Windows deployment remains blocked.

**WFP feasibility harness (2026-12-10):** Added an opt-in `--wfp` path to the reversible AppContainer harness. It installs exact loopback TCP permit and package-scoped IPv4/IPv6 deny filters in a dynamic WFP session before launch. The native harness requires the workflow's `github-hosted` runner marker, ClaudeEnv repository workspace, Windows runner, and valid run ID before elevation or system mutation. It snapshots and restores loopback exemptions, kills the restricted process tree if the harness exits, and validates one-click recovery after a simulated interrupted run. Independent review approved this design for an isolated hosted runner. Hosted run `48446567252` confirmed exact loopback TCP routing, denial of a second loopback TCP listener and loopback UDP, blocked direct IPv4/IPv6 TCP and direct UDP DNS, successful abrupt-interruption recovery, and unchanged unrelated-app loopback and direct IPv4 access. Its fresh system DNS lookup returned `HostNotFound`, which alone did not show whether a DNS request reached an external resolver. A temporary Windows DNS Client ETW trace records the unique query name and AppContainer caller, verifies `IsNetworkQuery=0`, pairs every initiation and completion by query type, rejects lost ETW events, and rejects DNS or DoH responses. Completion status 5 is access denied; status 87 is invalid parameter and is not described as a policy denial. On this Windows 11 host, a non-WFP AppContainer probe produced paired statuses 87 and 5 with zero lost trace events and no name-error or DNS-over-HTTPS response event. A hosted WFP run with `privateNetworkClientServer` capability produced a DNS status 9501 response for the unique query, confirming the Windows DNS Client broker path can bypass the package-scoped direct UDP block. The harness then removed all network capabilities and retained only the per-AppContainer loopback exemption and exact relay permit. Hosted run `48468764916` for commit `4bcd65b` passed relay access, direct IPv4/IPv6 TCP and UDP DNS blocking, loopback isolation, unrelated-host network preservation, ETW query pairing with `IsNetworkQuery=0`, zero event loss, exception cleanup, and interrupted-run recovery. The ETW completions both reported status 87, which is recorded as `ERROR_INVALID_PARAMETER`, not as a policy denial. Local elevated WFP acceptance, persistent filter behavior across service failure/reboot, actual Claude app enrollment, and customer acceptance remain open.

## Phase 2: Shared SOCKS5 and health core

**Deliverable:** A platform-neutral, tested SOCKS5 parser, secret storage contract, HTTP CONNECT bridge, health lease, and recovery state machine.

**Parser substep review (2026-12-10):** The first Windows/macOS CI run exposed two custom-scheme parsing differences. Commit `7f6e2a9` accepts both empty and `/` root paths, then uses `url::Host::parse` to normalize IDN hosts and numeric IPv4 values. Follow-up regression tests reject percent-decoded host delimiters. The Rust matrix passed on Windows and Apple Silicon for commit `01e3c88`. The complete Windows source verification passed on commit `ed4bcb6`. Local formatting and metadata checks passed. Local Cargo compilation cannot link because this host has no MSVC `link.exe`.

**SOCKS5 transport substep review (2026-12-10):** Added an async TCP connector with bounded DNS/connect/handshake setup, RFC 1928 method and CONNECT handling, RFC 1929 authentication, IDN and IP destination encoding, remote destination DNS through SOCKS5, and redacted errors. The CI matrix passed on Windows and Apple Silicon for commit `01e3c88`. The fixture covers percent-encoded credentials, IPv4/IPv6 and domain requests, unsupported auth selection, auth rejection, refused CONNECT, DNS failure, malformed/truncated replies, and handshake timeout. Independent code review found no correctness issues and recommended the boundary cases now covered by these tests. The connector is not yet used by a desktop UI or an HTTP CONNECT relay. No real supplier endpoint or customer session has passed through it.

**HTTP CONNECT relay substep review (2026-12-10):** Added a loopback-only HTTP CONNECT relay with a per-instance random Basic credential, bounded request headers, CONNECT authority and Host validation, SOCKS5 upstream forwarding, active-session cancellation, and bounded shutdown. The first relay CI runs exposed an inherited nonblocking socket mode in the Windows fixture and a test race that closed the relay before the SOCKS5 handshake started. The fixture now explicitly restores blocking mode on accepted sockets, bounds its accept and read waits, and synchronizes the handshake test with the proxy fixture. Commit `6f7f991` passed the full Rust workflow on Windows and Apple Silicon. Its Windows source verification also passed. Independent relay review approved the implementation after shutdown bounds, Host validation, and auth whitespace cases were added. This review does not establish customer-app integration, health lease behavior, a real provider route, or OS-level fail-closed protection.

**Health lease substep review (2026-12-10):** Added a generation-bound activation and recovery state machine, validation for sanitized SOCKS5/DNS and two-provider HTTPS exit observations, a monotonic expiring lease, immediate trip on expired or rejected runtime evidence, and cancellation of active relay tunnels when health leaves Protected. The tests cover evidence rejection, expected exit matching, renewal, expiry, stale generations, recovery, and live relay cancellation. Independent code review approved commit `f8256fc`. The cross-platform Rust workflow passed on Windows and Apple Silicon in run `48407283930`, and the Windows source verification passed in run `48407284142`. Evidence is supplied to this policy core as sanitized observations. The live witness client, actual SOCKS5/DNS probes, protected process stop, and OS-level egress guard remain follow-up work.

Four ways to provide the Windows linker were reviewed: install Visual Studio Build Tools with the C++ workload; switch to a GNU Rust target and install MinGW-w64; configure Clang/LLD together with the Windows SDK; or run the Windows job on a hosted Windows runner with MSVC already available. The hosted runner is the smallest change because the repository already needs Windows CI and it executes the full parser tests. Rust's platform guides describe the MSVC and GNU toolchain requirements, and Microsoft documents the C++ Build Tools workload. [MSVC target](https://doc.rust-lang.org/rustc/platform-support/windows-msvc.html) [GNU target](https://doc.rust-lang.org/rustc/platform-support/windows-gnu.html) [Visual Studio C++ workload](https://learn.microsoft.com/en-us/visualstudio/install/workload-component-id-vs-build-tools?view=vs-2022) [Hosted Windows image](https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-Readme.md)

- [x] Pin the shared Rust toolchain and dependencies, and build the source-only core in Windows and macOS CI.
- [x] Cover authenticated and unauthenticated SOCKS5, percent-encoded secrets, RFC length limits, IPv4/IPv6 endpoints and destinations, remote DNS, refusal, timeout, bad authentication, DNS failure, and malformed CONNECT replies.
- [x] Bind the HTTP CONNECT bridge to loopback only, authenticate local clients with a random per-session credential, and verify shutdown closes active tunnels.
- [x] Validate two distinct HTTPS witness observations, matching exit IPs, an optional expected exit IP, SOCKS5 success, DNS success, and a renewable bounded health lease.
- [x] Trip health when a lease expires or runtime evidence fails, notify the relay, and close established relay tunnels.
- [ ] Implement live SOCKS5, proxy-DNS, and HTTPS witness probes and feed their results into the health controller.
- [ ] Stop the protected process tree on trip and preserve restrictive Windows/macOS OS policy until full revalidation succeeds.

**Review gate:** The parser, transport, relay, and health lease fixtures pass on Windows and Apple Silicon. The local relay rejects unprotected state and closes active streams on trip. Application egress enforcement remains gated by the Windows and macOS OS integrations in Phases 3 and 4.

## Phase 3: Windows protected deployment

**Deliverable:** Signed Windows installer and app that enrolls supported Claude applications, installs a privileged guard with explicit customer consent, deploys and restores in one click, and reports verifiable status.

- [ ] Implement the identity mechanism accepted in Phase 1.
- [ ] Resolve the Windows DNS Client broker path per protected application. Determine how Claude Code, Claude Desktop, and enrolled browsers can use remote SOCKS5 DNS or a per-app resolver without sending requested hostnames through the host resolver. Keep unrelated applications' DNS and network behavior unchanged. Verify with unique uncached names and a packet or resolver trace before claiming DNS isolation.
- [ ] Integrate card activation and Windows non-exportable device key storage.
- [ ] Enroll installed Claude Code, Claude Desktop, and supported browser installations. Show the full protected roster.
- [ ] Install allow-to-loopback and deny-direct policies before protected app launch.
- [ ] Verify direct TCP, UDP, IPv4, IPv6, DNS, DoH, QUIC, WebRTC, child processes, existing proxy settings, disconnect, service exit, reboot, recovery, and uninstall.
- [ ] Verify one-click restore removes only product-owned rules, processes, profile changes, and temporary files.

**Review gate:** Clean and preconfigured Windows 10 1809+ and Windows 11 systems pass. Unique hostname checks show no protected-app DNS query reaches the ordinary host resolver, and no unrelated app loses direct access.

## Phase 4: macOS protected deployment

**Deliverable:** Signed and notarized macOS app and Network Extension with equivalent activation, routing, trip, recovery, and restore behavior.

- [ ] Port license signing and device binding to non-exportable Keychain/Secure Enclave keys as supported.
- [ ] Build App Proxy or Transparent Proxy extension with explicit app rules for Claude CLI/Desktop and enrolled browsers.
- [ ] Verify CLI and helper identity matching, TCP and UDP behavior, DNS, existing proxy settings, extension stop, logout, reboot, recovery, and uninstall on a real supported Mac.
- [ ] Verify first-install approval, signed package, notarization, update and rollback.

**Review gate:** Apple Silicon pilot passes on a real Mac before claiming platform support. Intel support stays unclaimed until independently built and verified.

## Phase 5: Customer usability and compatibility

**Deliverable:** One-click customer deployment and recovery for clean devices and common misconfigured devices.

- [ ] Handle preexisting system proxy, PAC, browser proxy, environment proxy, VPN, firewall, DNS, and competing proxy processes with a conflict report.
- [ ] Show proxy health, exit IP, country, DNS, WebRTC result, ISP/ASN lookup source and time, and unknown values without implying they are guarantees.
- [ ] Never change system time zone or machine-wide settings without an explicit action and a restart-safe restore record.
- [ ] Verify that license API outages, expired/revoked cards, and application update failure cannot accidentally open direct egress.
- [ ] Test interrupted install, partial rollback, power loss, force quit, network adapter removal, reconnect, and app upgrade.

**Review gate:** Each customer scenario has a recorded initial state, action, expected result, observed result, and restoration result.

## Phase 6: GitHub source and release pipeline

**Deliverable:** Reproducible Windows/macOS source repository, CI build matrix, signed release workflow, and customer-download Release assets.

- [x] Create the public GitHub source repository and exclude local secrets, databases, generated binaries, and test data from commits.
- [x] Add Windows source, protocol, runtime, activation, and admin UI checks to CI.
- [ ] Add macOS application build CI, release artifact checksums, and a signed release workflow.
- [ ] Resolve licensing and provide exact corresponding source for bundled third-party binaries and all required notices.
- [ ] Sign Windows installer with Authenticode and macOS package with Developer ID, hardened runtime, and notarization.
- [ ] Publish versioned releases with SHA-256 manifest, release notes, supported OS list, upgrade/rollback instructions, and license files.

**Review gate:** Release artifacts are built from a tagged commit and their signatures, hashes, source obligations, and install/restore flows are verified.

## External requirements and acceptance blockers

- A real, designated SOCKS5 endpoint with permission to use it for acceptance. Never use pasted production credentials in fixtures or reports.
- A Windows test machine that can approve installation of a signed service and permits safe firewall tests. An administrator account is required for the product guard, though phase 1 harness is unprivileged.
- A Mac with the required macOS version and Apple Developer ID/Network Extension entitlements for install and signing tests.
- GitHub Release authorization for publishing customer downloads.
- Authenticode signing certificate for Windows and Apple Developer account for macOS signing/notarization.

## Current status

- Phase 1: AppContainer identity, Claude CLI startup using a scoped executable ACL, sample-project read/write, and external direct-network blocking are verified. The original no-capability container cannot reach loopback TCP and can send loopback UDP. Hosted WFP run `48468764916` passed the no-capability configuration with an exact loopback relay permit, denied other tested loopback and direct network paths, preserved unrelated host networking, recorded AppContainer DNS as local-only with zero ETW loss, and restored after exception and abrupt-process tests. A separate hosted run with `privateNetworkClientServer` capability received DNS status 9501 through the DNS Client broker, so that configuration was rejected. Local elevated WFP acceptance and customer-device acceptance remain pending.
- Phase 2: the pinned Rust 1.100.1 core parses SOCKS5 URLs, zeroizes stored credentials, implements the async SOCKS5 TCP connector, and provides an authenticated loopback HTTP CONNECT relay with a generation-bound health lease. Windows and Apple Silicon Rust CI and Windows source verification passed for commit `f8256fc`. Client integration, live dual-witness egress checks, and network-level trip/recovery remain unverified.
- Phase 3: not complete. Existing preview only protects client-launched sessions.
- Phase 4: not started. No Mac or Apple signing identity is present on this host.
- Phase 5: partial local Windows checks exist. Clean VM, messy-device matrix, adapter removal, and restore-under-crash need real acceptance.
- Phase 6: public source repository `weinihu/ClaudeEnv` is active. Windows source verification and the Windows/macOS Rust core matrix passed for commit `f8256fc`. `THIRD_PARTY_NOTICES.md` records the bundled Windows component versions, license files, and Mihomo source-material hashes. The corresponding source bundle is not included yet. macOS application build CI, signed artifacts, checksums, and customer Releases remain incomplete.

## Phase 1 review

The Phase 1 review is recorded in `docs/windows-isolation-phase-1-review-2026-12-09.md`. The AppContainer proof confirms direct TCP, direct UDP DNS, and system DNS are denied. A byte-identical Claude Code copy runs after a scoped ACL grant, and a sample project is readable and writable after its own grant. The loopback TCP bridge is unreachable and loopback UDP is reachable. Windows remains a release blocker until an elevated WFP proof isolates the relay port and blocks all other Claude egress.

## Phase 2 local review

`work/sales/Test-WindowsSource.ps1` completed successfully on the current Windows 11 x64 host and the Windows GitHub Actions runner. It verified SHA-256 for both pinned Mihomo archives, six Node licensing tests, the client source build, baseline routing checks, Mihomo startup/tunnel/shutdown/failure fixtures, managed Claude health-trip fixtures, local native Claude version invocation, server EXE UI/database behavior, and a fresh local demo-card activation and device bind. The admin worker now accepts repeated UTF-8 BOM prefixes and reports worker details only when the test diagnostic flag is enabled. The UI activation integration was changed to keep its input/output streams open while the desktop form runs. The observed client ID matched the local SQLite binding, and the test revoked the card before exiting.

This does not pass Phase 1's process isolation gate or establish real provider egress. The new Windows source build emits an internal standalone preview and local demo artifacts. Neither is an approved signed customer installer.
