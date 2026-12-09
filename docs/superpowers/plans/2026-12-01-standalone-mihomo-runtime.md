# Standalone SOCKS5 Runtime Implementation Plan

> **For agentic workers:** Execute this plan inline with a review checkpoint after each phase. Do not proceed to Claude launch integration until the standalone runtime phase passes review.

**Goal:** Make the Windows client configure a private SOCKS5-backed proxy without depending on the user's Clash Verge installation, and define a separately verifiable fail-closed Claude session.

**Architecture:** The runtime is a separately supervised local process with isolated per-user state and loopback-only listeners. First compare Mihomo v1.19.34 with GOST v3.3.3 against the actual requirement: a local HTTP proxy forwarding to one user-supplied SOCKS5 endpoint. Then integrate only the selected runtime behind a small proxy-runtime interface. Claude Code's managed session receives process-scoped proxy variables and is terminated with its child process tree when health checks fail. A whole-machine Claude firewall lock is a separate optional phase.

**Tech Stack:** C#, .NET Framework 4.8, existing `csc.exe` build scripts, YamlDotNet, pinned Windows x64 Mihomo/GOST candidates.

**Spec:** Approved architecture in the conversation on 2026-12-01.

## Global Constraints

- Target Windows x64 and .NET Framework 4.8, matching the existing client.
- Bind the test mixed port and controller only to `127.0.0.1`.
- Never read or modify the user's Clash Verge configuration in the standalone runtime path.
- Never put provider credentials in test arguments, logs, or screenshots.
- Keep the official Mihomo archive hash pinned and include the exact GPLv3 license text in the test bundle.
- A fake SOCKS5 upstream may be used only for config/core lifecycle tests. It cannot count as real proxy egress verification.
- Never claim strict Claude isolation based only on persistent `HTTP_PROXY` / `HTTPS_PROXY` values.
- Preserve the existing Clash-based path until a replacement runtime passes its own phase review.
- Do not persist standalone-runtime ports to user environment variables until a background-runtime lifecycle exists. The managed Claude session uses process-scoped variables.
- Stop after every phase, report its review findings, and only then proceed.

## Phase 1: Standalone Runtime Proof

- [x] Add a focused `standalone-core` test mode that fails when the embedded Mihomo resource is absent.
- [x] Verify the test fails for that expected reason before adding the binary.
- [x] Download the official v1.19.34 Windows AMD64 archive, verify its SHA-256 against GitHub release metadata, and retrieve the license from the same release tag.
- [x] Embed the archive and GPLv3 license into the test executable only. Do not add the large binary to the customer release yet.
- [x] Extract exactly `mihomo-windows-amd64.exe` into an isolated temporary directory, generate a loopback-only config with a fake SOCKS5 endpoint, run `-t`, start the core, verify the mixed port accepts a local TCP connection, stop the process, and verify the port closes.
- [x] Run the new lifecycle test and the existing client tests. Inspect the generated config and process cleanup paths before marking the phase reviewed.

**Review Gate:** Confirm the core starts without Clash Verge, listeners bind only to loopback, shutdown leaves no Mihomo process or open listener, credentials are absent from logs, and the existing customer build remains unchanged. Record the actual SOCKS5 egress test as pending because the previously tested provider endpoint timed out.

**Phase 1 Review:** PASS. The archive and executable SHA-256 checks matched the GitHub release metadata. `SalesTests standalone-core` passed config validation, version, loopback-listener, license-resource, and shutdown checks. The existing client regression suite passed. The customer release EXE was not a build target in this phase; its previously observed version and file metadata remain unchanged. No real supplier endpoint was used in this phase.

## Phase 2: Runtime Candidate Comparison

**Deliverable:** A documented, testable decision between Mihomo and GOST for the customer's static-SOCKS5 use case.

- [ ] Write one acceptance matrix covering local HTTP proxy listener, SOCKS5 upstream, username/password, percent-encoded credentials, DNS behavior, bounded startup/stop, failure reporting, and no LAN listener.
- [x] Verify the Mihomo lifecycle and HTTP CONNECT through an authenticated SOCKS5 loopback fixture. Record real supplier availability separately.
- [ ] Build a throwaway GOST v3.3.3 candidate B with its official tagged MIT license. Verify the exact pinned Windows AMD64 release asset and hash before running it.
- [ ] Run both candidates against the same local SOCKS5 test server. Require HTTP CONNECT through authenticated SOCKS5 upstream and verify failure cases for bad credentials, refused port, DNS failure, and timeout.
- [ ] Compare release size, license/source obligations, config complexity, runtime process supervision, and ability to provide deterministic errors.
- [x] Select Mihomo for internal integration based on the executable and protocol evidence. Review the GPLv3 materials before shipping a customer package.
- [ ] Record the decision and evidence in this plan before production integration. Real supplier egress stays a distinct later acceptance test.

**Phase 2 Review Gate:** The engine used for internal integration passes the local protocol and failure matrix. Record the evidence available for each candidate and keep real-provider and customer release checks in Phases 4 and 7.

**Phase 2 Review:** Mihomo v1.19.34 passed the local SOCKS5 matrix and independent review. An authenticated CONNECT carried traffic in both directions. TCP refusal, bad authentication, SOCKS host unreachable, and unanswered SOCKS CONNECT closed the client tunnel. The timeout fixture also confirmed upstream closure. An early HTTP 200 alone was insufficient to prove upstream reachability. GOST candidate execution remains unavailable after Windows security blocked the official v3.3.3 archive. Actual TCP handshake timeout and real supplier DNS and exit checks remain pending.

## Phase 3: Private Runtime Integration

**Deliverable:** An internal test build owns one private runtime instance and performs route checks without reading or writing `clash-verge.yaml`.

- [x] Implement the pinned compatible build in `PrivateMihomoRuntime`.
- [x] Generate a private minimal config and bind proxy/controller listeners to loopback. Require both listeners to belong to the child PID and authenticate the controller with a per-session secret.
- [x] Restrict transient runtime files to the current user, unlink credentials after startup, and reap abandoned files on a later startup.
- [x] Use the application mutex and a Windows Job Object. Bound startup and shutdown, detect early process exit and clean up on exceptions.
- [x] Adapt `CommercialRouting.Verify` to consume the runtime's local control API and port while preserving its exit/DNS result contract.
- [x] Keep the customer Clash-based build available. Require an explicit output path and local-demo or standalone-trial build mode for the internal preview.
- [x] Test config generation, exact runtime identity, listener binding, early process exit, startup timeout, process conflict, and cleanup.

**Phase 3 Review Gate:** With Clash Verge stopped, the internal build can own and stop the selected core, verify local API/listener state, and run the existing route checks. Injected startup/runtime failures leave no process or config leak. Existing Clash-mode tests pass unchanged.

**Phase 3 Local Review:** The private runtime fixture passed real authenticated SOCKS5 forwarding, the controller's rule/group/port verification, ACL and immediate credential-file removal, early exit, startup timeout, rejection of foreign listeners, and process/directory cleanup. Regular client regressions passed. The Windows host has Clash Verge running. The preview process used an isolated runtime and a distinct controller. A fresh Windows VM remains part of Phase 7.

## Phase 4: SOCKS5 Egress Acceptance

**Deliverable:** Clear differentiation between malformed configuration, unreachable provider, authentication failure, DNS failure, successful tunnel, and incorrect exit.

- [x] Test parser/config generation for unauthenticated SOCKS5, username/password, percent-encoded reserved characters, IPv4/IPv6 host syntax, invalid ports, incomplete or oversized credentials, and the selected engine's UDP setting.
- [x] Reuse the local SOCKS5 protocol fixture for TCP refusal, bad credentials, CONNECT timeout, and failed CONNECT.
- [ ] Run a real supplier test only with user-designated acceptance credentials after the private runtime path passes local tests. Keep endpoint, username, password, and observed IP out of logs and reports.
- [x] Compare Cloudflare and ipify over HTTPS and check the configured expected IPv4. Add cases for egress mismatch and missing witness.
- [x] Report proxy-host DNS, TCP, SOCKS5 negotiation/authentication, and CONNECT separately.

**Phase 4 Review Gate:** The real provider path is marked `PASS` only after authenticated SOCKS5 negotiation and matching independent egress witnesses. Otherwise client release acceptance remains blocked with a sanitized failing stage.

**Phase 4 Local Review:** Offline diagnostics and independent review passed. The previously tested supplier hostname resolved, TCP timed out, and public egress was unverified. An executable local fixture demonstrated successful authentication and forwarding and the intended classifications for DNS lookup failure, TCP refusal, authentication rejection, CONNECT refusal, and CONNECT timeout.

## Phase 5: Claude Code Managed Session

**Deliverable:** A Claude Code session launched by the client uses process-scoped proxy settings and stops when the owned route becomes unhealthy.

- [x] Add a protected Claude Code action. Resolve the native `claude.exe` and provide an actionable message if absent.
- [x] Apply `HTTP_PROXY`, `HTTPS_PROXY`, and loopback `NO_PROXY` to the launched session and discard inherited `ALL_PROXY`.
- [x] Assign Claude and descendants to a kill-on-close Windows Job Object before it runs.
- [x] Require two matching exit witnesses and DNS verification before releasing the suspended process. Recheck the health lease when resuming the process.
- [x] Monitor the runtime and repeat exit and DNS checks. Trip the relay on failure, close existing tunnels, terminate the process tree, and release the runtime before publishing terminal status.
- [x] Close managed jobs and private runtimes on UI close. Test healthy relay, failed startup, runtime exit, health lease expiry, owner close, and launch refusal while unhealthy.

**Phase 5 Review Gate:** With controlled DNS/TCP fault injection, the managed Claude Code process tree is stopped after route health expires. This proves only sessions launched and supervised by this client.

**Phase 5 Local Review:** Seven integration checks passed with a local SOCKS5 fixture and a substitute native process: unhealthy startup, refusal to resume after a trip, owner close, exit change, core exit, lease expiry, and natural exit. The tests verified socket closure and descendant termination. Native WinGet Claude discovery passed. An actual Claude API request remains pending with real supplier acceptance.

## Phase 6: Optional Strict Windows Network Lock

**Deliverable:** A separately enabled mode that blocks a selected Claude process from outbound networking when the proxy is unhealthy.

- [ ] Prototype Windows Defender Firewall behavior on a disposable test account before UI integration. Confirm the exact Claude executable/process path and whether loopback proxy traffic remains available under the proposed healthy rules.
- [ ] Require elevated authorization only when enabling the lock. Store the exact rule names and original state so disable/uninstall can remove only rules created by this client.
- [ ] Apply block rules before releasing Claude after an unhealthy transition. If rule creation or removal fails, fail closed for the managed launch and show that strict mode was not established.
- [ ] Test IPv4, IPv6, direct sockets, proxy connections, multiple Claude installations, shared Node runtimes, reboot, crash, and uninstall rollback.

**Phase 6 Review Gate:** Do not advertise hard isolation until packet-level tests show direct egress blocked on every supported install shape, managed proxy traffic works while healthy, and cleanup removes only owned firewall rules. If this cannot be shown without breaking shared executables or requiring broad machine-wide policy, ship Phase 5's scoped guarantee and label this mode unavailable.

**Phase 6 Feasibility Review:** Existing Windows firewall program rules are path-based and overlapping blocks win over allows. WFP can match application or inherited sandbox identity. This host has outbound default Allow, lacks elevated capture permissions, and has Windows Sandbox and Hyper-V disabled. Hard isolation remains unavailable. A disposable-machine test must demonstrate exact permitted loopback access, IPv4/IPv6 and UDP/DNS direct egress denial for descendants, and removal of owned rules after failure. [Windows Firewall rules](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules) [WFP filter conditions](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)

## Phase 7: Release and Clean-Machine Acceptance

**Deliverable:** A reviewed distribution package for fresh Windows systems with clear runtime and license behavior.

- [ ] Use the Phase 2 runtime decision. Do not reopen runtime selection during release packaging unless a Phase 3–5 acceptance test disproved a requirement.
- [ ] If Mihomo was selected, have the exact packaging reviewed for GPLv3 obligations. Prepare the exact license notices, pinned Corresponding Source, and build/install materials for the chosen distribution channel. The upstream URL alone is not the release compliance package.
- [ ] Keep the runtime a separate process and separately licensed component. Do not embed Mihomo into the proprietary client assembly until packaging and license review approve that distribution design.
- [ ] If GOST was selected, include the exact tagged MIT license and audit the shipped binary's dependency notices.
- [ ] Build signed x64 client and installer artifacts; include version/hash manifest, runtime license/source materials, uninstall cleanup, and offline/error behavior.
- [ ] Test on a clean Windows VM without Clash Verge, and on a second VM with existing conflicting proxy environment/configuration. Verify install, first launch, activation, SOCKS5 setup, Claude managed launch, failure trip, rollback, restart, and uninstall.

**Phase 7 Review Gate:** Both VM matrices pass. The release displays separate states for runtime ready, SOCKS5 reachable, external exit verified, Claude managed, and strict lock active. No aggregate "success" state appears when one of those required gates failed.

**Phase 7 Local Review:** The x64 2.5.0.0 preview is available in `outputs/NetworkSettings-Claude-Client-v2.5-Preview.exe`. It uses the embedded trial policy and independent saved settings. The minimum-window layout, private runtime, SOCKS5 protocol and seven managed-Claude scenarios passed. The locally rebuilt v1.5 server passed its UI and SQLite persistence test, its six Node tests, and activation against a local-demo preview. The existing saved acceptance endpoint timed out at TCP. Public HTTPS witnesses, a real Claude request, both clean-machine test environments, the redistributable source bundle and signing still need release acceptance.

## v2.6 Preview Interface and Launch Review

- The proxy overview shows the independent listener, last deployment's fixed-egress validation, and the Claude Code session. The connection details remain available on a separate tab. [CC Switch routing service](https://github.com/farion1231/cc-switch/blob/main/docs/user-manual/en/4-proxy/4.1-service.md)
- The activity tab records deployment, static proxy probes, launch, and circuit-breaker events in memory. Select an event to read its details. Endpoint credentials and external IPs are omitted from the activity list. [Vibe Kanban task monitoring](https://github.com/BloopAI/vibe-kanban/blob/main/docs/core-features/monitoring-task-execution.mdx)
- Automatic discovery covers the Windows native location, WinGet, absolute PATH entries, and the npm package's native executable. The launch dialog saves an optional explicit executable and working directory. Local managed proxy settings require administrator review before protected launch. Use Claude Code's `/status` to inspect the effective proxy and configuration sources. [Claude Code setup](https://code.claude.com/docs/en/setup) [Network configuration](https://code.claude.com/docs/en/network-config) [Managed settings](https://code.claude.com/docs/en/managed-settings)
