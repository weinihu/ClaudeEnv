# Cross-platform Claude Guard Design

**Status:** Approved scope, platform enforcement remains gated by prototype results.

## User goal

Ship a card-activated Windows and macOS product. The customer pastes a SOCKS5 URL, the app parses and protects the credentials, and Claude Code, Claude Desktop, and supported browser access to Claude use that SOCKS5 exit. When the upstream, expected IP, DNS, or health lease fails, the protected Claude traffic is blocked until the customer redeploys and all configured checks pass.

Traffic from unrelated applications must continue to use the customer's ordinary network path.

## Current evidence

- The current Windows client is a .NET Framework 4.8 WinForms application. Production v2.4 uses Clash Verge. The standalone Mihomo core, SOCKS5 protocol fixture, Claude Code Job Object, and simulated health-trip tests exist only in an internal v2.6 preview build.
- The current license protocol uses an RSA-2048 device public key, a signed nonce request, and a server-bound card. Windows device keys use a CryptoAPI key container and local state uses DPAPI. No macOS implementation exists.
- Windows v2.6's HTTP proxy environment and Job Object cover sessions launched by the client. They do not prevent a separately launched Claude process from using direct networking.
- The legacy ChainWindow implements a Clash-based two-hop route and a dedicated Edge profile with locale, timezone, DNS, and WebRTC controls. It has no city or ISP lookup.
- The real SOCKS5 acceptance address timed out at TCP. Its authentication and exit remain unverified.
- The current development host is Windows 11 x64 with Node.js 24.16.0 and Claude Code 2.1.218. Rust 1.100.1 is installed under a temporary task-local toolchain. The host lacks the MSVC linker and C++ Build Tools, so it cannot link native Rust tests locally. The public GitHub source repository and Windows CI are active, but no customer Release has been published.
- A Mac mini is online on the Tailnet. Its SSH host key has not been verified and remote-control approval is still unavailable, so no Mac build or platform test has been run.

## Product behavior

### Protected applications

The protected set consists of Claude Code, Claude Desktop, and supported browsers through which the user accesses claude.ai. A protected browser's full network traffic uses the selected SOCKS5 route while protection is active. This is necessary because filtering by web domain alone can miss new Claude hosts, redirects, WebSockets, WebRTC, DoH, and background helpers.

The product must not claim protection for an executable or browser that it has not identified and enrolled. The UI must show each enrolled app and its current guard state. If it cannot identify a required child/helper process, deployment fails closed or clearly limits the supported configuration before launch.

### Setup and lifecycle

The state machine is Off → Installing → Verifying → Protected → Tripped → Recovering → Protected. Install the restrictive per-app network policy before releasing protected applications. Verify the local relay, authenticated SOCKS5 CONNECT, expected exit IP when configured, two HTTPS exit witnesses, and DNS. A failed check leaves the app blocked from direct external networking.

Monitor the network interface, proxy process, route listener, exit witnesses, and health lease. On a trip, close existing protected flows, terminate client-launched Claude sessions and descendants where ownership is available, and keep the OS network policy in its blocking state. Recovery repeats all setup checks before releasing traffic. App close, crash, reboot, uninstall, failed install, and explicit restore must remove only this product's owned rules and restore the saved state.

### SOCKS5 and credentials

Parse socks5://user:percent-encoded-password@host:port without logging the full URL. Resolve the proxy host and connect to the proxy with bounded timeouts. Use SOCKS5 domain-name requests so the upstream resolves destination hosts. Validate RFC 1928/1929 credential byte lengths and percent encoding before applying configuration. Keep credentials in Windows-protected storage or macOS Keychain. Do not send credentials to the licensing service.

Claude Code does not directly support SOCKS. Expose a loopback HTTP proxy bridge that forwards HTTP CONNECT through authenticated SOCKS5. Bind it only to loopback with a random per-session port and access token or equivalent local peer validation.

### Environment, city, ISP, and WebRTC

Treat locale and browser language as browser-profile settings. Do not change the computer-wide time zone during the normal customer flow. Show the observed exit country and IP, provider lookup source, and lookup time. City, ISP, and ASN are informational metadata with an explicit unknown state, never a routing guarantee. Keep the metadata source behind an interface so a provider can be selected without changing the SOCKS transport.

For browser WebRTC, test ICE candidate exposure through the active protected route. Block direct UDP from protected applications unless the SOCKS5 UDP mode has itself passed protocol and leak tests. Display that blocking direct UDP can affect browser calls.

## Architecture

- **Shared desktop app:** Tauri 2, React/TypeScript UI, and Rust core for card protocol, SOCKS5 URL parsing, HTTP proxy bridge, status, logging, and updates.
- **License compatibility:** Preserve the existing NS1 request format and RSA-SHA256 signature contract. Use platform-native non-exportable device keys and storage. Add a platform identifier and protocol version compatibly on the server. Keep local-only demo mode separate from production builds.
- **Windows guard:** A signed Windows service owns a WFP-based, per-application egress policy. It permits the local proxy path and blocks direct traffic for protected application identities while preserving unrelated applications. The prototype must establish how all Claude descendants receive an enforceable identity, whether AppContainer can run supported Claude Code and browser workflows with only required file access, and how a protected child reaches the loopback relay without broad loopback exemptions. Do not ship until that proof and the no-impact test pass.
- **macOS guard:** A signed and notarized Network Extension app proxy/transparent proxy filters the configured Claude and browser app identities. The extension forwards application TCP streams through the SOCKS5 bridge and closes active flows on failure. Confirm app rules include the supported native CLI and spawned helper identities. The system's extension approval is a first-install step.
- **Shared fail-closed contract:** The UI cannot clear a trip or resume an application until the privileged OS guard reports installed, healthy, and matching the running proxy session. If the guard service, extension, proxy, or controller becomes unavailable, protected direct egress remains blocked.
- **No machine-wide lock:** Do not block all users or all applications. Protect only the listed Claude applications and the browsers the user enables. If platform APIs cannot distinguish a helper without impacting an unrelated application, surface that conflict and refuse protected launch instead of silently broadening the block.

## Compatibility and release

Support Windows 10 1809+ x64 and Windows 11 x64 for the first signed pilot, subject to prototype verification. Support macOS 13+ on Apple Silicon first, then Intel macOS if the signed extension and proxy build pass. Publish final supported versions only after clean-device testing.

Use one GitHub repository for source history and versioned Releases, with signed installer assets, SHA-256 manifests, release notes, licenses, and corresponding source materials for every redistributed copyleft component. Do not distribute the current Mihomo preview until its GPLv3 source and build materials are included in the release.

Windows protected install requires an elevation prompt to install the signed guard service and filters. macOS protected install requires the customer to approve the signed Network Extension. Describe each prompt in the UI, and expose a one-click remove/restore path after approval.

## Acceptance gates

1. Existing NS1 activation, binding, proxy registration, and revocation remain compatible. Windows and macOS use stable, non-exportable device keys and separate device-bound activation records.
2. A live designated SOCKS5 provider passes proxy DNS, TCP, RFC 1928 method selection, RFC 1929 authentication, domain CONNECT, two independent egress witnesses, expected IP, and DNS checks.
3. Protocol tests cover unauthenticated/authenticated SOCKS5, percent-encoded credentials, IPv4/IPv6 proxy hosts, DNS failure, TCP refusal/timeout, auth rejection, SOCKS reply errors, and upstream timeout.
4. Per-platform packet tests prove protected app direct TCP, UDP, IPv4, IPv6, system DNS, DoH, QUIC, WebRTC, child-process, and browser requests cannot bypass the route while unrelated test apps retain direct access.
5. Injected offline, exit change, proxy crash, service/extension stop, user logout, reboot, restart, failed recovery, and uninstall all leave the protected apps blocked until verified recovery.
6. Clean Windows and macOS devices and systems with preexisting conflicting proxy settings pass activation, first deploy, restart, trip, recovery, and restore.
7. Signed Windows installer/EXE and signed/notarized macOS installer are published to GitHub Releases with checksums, provenance, update/rollback instructions, and complete license/source materials.

## Known open technical risks

- Windows firewall app rules identify executable paths rather than an arbitrary process tree. A signed service must prove the selected isolation mechanism before product implementation; AppContainer package isolation is the first prototype candidate.
- The Windows AppContainer loopback exception is documented for debugging and can be broad. It must not be installed or modified as a product workaround. Prototype a narrower WFP loopback allowance or fail the architecture gate.
- A protected browser routes all of that browser's websites through the chosen SOCKS5 route while guard is active, not just Claude pages. This is the accepted scope for the prototype because it avoids a brittle domain allowlist.
- macOS app rules, CLI code identities, extension entitlements, Developer ID signing, notarization, and user approval require a real Mac and Apple signing credentials.
- Public binary download hosting without public source requires separate private-source and public-release repositories. GitHub authentication and repository names are not present on this host.
- City and ISP/ASN data may be inaccurate or require a paid service. Do not add a provider until terms, retention, and customer-visible source are reviewed.
