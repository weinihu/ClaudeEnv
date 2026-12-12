# ClaudeEnv deployment client

ClaudeEnv currently contains a Windows .NET Framework client, a card licensing service, SOCKS5 routing prototypes, and a Windows isolation feasibility harness. The supported customer release is still the Clash-based Windows v2.4 build. The private Mihomo and managed Claude session are Windows-only v2.6 preview features.

The source repository is [github.com/weinihu/ClaudeEnv](https://github.com/weinihu/ClaudeEnv). Each push to `main` runs the Windows source and fixture workflow in `.github/workflows/windows-source.yml` and the Windows/Apple Silicon Rust core workflow in `.github/workflows/rust-core.yml`.

## Current protection boundary

The released client sets the current user's proxy environment and Clash rules. The v2.6 preview routes and monitors Claude Code sessions launched by the preview, then terminates that managed process tree when its route health check trips. When Claude Code is absent and a standard Claude Desktop installation is found, the protected launch path can start `Claude.exe` with the same guarded HTTP proxy and managed process lease. The source now includes a Windows LocalSystem service, WFP package blocks, an AppContainer adapter, a broker, and cleanup journaling for the protected launch path. The signed package, elevated installation, and real customer-session acceptance are still required before that path can be called a production guard. A Claude process launched outside the managed session can still use its ordinary network path.

The design calls for Claude Code, Claude Desktop, and customer-enrolled browsers to use the supplied SOCKS5 exit. A protected browser routes its full browser traffic through that exit while protection is active. Unrelated applications keep their normal direct route. The Windows guard and the macOS Network Extension have not passed platform integration acceptance, so the project does not claim complete per-application fail-closed protection yet.

## Windows source build and local verification

Requirements are Windows x64, Windows PowerShell, .NET Framework 4.8 compiler, and Node.js 24.16.0 x64. The Windows system compiler is used for the existing C# code. `Prepare-Source.ps1` checks the vendored build inputs and downloads the two official Mihomo v1.19.34 archives after SHA-256 verification. The pinned YamlDotNet assembly is MIT licensed and its license text is included.

From the repository root:

```powershell
& .\work\sales\Prepare-Source.ps1 -DownloadRuntime
& .\work\sales\Test-WindowsSource.ps1
```

The verification script builds a standalone private-runtime preview and a local demo client into a temporary folder, runs the client, SOCKS5, managed-session, licensing, admin UI, and activation checks, and removes its temporary artifacts when it finishes. It does not test a real provider unless the operator separately supplies a live test endpoint.

To build the protected Windows runtime images for a packaging environment, pass `-ProtectionServiceOutput`, `-ProtectionBrokerOutput`, and `-ProtectionAdapterOutput` to `work/sales/build.ps1`. A customer setup helper additionally requires a publisher certificate thumbprint. That build signs the service, broker, adapter, and setup helper, embeds their SHA-256 manifests, and packages them under `%ProgramFiles%\ClaudeEnv` through the fixed UAC-approved installer.

Before deploying on a customer Windows machine, run `work/sales/Test-CustomerReadiness.ps1 -Socks5Url 'socks5://user:password@host:port' -ClaudePath 'C:\path\to\claude.exe' -ClaudeDesktopPath 'C:\path\to\Claude.exe' -Json`. The output redacts SOCKS5 credentials and reports administrator elevation, package files, Authenticode status, service state, Claude Code and Claude Desktop paths, and TCP reachability. Exit code `0` means the machine passed the preflight checks. Exit code `2` means deployment requirements remain unmet.

To produce one signed Windows customer package, run `work/sales/Build-CustomerPackage.ps1 -LicenseUrl 'https://license.example/' -PublisherThumbprint '<40-hex-thumbprint>' -OutputDirectory .\dist\customer-package`. The command requires the publisher certificate with a private key and the tracked `THIRD_PARTY_NOTICES.md`, signs the client, service, broker, adapter, and setup helper, writes `SHA256SUMS.txt` and `package.json`, creates a ZIP archive, and includes `Install-ClaudeEnv.cmd` and `Restore-ClaudeEnv.cmd` one-click UAC entry points. It refuses to overwrite an existing destination.

After downloading or extracting a package, run `work/sales/Test-CustomerPackage.ps1 -PackageDirectory .\customer-package -Json` to verify the manifest and every SHA-256 entry. Add `-ExpectedPublisherThumbprint` to require the same Authenticode publisher across all Windows executables.

## Shared SOCKS5 parser core

The Rust core in `src-tauri/` validates SOCKS5 URLs, zeroizes credential storage, checks RFC 1929 byte limits, and implements authenticated SOCKS5 TCP CONNECT with remote destination DNS, IPv4/IPv6 support, and a bounded setup deadline. An HTTP CONNECT relay binds only to `127.0.0.1`, requires a random per-session credential, forwards CONNECT through SOCKS5, and cancels active tunnels on shutdown. Fixtures cover authentication, DNS failure, malformed requests, and relay shutdown. Pinned Rust 1.100.1 CI and Windows source verification passed for commit `6f7f991`.

Run its checks with `cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check` and `cargo test --manifest-path src-tauri/Cargo.toml --locked`. The relay and connector are not yet integrated with a desktop UI or card activation flow. The Windows protected launch path has source and fixture coverage, while elevated WFP enforcement, live HTTPS acceptance, and the macOS per-application guard remain unverified.

Native Rust tests on Windows also need the MSVC linker (`link.exe`) and Windows SDK, available through Visual Studio Build Tools' C++ workload. This development host does not have those tools, so the full Rust tests run in the GitHub Windows workflow.

The macOS customer client is under `macos-client/`. It provides SOCKS5 endpoint validation, persistent deploy/restore state, a `NETunnelProviderManager` per-app configuration backend, an `NEAppProxyProvider` SOCKS5 TCP flow relay, and provider `Info.plist` and entitlement templates. Run `swift test --package-path macos-client` on macOS 13 or newer. A production macOS build still requires packaging the provider as an Xcode Network Extension target, Apple Developer approval for the entitlement, Developer ID signing and notarization, and host integration that verifies the signed Claude applications. Those packaging, signing, and real Claude process acceptance steps remain unverified.

## Current release state

- Windows production customer executable: requires Clash Verge and is not a per-app guard.
- Windows v2.7 preview: internal build, unsigned, and limited to client-managed Claude Code sessions.
- Windows browser diagnostics: the protected Edge profile checks proxy egress, browser language/time zone, ICE/WebRTC candidate counts, and latency fields. The route result also shows optional country, region, city, ISP, ASN, source, and UTC lookup time from the configured metadata endpoint. The local Windows source verification runs the browser probe fixture. Real-provider metadata and WebRTC results remain environment-dependent.
- macOS: the shared Rust parser, SOCKS5 transport, loopback relay, Swift tests, and Swift release build pass CI on the macOS 15 Intel runner. The Rust core also has a successful earlier Apple Silicon matrix run. The `macos-client` scaffold validates and persists deployment state, while Network Extension enforcement, signing, notarization, and real Claude process interception remain unverified.
- Provider acceptance: the previously tested static SOCKS5 address timed out at TCP. Authentication and exit identity remain unverified.
- GitHub publishing: the public source repository and CI are active. Preview tag `v2.7.0-preview.45` publishes Windows, Rust, Swift, and a clean macOS Network Extension source archive with shared-Keychain credential handling, optional exit metadata, the protected-browser WebRTC gate, and a standard SHA-256 manifest covering every release asset. No signed customer Release has been published.
- Preview tags matching `v*` build Windows preview executables on a GitHub-hosted Windows runner, verify the macOS Rust core, compile the Swift client and Network Extension manager backend on macOS 15 Intel, upload the Windows, Rust, and Swift artifacts when their jobs pass, and publish a prerelease. The workflow intentionally labels these artifacts as preview because signing, elevated SCM acceptance, WFP/relay end-to-end acceptance, the provider target, and real customer traffic acceptance are still open.
- The latest completed preview workflow passed Windows preview packaging, macOS Rust-core verification, macOS Swift tests and release build, artifact downloads, and prerelease publication. The macOS source archive contains the per-app manager, SOCKS5 flow relay, shared-Keychain credential store, host/provider entitlement templates, CLI, tests, and package manifest, while Network Extension packaging, signing, notarization, and real Claude process acceptance remain unverified.
- Signing: Authenticode and Apple Developer ID signing credentials are not present in the project.

The product design, staged implementation plan, Windows isolation review, and dated system audit are under `docs/`. Third-party versions, license texts, and the Mihomo source-material hashes are recorded in `THIRD_PARTY_NOTICES.md`.
