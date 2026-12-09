# Independent code review request

Review the current ClaudeEnv source and the Windows isolation phase review. Do not modify files. Return concrete findings with file and line references, ranked by severity.

Check whether the product design can satisfy all of these constraints:

- Windows and macOS customer deployment from a SOCKS5 URL and license card.
- Claude Code, Claude Desktop, and explicitly enrolled browsers must fail closed through a verified SOCKS5 route when the upstream or guard fails.
- Other applications must keep their normal direct network path.
- Setup, recovery, update, uninstall, and rollback must restore only state owned by this product.
- The client must report the observed exit, health, and protected app roster accurately.

Pay special attention to the Windows AppContainer results in `docs/windows-isolation-phase-1-review-2026-12-09.md`. The harness blocked direct IPv4/IPv6 TCP, direct UDP DNS, and system DNS. A copied Claude Code binary ran after a scoped ACL grant, and a sample project was readable and writable after its own ACL grant. Loopback TCP to the proxy fixture timed out while a loopback UDP datagram was sent. Confirm the documented AppContainer plus exact WFP relay/filter proposal is technically sound, and identify any risks in the unverified WFP package-SID filter and loopback exemption.

Review the repeatable Windows checks in `work/sales/Test-WindowsSource.ps1`, the pinned runtime and third-party licensing, the activation UI integration, and the GitHub Actions workflow. Identify missing failure cases, accidental claims of full app protection, source secrets or generated customer data, and release mistakes.

Also review the current shared Rust SOCKS5 parser, transport, and HTTP CONNECT relay in `src-tauri/`, including root-path parsing, IDN and numeric IPv4 normalization, credential zeroization, CONNECT authority and Host validation, active-tunnel cancellation, bounded shutdown, and Windows/macOS portability. The Windows and Apple Silicon Rust CI matrix passed for commit `6f7f991`.

Do not treat local fixture results as proof of a real SOCKS5 provider, Windows app-wide containment, macOS support, or a signed production release. The deliverable for this review is a written findings report only.
