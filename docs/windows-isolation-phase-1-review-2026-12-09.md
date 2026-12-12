# Windows isolation feasibility review

**Date:** 2026-12-09
**Result:** Claude CLI and scoped file access pass. Network relay enforcement remains unverified.
**Host:** Windows 11 x64, standard non-elevated session

## Harness

`work/windows-isolation/AppContainerProof.cs` creates a temporary AppContainer profile and starts the same executable with no network capabilities. It uses one temporary folder under Public Documents for its executable, a copy of the installed Claude Code binary, a sample project, and report files. The folder receives a temporary ACL for that unique AppContainer SID. Cleanup deletes the profile and test folder in a `finally` block.

The harness does not add firewall rules, enable loopback exemptions, change system proxy or DNS settings, edit project permissions, or contact Claude service endpoints. Its outbound TCP probe targets the public resolver address `1.1.1.1:443`. Its DNS probe looks up `example.com`.

## Observed results

| Check | Result |
|---|---|
| Restricted process starts | Pass |
| Child starts with same AppContainer SID | Pass |
| Direct IPv4 TCP to `1.1.1.1:443` | Blocked with `SocketException` |
| Direct IPv6 TCP to `2606:4700:4700::1111:443` | Blocked with `SocketException` |
| Direct UDP DNS to `1.1.1.1:53` | Blocked with `SocketException` |
| System DNS API lookup | Returned `HostNotFound`; the result alone does not show whether a request reached a resolver |
| TCP connection to local HTTP relay fixture | Timed out |
| UDP datagram to local harness listener | Sent one byte |
| Read current project `.gitignore` without changing its ACL | Denied with `UnauthorizedAccessException` |
| Read and write a sample project with an explicit test-folder ACL | Pass |
| List current user's `.claude` profile | Directory absent on this host |
| Installed WinGet Claude Code executable with a byte-identical copy and test-directory ACL | Copy SHA-256 matched the installed binary; `--version` returned `2.1.218` |
| Temporary test profile and directory | Removed after run |

The Claude Code launch result changes the initial interpretation. The original WinGet install path denied access, while a byte-for-byte copy with an explicit per-test-folder ACL launched and returned its version. A dedicated project folder with an explicit ACL also supported read/write. Application and project storage can therefore be granted to the container identity by path. A customer installation must create a protected executable copy or grant access to the actual app, then grant access to the selected project and Claude profile. This can affect auto-updates and needs customer scenario testing. The current user's `.claude` directory was absent, so its normal configuration and authentication access was not exercised.

The loopback and UDP results still fail the network isolation gate. AppContainer blocked direct external IPv4/IPv6 TCP and raw UDP DNS, but it could send UDP to loopback and could not connect to the loopback TCP relay fixture. A later local DNS Client ETW trace matched a unique AppContainer query and process ID, showed `IsNetworkQuery=0`, and recorded completion statuses `ERROR_INVALID_PARAMETER` and `ERROR_ACCESS_DENIED`. That local trace indicates the Windows DNS Client rejected the lookup before its network query path. The WFP-hosted proof must reproduce this trace with the package-scoped filters before it counts as DNS acceptance.

## Decision

The AppContainer launch can run the native Claude Code binary after an explicit executable ACL, and can access a project directory after an explicit project ACL. AppContainer remains a promising identity boundary because child processes inherit its package SID and the no-network token blocks direct external traffic. It still cannot reach the local HTTP proxy in this configuration, and it can send UDP to loopback.

The Windows design candidate is a package-SID-scoped WFP policy at the ALE connect authorization layers. Microsoft documents `FWPM_CONDITION_ALE_PACKAGE_ID` as the AppContainer SID condition and supports package ID, IP addresses, protocol, and ports at the ALE connect layer. The proposed filter pair allows TCP from the protected package to only the randomized loopback relay port, then blocks other connections from the package. It must also block UDP to other loopback services. Persistent WFP filters are loaded when the Base Filtering Engine starts, which may keep the restrictive policy through controller or proxy failure. This behavior has not been tested on this host.

A per-package loopback exemption may be required for the allowed relay flow. Microsoft documents the loopback exemption API as intended for debugging. Do not enable it in production until an elevated WFP test proves the SID, loopback address, protocol, and port filters narrow the exemption effectively and restore removes only this product's SID. The API sets a SID list, so installation and restore must enumerate and preserve exemptions owned by other software.

Do not claim per-application fail-closed protection until the WFP proof covers TCP, UDP, IPv4, IPv6, DNS, browser traffic, child processes, and guard-service failure on an elevated Windows test machine. The next prototype must first verify WFP rule precedence against AppContainer's built-in network checks, loopback TCP relay, blocking all other loopback TCP/UDP, blocked external traffic, unrelated-app direct access, persistent-filter behavior across service stop and reboot, preserving existing loopback exemptions, and precise cleanup. If the scoped WFP rule cannot safely narrow loopback, the Windows architecture is still blocked.

## Microsoft API references

- WFP layer and condition availability: https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer
- `FWPM_CONDITION_ALE_PACKAGE_ID` is the AppContainer SID condition: https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-
- Persistent filters are loaded by Base Filtering Engine startup: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilteradd0
- AppContainer loopback allow list is documented for debugging: https://learn.microsoft.com/en-us/windows/win32/api/networkisolation/nf-networkisolation-networkisolationsetappcontainerconfig
- `FWP_CONDITION_FLAG_IS_LOOPBACK` applies to packet and transport layers. It is not among the ALE connect conditions: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-flags

## Reproduction

From the project root, compile with the inbox .NET Framework compiler:

```powershell
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe /out:work\windows-isolation\AppContainerProof.exe work\windows-isolation\AppContainerProof.cs work\sales\WindowsWfpPolicySession.cs
```

Run the harness with the project root and the installed Claude Code executable path. For example:

```powershell
& .\work\windows-isolation\AppContainerProof.exe --run (Get-Location).Path "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe\claude.exe"
```

The executable is ignored as a generated artifact. The harness creates and removes a randomly named profile and test folder each run.
