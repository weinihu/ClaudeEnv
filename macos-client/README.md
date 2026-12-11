# ClaudeEnv macOS client scaffold

This Swift Package provides the customer-facing state and SOCKS5 configuration boundary for macOS. The CLI supports `validate`, `deploy`, `restore`, and `status` commands. Protection state is persisted under `~/Library/Application Support/ClaudeEnv/state.json` so a restarted client can report the last known state and attempt recovery.

The default backend is intentionally fail-closed. A production macOS build still needs an Apple Network Extension target, entitlements, Developer ID signing, notarization, and a host integration that attaches the extension to the Claude process boundary. Until those are supplied, `deploy` refuses to report `Protected`.

Run on macOS with Swift 5.9 or newer. The GitHub macOS-15 runner currently verifies the package with Swift 6.1.2.

```sh
swift test
swift run claudeenv-mac validate 'socks5://user:password@example.com:1080'
```
