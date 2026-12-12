# ClaudeEnv macOS client scaffold

This Swift Package provides the customer-facing state and SOCKS5 configuration boundary for macOS. The CLI supports `validate`, `deploy`, `restore`, and `status` commands. Protection state is persisted under `~/Library/Application Support/ClaudeEnv/state.json` so a restarted client can report the last known state and attempt recovery.

The package now contains a `NETunnelProviderManager` backend and an `NEAppProxyProvider` SOCKS5 flow relay. The provider target templates are under `NetworkExtension/Info.plist`, `NetworkExtension/ClaudeEnvNetworkExtension.entitlements`, and `NetworkExtension/ClaudeEnvHost.entitlements`. SOCKS5 credentials are stored in the shared Keychain and the Network Extension configuration carries only a credential reference, redacted endpoint, and access-group identifier. On macOS, `deploy` requires `CLAUDEENV_NETWORK_EXTENSION_BUNDLE_ID`, a comma-separated `CLAUDEENV_CLAUDE_BUNDLE_IDS` value, and the exact runtime Keychain access group issued for the signed app. It writes a per-application Network Extension configuration, starts the provider, and only records `Protected` after the manager reports a connected tunnel. Set `CLAUDEENV_CLAUDE_REQUIREMENTS_JSON` to a JSON object of exact `codesign -d -r-` designated requirements when the Claude app is not covered by the default Apple requirement. The default backend remains fail-closed when those values are absent.

A production macOS build still needs the matching Network Extension provider target, provider implementation that bridges app flows through SOCKS5, Apple entitlements, Developer ID signing, and notarization. Those platform integrations and real Claude process interception remain unverified until an Apple development environment runs the provider.

Run on macOS with Swift 5.9 or newer. GitHub Actions verifies the package on macOS 15 Intel, while the shared Rust core matrix also covers macOS 15 Apple Silicon.

```sh
swift test
swift run claudeenv-mac validate 'socks5://user:password@example.com:1080'

# Example protected deployment after the signed provider is installed
CLAUDEENV_NETWORK_EXTENSION_BUNDLE_ID='com.example.ClaudeEnv.NetworkExtension' \
CLAUDEENV_CLAUDE_BUNDLE_IDS='com.anthropic.claude' \
CLAUDEENV_KEYCHAIN_ACCESS_GROUP='TEAMID.com.example.ClaudeEnv.shared' \
CLAUDEENV_CLAUDE_REQUIREMENTS_JSON='{"com.anthropic.claude":"anchor apple generic and identifier \\\"com.anthropic.claude\\\""}' \
swift run claudeenv-mac deploy 'socks5://user:password@example.com:1080'
```

Replace `TEAMID` with the Apple Developer Team ID and use the same access group in the host app and Network Extension entitlements. The template value is `$(AppIdentifierPrefix)com.example.ClaudeEnv.shared` and must be replaced by the signed product's entitlement configuration.
