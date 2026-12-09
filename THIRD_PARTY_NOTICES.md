# Third-party notices

This file records third-party software bundled by the current Windows builds. A customer release must include the matching notice and source materials for each redistributed component.

## Mihomo v1.19.34

The Windows private-runtime preview embeds the upstream Mihomo executable. The standard and GOAMD64-v1 compatible Windows x64 archives are distributed under the GNU General Public License, version 3. The license text is included at `work/sales/runtime/LICENSE.txt`.

- Upstream source tag: [MetaCubeX/mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/tree/v1.19.34)
- Source commit: `0455d0d28c4526937380505153e65a843d8612e8`
- Upstream release: [Mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34)
- Source archive: [v1.19.34 source](https://github.com/MetaCubeX/mihomo/archive/refs/tags/v1.19.34.tar.gz)
- Release vendor archive SHA-256: `a0a27ab5917d4744a652c68a90cc3ca196a0d1c7f1b66cd3fa3b2933ff6c3dc0`
- Release toolchain archive SHA-256: `a8b335e288dc31e6f81e422f96a512c9e347be472d59532133801e8dc0d74470`

The current source repository does not include a complete Mihomo source bundle. Any public binary release that redistributes Mihomo must attach the corresponding source archive and the matching vendor/build materials, or use another GPLv3-compliant distribution method.

## Node.js v24.16.0

The Windows license-server build embeds the pinned Node.js executable in its administrative runtime. The release license bundle, which includes Node.js and bundled dependency license texts, is `work/sales/node-v24.16.0-LICENSE.txt`.

- Upstream source and release: [Node.js v24.16.0](https://nodejs.org/download/release/v24.16.0/)
- Node.js primary license: MIT

## YamlDotNet 16.0.0

The Windows build bundles `YamlDotNet.dll` version `16.0.0.0`. Its SHA-256 is `9172f0758ed76963e0e5de3b5ca9a1fb5b82f64c7e7a92cb3a6de39efa933a668`. The MIT license text is included at `work/sales/lib/YamlDotNet-license.txt`.

- Package and source information: [YamlDotNet 16.0.0](https://www.nuget.org/packages/YamlDotNet/16.0.0)
- License: MIT

## Rust shared core dependencies

The shared Rust core locks these direct dependencies in `src-tauri/Cargo.lock`. Their upstream crates offer MIT or Apache License 2.0 terms. A signed application release must include the selected license texts and any applicable notices from all direct and transitive dependencies.

- [url 2.5.9](https://crates.io/crates/url/2.5.9)
- [percent-encoding 2.3.2](https://crates.io/crates/percent-encoding/2.3.2)
- [zeroize 1.9.2](https://crates.io/crates/zeroize/1.9.2)
- [tokio 1.54.1](https://crates.io/crates/tokio/1.54.1)
- [base64 0.23.1](https://crates.io/crates/base64/0.23.1)
- [getrandom 0.4.4](https://crates.io/crates/getrandom/0.4.4)
- [subtle 2.6.1](https://crates.io/crates/subtle/2.6.1)
