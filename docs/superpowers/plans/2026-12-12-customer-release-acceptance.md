# ClaudeEnv 客户版实施与验收方案

> 按编号实施。每项完成后，用同一构建做复验，记录提交号、构件哈希、系统版本和实际结果，再进入依赖它的步骤。接续实施时使用 `superpowers:executing-plans`。

**目标** 客户从 GitHub 下载 Windows 或 macOS 安装包，输入卡密和 SOCKS5 地址，完成一键部署。已纳入保护的 Claude Code、Claude Desktop、浏览器及相关进程只经约定出口。线路、出口 IP 或保护组件故障时关闭现有连接、阻止新的直连，重新验证通过后才恢复。一键还原撤销 ClaudeEnv 产生的变更，保留客户自己的设置。

**架构** 保持现有 NS1 授权服务和客户数据格式。Windows 复用 WinForms、私有代理运行时和 WFP 保护服务，macOS 复用 Swift、Keychain 和 Network Extension 核心。两端用同一套出口验证、熔断与还原验收场景。

**设计依据** [跨平台保护设计](../specs/2026-12-09-cross-platform-claude-guard-design.md) · [Windows 保护会话设计](../specs/2026-12-10-windows-protected-claude-session-design.md) · [已有验收记录](../../customer-verification-matrix-2026-12-12.md)

## 当前基线

- `v2.7.0-preview.45` 的构建和发布任务通过。GitHub 提供未签名的 Windows 预览 EXE、macOS Network Extension 源码包和 Rust 构件。已按发布清单核对 7 个下载文件的 SHA-256。
- Windows 有 SOCKS5、测试卡激活、WebRTC 检测和 WFP 验证记录。当前开发会话无管理员令牌，未安装保护服务，当前用户和计算机证书存储未发现带私钥的有效代码签名证书。历史测试线路在 TCP 阶段超时，真实认证、出口身份和 Claude 请求待验证。用户点名的旧目录当前已不存在。
- Windows 生产构建与私有代理预览是两条路径。客户包脚本走生产构建，生产构建当前拒绝 `-PrivateRuntimePreview`，而实时检测到私有运行时资源才会显示受保护启动入口。Edge 走单独的代理启动路径，Desktop 使用代理参数启动。Claude Code 使用受保护启动器。三者需要分别验收，普通入口启动也要单独验证。
- macOS 已有 Swift 测试、Keychain 凭据存储和代理扩展源码。本地控制器的 `trip()` 会调用 `backend.remove()`，而部署健康检查只等待 VPN 状态变为 `.connected`。这两处行为与完整的持续阻断、真实出口验证还有差距。当前包也缺少正式宿主应用、客户卡密激活和可直接安装的签名系统扩展。

## 1. 打通 Windows 客户包与授权

工作位置包括 `work/sales/build.ps1`、`Build-CustomerPackage.ps1`、`Test-CustomerPackage.ps1`、`SalesWindow.cs` 和 `PrivateMihomoRuntime.cs`。

- [ ] 新增明确的生产私有运行时构建入口，组合 HTTPS 授权、可发行的代理运行时、签名服务及受保护启动。保留旧包的构建入口。发布前核对 Mihomo 对应源码、构建材料、许可文本和构件版本。
- [ ] 使用隔离的 HTTPS 授权环境和测试卡，检查激活、设备绑定、重启后复用、卡撤销及授权服务不可达时的反馈。以测试线路检查 SOCKS5 解析、认证、域名 CONNECT、两个独立 HTTPS 出口观测点，以及预期公网出口 IP。
- [ ] 用 `Test-CustomerPackage.ps1` 核对文件清单、哈希及统一签名发布者。本机有管理员令牌时运行安装、还原的现场检查，完整故障注入先放在可还原的 Windows 环境。

**验收** 从最终打包流程生成的客户包可以在没有预装 Mihomo 或 Clash 的 Windows 环境完成安装、测试卡激活，并显示受保护启动入口。故意提供坏卡、坏密码或错误出口时，部署应显示失败原因，保护流量保持阻断。核对 ZIP 中的安装与还原入口，并验证这些入口调用的程序具备有效签名。

**2026 年 12 月 12 日实施记录** Windows 生产客户端构建已通过，并已接入同包签名保护服务的摘要校验。受保护启动核对已安装服务的注册信息、磁盘镜像摘要及命名管道所属进程。已补齐 Windows 用户环境还原和服务卸载的串联入口。完整 `Test-WindowsSource.ps1` 通过，覆盖本地测试卡激活、SOCKS5、受保护会话及隔离注册表还原。安装 helper 已编译，并确认无管理员令牌时返回失败。生产签名构件、带服务的端到端安装／卸载和生产 HTTPS 授权仍待实测。

## 2. 完成 Windows 按应用熔断与一键还原

工作位置包括 `SalesWindow.cs`、`ProtectedClaudeLauncher.cs`、`WindowsWfpPolicySession.cs`、`ProtectionServiceInstaller.cs` 及其现有测试。检查 `Restore-ClaudeEnv.cmd` 与界面的用户环境还原能否由同一入口串起来。

- [ ] 对 Claude Code、Desktop、浏览器分别建立真实应用身份和进程清单。验收快捷方式、终端、已在后台运行的应用和 Electron/浏览器辅助进程。找出会跨到系统 DNS 或共享宿主的请求并验证归属。检查代理监听只绑定回环地址，并在同一局域网的其他设备实测无法连接该监听。
- [ ] 让系统保护与代理健康状态联动。故障发生时关闭活动隧道，持续拒绝目标应用直连。恢复后再次校验 SOCKS5、预期 IP 和 DNS，再开放应用网络。
- [ ] 对专用浏览器测试 WebRTC、QUIC、DoH、IPv4/IPv6、TCP 和 UDP。普通浏览器中的 Claude 标签页是否能单独拦截需要独立验证，共享浏览器进程无法区分时，在产品验收中保留该缺口，直至有证据证明普通浏览器的 Claude 访问也能隔离。
- [ ] 串起停止受管进程、还原用户代理环境、清除专用配置及移除服务、规则和恢复记录。通过变更前后对照和二次执行验证可重试，并保存用户在部署后自行修改的设置。

**验收** 用同一真实客户端验证每个应用先能经代理发送 HTTPS，再分别注入 SOCKS5 端口关闭、认证失败、出口 IP 改变、网络掉线、代理退出、保护服务退出和重启。每次都检查旧连接终止、新连接零直连、未纳入保护的应用保留其原有网络路径、恢复网络后仍须重新校验。断开本机网络时，在链路恢复后、代理仍故障的窗口检查未受保护应用与 Claude 的行为差异。

## 3. 在真实 Mac 验证系统扩展，再打包客户流程

工作位置包括 `macos-client/NetworkExtension/`、`ClaudeEnvAppProxyProvider.swift`、`MacNetworkExtensionBackend.swift`、`ProtectionController.swift` 及 `macos-client/Tests/`。新增 Xcode 宿主应用和系统扩展 target，现有 Swift Package 继续承担独立编译和测试。

- [ ] 用 Apple Silicon 实机和开发签名完成系统扩展最小验证。在非 MDM 环境测试 Claude Desktop、CLI、浏览器及辅助进程身份、首次授权、系统扩展停止和重启后的流量行为。如 App Proxy 无法覆盖所需身份，验证透明代理与内容过滤组合仍能满足同一验收门槛。
- [ ] 分离熔断和显式还原。熔断保持目标应用阻断，关闭活动流，重验证真实出口和 DNS 后才恢复。显式还原撤销应用拥有的扩展配置、凭据和状态。
- [ ] 将 NS1 卡密激活、Keychain 凭据、部署状态、复检和还原接入客户界面。用签名并公证的安装包测试首次启动和卸载。按实际结果公布支持的 macOS 版本和架构。

**验收** 现场复跑 Windows 对应的应用、线路和恢复场景。额外覆盖扩展授权拒绝、宿主退出、扩展退出、重启以及升级后的状态继承。系统扩展在干净 Mac 上可批准、可启用、可移除，且其他应用的网络符合预期。

依据 [Apple Network Extension 部署说明](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) 和 [Apple 公证说明](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)，GitHub 直接分发采用 Developer ID 签名的 macOS 系统扩展，随后公证面向客户的包。

## 4. 客户环境复验与发布

工作位置包括 `.github/workflows/preview-release.yml`、`Test-CustomerReadiness.ps1`、`THIRD_PARTY_NOTICES.md` 和 [已有验收记录](../../customer-verification-matrix-2026-12-12.md)。

- [ ] 用两类机器复验。第一类无预装代理，第二类已有代理、PAC、VPN 或旧版 ClaudeEnv 配置。重复部署、升级中断、还原后重启。验证此前存在的代理和环境变量恢复结果。
- [ ] 检查 WebRTC 和 DNS 泄漏结果。地区、城市、ISP、ASN 与来源时间作为诊断信息。Windows 目前有 JP 硬限制，发布前将日本线路作为明确业务范围，或将国家限制配置化并验收实际销售线路。
- [ ] 按版本发布签名 Windows 包及签名公证 macOS 包，随包提供 SHA-256、安装和还原说明、适配范围、第三方材料与回退版本。把从 GitHub 实际下载的构件作为最后验收输入。

**验收** 从 GitHub 下载的两个平台客户安装包签名和哈希全部通过，同一发布版本在每类支持环境完成测试卡激活、部署、故障熔断、复检恢复和一键还原。未验收的组合列在发布说明的适配范围里。

**外部条件** Windows 签名环境、可提升权限的 Windows 测试实例、真实 Claude Desktop/Code 和浏览器、可用的测试卡与已知期望出口 IP 的测试 SOCKS5、实际可访问的授权服务测试地址、Mac 真机、Apple Developer Team 和 Developer ID 签名与公证能力。
