# ClaudeEnv 客户验证矩阵

## 已验证

| 项目 | 证据 |
| --- | --- |
| Windows SOCKS5 解析、认证、连接失败和超时 | `work/sales/Test-WindowsSource.ps1` 全量通过 |
| Windows 私有 Mihomo 运行时 | `standalone-core` 和 `private-runtime` 模式通过 |
| Windows 保护服务、Broker、Adapter、AppContainer、WFP | Windows source verification 全量通过 |
| Claude Code 受保护启动和熔断 | `managed-claude` 模式通过，覆盖出口失败、进程退出、租约失效 |
| Claude Desktop 路径发现 | `ClaudeDesktopLauncherTests` 通过，忽略 `Claude.cmd`，接受真实 `Claude.exe` |
| Claude Desktop 代理启动参数 | 测试确认 `--proxy-server`、`--proxy-bypass-list`、HTTP(S)_PROXY、NO_PROXY 和清空 ALL_PROXY |
| Windows Edge WebRTC / 环境检测 | `BROWSER_PROBE_RUNTIME=PASS`，真实启动 Edge 返回 ICE 结果、浏览器语言、时区和延迟字段；专用配置关闭 DoH、QUIC 并禁用非代理 UDP |
| Windows 熔断浏览 WebRTC 门槛 | `BROWSER_PROBE_POLICY=PASS`，熔断浏览启动前要求 ICE 完成且公网 UDP candidate 数为 0；失败会销毁 guarded session 并阻止打开 Edge；Preview 44 已发布 |
| Windows 出口元数据 | `ReadDiagnosticLocation` fixture 通过；结果支持国家、地区、城市、ISP、ASN、来源和 UTC 查询时间，字段缺失显示未知且不参与熔断判定 |
| Windows 客户包构建 | 生产客户端编译通过，包含 HTTPS 授权来源和经过 SHA-256 校验的 Mihomo。测试构建检查了生产资源及旧入口。签名构件另行实测 |
| Windows 保护服务接入 | 已审核安装、已安装服务识别、命名管道进程校验及重复安装后的服务启动。受控测试拒绝无服务、服务签名包摘要不同和管道进程不符等状态 |
| Windows 一键还原入口 | `Restore-ClaudeEnv.cmd` 先通过客户 EXE 恢复当前用户环境，成功后才提权移除服务。隔离注册表测试确认恢复原值、保留后来手改项和卡密激活，重复还原不重复写入 |
| Windows 客户包完整性 | `Test-CustomerPackage.ps1` 校验必需文件、清单覆盖、全部 SHA-256、第三方声明和可选 Authenticode 发布者；Windows source verification 还验证额外文件会被拒绝 |
| macOS Rust SOCKS5 核心和 Swift 客户端 | GitHub macOS runner 通过 |
| macOS provider 源码编译 | `NEAppProxyProvider`、SOCKS5 flow relay、失败熔断代码通过 macOS CI 编译 |
| macOS 预览构件 | Preview 45 发布 Windows、Rust、Swift 和完整 Network Extension 源码压缩包；已下载检查，压缩包含 22 个预期源码、测试、Keychain entitlement 模板和 CLI 条目 |
| 发布校验清单 | Preview 45 的 `SHA256SUMS.txt` 使用标准 `SHA256  文件名` 行格式，覆盖 7 个可下载构件；已下载并逐个比对通过 |
| macOS 凭据边界 | Swift CI 通过 Keychain credential store、引用化 provider 配置和 host/provider entitlement 模板检查；真实签名 access group 仍需 Apple 环境验收 |

## 仍需客户环境验证

| 项目 | 当前状态 |
| --- | --- |
| Windows 正式 Authenticode 客户包 | 需要卖家的代码签名证书和私钥 |
| Windows 管理员服务安装 | 当前开发会话无管理员令牌。安装程序已编译并验证拒绝无管理员权限的调用。带签名客户包的安装、启动、服务卸载仍需管理员实机或 Windows 沙箱 |
| Windows 生产授权 | 本地测试卡已验证激活、设备绑定和撤销，生产 HTTPS 授权服务和测试卡待验 |
| Windows 完整一键还原 | 专用 Edge 配置清理、跨版本升级后的还原、管理员服务移除及干净机和已有代理环境实测待验 |
| Windows 真实 Claude Code / Desktop HTTPS | 原生 Claude Code 版本命令已通过。真实 HTTPS 请求仍需可用 SOCKS5 线路、测试卡和已安装的各项应用 |
| Windows 应用覆盖 | 当前系统级保护覆盖经过受管启动的 Claude Code。Desktop、专用 Edge 和普通启动入口的直连阻断仍待实现或验证 |
| Windows 出口 IP 变化、断网、端口失效熔断 | 代码和 fixture 已覆盖，真实客户网络仍未验收 |
| macOS Xcode Network Extension target | 当前提供源码、Info.plist 和 entitlement 模板，尚未生成签名工程 |
| Apple entitlement、Developer ID 和 notarization | 未配置 Apple Developer 环境 |
| macOS 真实 Claude Code / Desktop 流量 | 未在真实 Mac 和真实签名 provider 上验收 |
| SOCKS5 供应商出口身份 | 之前测试地址 TCP 超时，认证和出口 IP 尚未确认 |

## 客户机验收命令

Windows 预检命令如下，密码只用于输入，不会出现在输出中。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\work\sales\Test-CustomerReadiness.ps1 `
  -Socks5Url 'socks5://user:password@host:port' `
  -ClaudePath 'C:\path\to\claude.exe' `
  -ClaudeDesktopPath 'C:\path\to\Claude.exe' `
  -Json
```

生产客户包由 `Build-CustomerPackage.ps1` 生成。生成后用户双击 `Install-ClaudeEnv.cmd`，还原时双击 `Restore-ClaudeEnv.cmd`。
