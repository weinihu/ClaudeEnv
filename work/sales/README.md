# NetworkSettings Claude 授权版

## 本机试用

本机演示请双击 `outputs\NetworkSettings-LicenseServer-v1.5.exe`，保留默认端口 `9356` 并点击「启动服务」。新增并复制卡密，再打开 `outputs\NetworkSettings-Claude-Client-v2.4.exe`，粘贴后点击「激活卡密」。激活后填写静态代理，点击「一键部署并检测」。

需要 Windows 10/11、.NET Framework 4.8 和 Clash Verge Rev。点击一键设置时，客户端会启动 Clash Verge Rev 并等待 Mihomo 就绪。首次使用前需在 Clash 中启用订阅、混合端口及 Clash DNS。若安装在自定义目录且客户端无法定位，请先手动打开一次 Clash Verge Rev。Windows 自带的 `curl.exe` 用于验证实际出口。

需要更换线路时，点击「编辑代理地址」，填入新地址后点击「一键设置并检测」。新代理通过检测后才会替换已保存的地址。

- HTTP 示例 `http://user:pass@203.0.113.10:50100`
- SOCKS5 示例 `socks5://user:pass@203.0.113.10:50101`
- 上述 IP 与凭据仅用于展示格式。账号中有 `@` 等 URI 特殊字符时，请进行 URL 编码，例如 `p%40ss`。

## 正式发售

把 `manage.mjs`、`license.mjs` 和 `policy.json` 放到你的服务器，用无特权账户运行 Node.js 24。授权数据库应放在应用目录以外、仅授权服务账户可读写的位置。用服务管理器托管进程并定期做一致性备份，SQLite 的 WAL 文件属于数据库状态的一部分。

```bash
node manage.mjs serve /srv/networksettings-private/licenses.sqlite 9356
```

将授权域名指向这台服务器，用 `Caddyfile.example` 将公开 HTTPS 请求转发到本机 9356 端口。替换其中的域名。管理命令只在服务器本地运行。

部署后，在 Windows PowerShell 生成绑定正式授权域名的客户版。授权地址应可通过买家网络直接访问。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -LicenseUrl https://license.your-domain.com
```

买家打开 `NetworkSettings-Claude-Sales.exe` 后，先输入卡密并点击「激活卡密」。激活后填写静态代理，点击「一键设置并检测」。服务端文件与授权数据库由卖家保管。构建产出的 EXE 可用卖家的 Authenticode 证书签名。

## 发卡与售后

Windows 管理端可直接双击服务端 EXE。点「新增卡密」并保存，清单会显示完整卡密。可以按卡密搜索，选中一行后复制、修改、撤销或删除。卡密只绑定首个激活的 Windows 客户端密钥。换机时修改或换发为新卡密，之前的卡密和授权会失效。

管理端用当前 Windows 用户的 DPAPI 加密保存卡密原文。旧管理端和命令行发出的卡只存了哈希。旧记录各有校验尾码。还留有原卡密时，可按完整卡密搜索，选中对应记录后点「补录原卡密」，原有绑定保持有效。找不到原卡密时，可对单条记录换发一张新卡密。

管理端自带 Windows x64 运行时，默认监听 `127.0.0.1:9356`。用于对外营业时，用 HTTPS 反向代理转发到该端口，并保持管理端运行。数据库默认在 `%LOCALAPPDATA%\NetworkSettings-LicenseServer\licenses.sqlite`。已有卡库可以在服务停止时用「选择数据库」打开。

Linux 服务器也可以用同一套命令行工具：

```bash
node manage.mjs issue /srv/networksettings-private/licenses.sqlite "订单 1001"
node manage.mjs list /srv/networksettings-private/licenses.sqlite
node manage.mjs revoke /srv/networksettings-private/licenses.sqlite CARD_ID
```

命令行发卡会输出 ID 与卡密，撤销命令用 ID 定位记录。撤销后该卡密永久作废。同一 Windows 用户在同一客户端密钥下可再次使用。换电脑、重装系统或更换 Windows 用户导致客户端密钥变化时，需要卖家换发新卡。

新发卡密为 16 位，旧版 NS- 卡密可继续激活。管理端显示首次激活时间、客户端 ID、当前代理，按完整或部分卡密、客户端 ID、当前或历史代理搜索。旧记录没有采集到的首次激活时间显示「旧记录未采集」。

客户每次点击设置都会在线校验。客户端将授权凭证与完整代理配置保存在当前 Windows 用户的 DPAPI 加密文件中。设置通过后，客户端向授权服务登记代理协议、主机和端口，原先登记的代理地址保留在「查看详情」里。代理用户名和密码只保存在客户端。旧客户端更新后重新应用一次设置即可登记当前代理。修改或换发卡密时，新卡会重新记录首次激活时间与代理历史。

## 设置与检测

点击「一键部署并检测」后，客户端会启动 Clash Verge Rev（若未运行），等待内核就绪，在当前会话的通用规则前载入专属规则，切换到规则模式，并将策略覆盖的域名指向单一出口及专属 Google DoH。客户端通过 Clash 混合端口核验四个域名的出口和 Clash DNS。TLS 握手失败或超时会重试一次。三个核心域名的出口一致且四个域名的 DNS 解析通过时，单独的控制台握手失败或超时标记为待验证，保留已应用配置。验证失败且订阅未变化时，客户端尝试恢复部署前已启用的配置。如果部署前已启用专属分流，则用已保存的静态代理重建该分流。代理地址和域名策略可由拥有本机权限的人检查，客户端无法保证防破解。

分流检测通过后，客户端会把当前 Windows 用户的 `HTTP_PROXY` 和 `HTTPS_PROXY` 设为 Clash 混合端口，并合并 `NO_PROXY` 回环地址。Claude Code 和终端会读取启动时的环境变量，设置后请重启终端、IDE 或 Claude Code。客户端不修改 Windows 系统代理。点击「恢复代理环境」可恢复设置前的值，设置后由用户手动修改的变量会保留。Claude Code 不直接支持 SOCKS 代理，因此使用本机 Clash 混合端口提供的 HTTP 代理环境；静态 SOCKS5 地址仍作为 Clash 上游代理使用。[Claude Code 网络配置](https://code.claude.com/docs/en/network-config)

服务端策略覆盖 IP138、IP.cn、Net.Coffee 和 Cloudflare 测点 `1.1.1.1`。客户端通过 Clash 混合端口读取 IP.cn 和 Cloudflare 的 IPv4 结果。两者地址不同时会保留并显示各自的结果。经固定出口查询 `ip.net.coffee/api/geoip/<ip>` 时，检测明细会附带国家、地区、城市、ISP、ASN、来源和 UTC 查询时间。第三方字段缺失时显示未知，元数据不参与出口一致性判定。客户端另外检查当前 Windows 用户的手动 HTTPS 代理是否指向该端口，以及是否存在匹配检测域名的常见代理例外配置。代理状态只反映 Windows 设置，浏览器实际路径受浏览器配置影响。

熔断浏览的专用 Edge 配置会关闭 DoH、禁用 QUIC，并设置 `disable_non_proxied_udp`。浏览器检测脚本会记录实际出口、浏览器语言、时区、ICE candidate 数量和可见的公网 UDP candidate。检测值用于状态展示和泄漏排查，城市、ISP、ASN 或 WebRTC 未取得时显示未知。当前 Windows fixture 已实际启动 Edge 并通过脚本返回 ICE、语言、时区和延迟字段，真实客户网络仍需使用可用 SOCKS5 出口复验。

关闭本软件后当前 Clash 会话仍可使用。Clash 重启或重载订阅后可能覆盖本次设置，再点一次即可。卡密撤销会阻止此客户端再次应用设置，已生效的 Clash 会话需由本机正常重载。

## 熔断浏览

激活后点击「开启熔断浏览」。客户端验证 Cloudflare、ipify 返回的 IPv4 及 Google 加密 DNS。出口一致且位于日本时，启动使用独立配置的 Edge。每条静态代理会记录首次通过验证的 IPv4，再次开启时校验该地址。专用代理仅使用设置的静态出口。

网络地址变化、代理进程退出、探测失败或连续 10 秒没有有效的校验结果时，专用代理关闭已有连接并拒绝新连接。打开熔断浏览前会启动独立 Edge 检查 ICE candidate，检测未完成或发现公网 UDP candidate 时不会打开浏览器。关闭客户端也会关闭专用代理。恢复时关闭专用 Edge 窗口，再点击「重新校验并打开 Edge」。保护范围为此入口启动的 Edge 配置。系统代理分流、其他浏览器和 Claude Code 使用各自的网络配置。

## 静态代理自检与本机清理

点击「检测静态代理」，客户端用当前填写或已保存的 HTTP 或 SOCKS5 链接请求 Cloudflare 和 ipify。可填入供应商承诺的出口 IP，再比对实测结果。面板显示两个测点的地址及耗时。部署后的分流结果仍可在主窗口核对。

点击「清理本机 Claude」查看结果。同时勾选程序和文件后点击「处理勾选项」，客户端先调用已识别的 WinGet、npm 或 Windows 应用卸载器，再把选中的本机数据移入回收站。文件可能包含本地会话历史。关闭专用 Edge 后，可勾选清理其整个专用配置和站点数据。日常使用的 Chrome 和 Edge 可通过窗口下方的入口打开浏览器设置，在对应用户配置里删除 Claude 站点数据。工具检查常见 Windows 安装和当前用户目录。

可使用「全选可处理项」。处理按钮显示已勾选数量。重新扫描会保留仍在列表中的勾选项。批量操作后请查看完成数量以及「处理结果」列。如果卸载失败，同批数据文件会保留，等待卸载完成后重试。
