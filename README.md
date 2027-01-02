# Seoto

**Seoto 是一款用 Rust 编写的轻量级代理内核，可以在常用的 Clash 配置和控制场景中替代 mihomo。** 它根据域名、IP 和规则为连接选择出口，处理 DNS、代理转发、策略组切换和连接复用。可以独立运行，也可以由 Clash Verge Rev 启动。

Seoto 本身不带图形界面。使用 Verge 时，订阅管理、配置合并、脚本和界面仍由 Verge 负责。Seoto 读取生成的配置文件，在本进程内完成转发，不需要后台再运行一个 mihomo。

**v0.2.0** 为 macOS、Windows 和 Linux 提供双栈 TUN 与可恢复的 Verge Alpha 安装工具。新增 WireGuard、SSH、XHTTP 独立下行和 Windows 命名管道。迁移前请核对[兼容范围](#兼容范围)，尤其是 TUN 协议栈和严格路由。

[下载最新版本](https://github.com/KawaroX/Seoto/releases/latest) · [内核对比](#内核对比) · [在 Verge 中快速切换](#在-verge-中快速切换) · [兼容范围](#兼容范围) · [从源码构建](#从源码构建)

## 内核对比

### 性能与资源占用

在同一台 Apple M5 Mac 上用 3,562 条合成规则测试本机回环转发。四款内核都使用 `DIRECT` 出站，关闭 TUN 和 DNS。测试未经过远程节点，结果仅反映该负载下的进程开销和本地转发性能。

| 指标 | [Seoto 0.2.0](https://github.com/KawaroX/Seoto/releases/tag/v0.2.0) | [mihomo 1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) | [clash-rs 0.14.1](https://github.com/oxi-proxy/clash-rs/releases/tag/v0.14.1) | [meow-rs 0.34.2](https://github.com/meow-rs/meow-rs/releases/tag/v0.34.2) |
| :--- | ---: | ---: | ---: | ---: |
| 可执行文件大小（MiB） | 14.75 | 60.36 | 30.29 | **13.66** |
| 预热后空闲物理内存（MiB） | **3.81** | 17.84 | 7.41 | 6.88 |
| 保持 100 条连接时的物理内存（MiB） | **4.02** | 19.98 | 8.16 | 10.27 |
| 空闲中断唤醒（次/秒） | **0.00** | 7.00 | 2.32 | 0.22 |
| HTTP CONNECT 建连及首轮往返 P50（ms） | **0.237** | 0.534 | 0.262 | 0.239 |
| HTTP CONNECT 建连及首轮往返 P95（ms） | 0.418 | 0.704 | 0.386 | **0.361** |
| SOCKS5 建连及首轮往返 P50（ms） | 0.273 | 0.574 | 0.288 | **0.272** |
| SOCKS5 建连及首轮往返 P95（ms） | 0.453 | 0.763 | 0.443 | **0.420** |
| HTTP CONNECT 下载吞吐（MiB/s） | **5,028** | 2,777 | 3,852 | 3,978 |
| SOCKS5 下载吞吐（MiB/s） | **5,155** | 2,934 | 3,809 | 3,943 |
| HTTP CONNECT 下载 128 MiB 的 CPU 时间（ms） | **24.49** | 52.76 | 47.14 | 40.25 |
| SOCKS5 下载 128 MiB 的 CPU 时间（ms） | **24.09** | 47.24 | 45.94 | 40.97 |
| HTTP CONNECT 下载 128 MiB 的进程能耗（mJ） | **29.08** | 46.98 | 46.96 | 40.16 |
| SOCKS5 下载 128 MiB 的进程能耗（mJ） | **28.78** | 42.34 | 46.07 | 38.92 |

内存、延迟、吞吐和进程开销取四轮中位数。四款内核在同一段 60 秒空闲期内分别记录到 0、420、139、13 次中断唤醒。零次只表示这段时间内计数未增加。Seoto 在该负载下占用的物理内存最少，下载吞吐最高。meow-rs 的两项 P95 延迟更低。日常 TUN 内存、外网速度和电池续航需在相应场景下测量。

同轮加入 Seoto 0.1.6 作为基线。升级到 0.2.0 后，可执行文件从 13.29 增至 14.75 MiB，预热后的物理内存从 3.76 增至 3.81 MiB。保持 100 条连接时两版均约为 4.02 MiB。两项下载的进程能耗相差约 1%，这次测试不足以判断续航变化。

<details>
<summary>测试条件与复现方法</summary>

- macOS 27.3，arm64。Seoto 0.2.0 使用本机 `compact` 构建，0.1.6 使用发布包，mihomo 使用 Clash Verge Rev 内置稳定版（`with_gvisor`），clash-rs 和 meow-rs 使用上表所列版本的 macOS ARM64 发布包。文件大小按解压后的可执行文件计算。
- 两个版本的 Seoto 与 mihomo 一组，clash-rs 与 meow-rs 一组。每组按轮次调整运行顺序，每次启动独立进程，使用临时配置。若操作系统无法分配本地端口，该轮作废，端口释放后重新测量。
- 内存取 macOS 进程的 `phys_footprint`。预热后静置 5 秒采样。完成传输测试后，再同时保持 50 条 HTTP CONNECT 和 50 条 SOCKS5 空闲连接采样。
- 每轮每种协议新建 120 条隧道。计时从连接本地代理开始，包含协议握手和一次 4 字节请求、应答。吞吐按单条隧道连续下载 128 MiB 计算，接收端校验完整数据。CPU 时间为下载期间内核进程消耗的用户态和系统态 CPU 时间之和。进程能耗使用 macOS 的 `ri_energy_nj` 计数差，未计入流量发生器、屏幕等整机开销。
- 中断唤醒取 `proc_pid_rusage` 的 `ri_interrupt_wkups` 增量除以实际采样秒数。所有进程预热完成后静置 2 秒，再开始计时。采样期间不轮询控制器。

在仓库根目录[构建 Seoto](#从源码构建)后运行[回环基准](scripts/bench.py)。`--previous` 指向旧版 Seoto，省略该选项可只比较表中的四款内核。将 `--all-cores` 后的两个路径分别换成 clash-rs、meow-rs 的可执行文件路径。默认使用标准安装路径下的 mihomo，也可用 `--mihomo` 指定路径。

```fish
python3 scripts/bench.py --seoto target/compact/seoto --previous ./seoto-0.1.6 --all-cores ./clash-rs ./meow --rounds 4 --idle 5 --wake-window 60
```

</details>

### 功能与兼容性

| 功能 | Seoto | mihomo | clash-rs | meow-rs |
| --- | --- | --- | --- | --- |
| 实现语言 | Rust | Go | Rust | Rust |
| Clash YAML | 支持 | 支持 | 支持 | 支持 |
| VLESS / REALITY | 支持 | 支持 | 支持 | 支持 |
| XTLS Vision | 支持 | 支持 | 支持 | 支持 |
| VLESS XHTTP / HTTP/2 | 支持 | 支持 | 仅 HTTP/2 POST 流式传输 | 支持 |
| VLESS XHTTP / HTTP/3 | 支持 | 支持 | 不支持 | 支持，需 `xhttp-h3` |
| VLESS ECH | 支持 | 支持 | 未确认 | 支持 |
| Hysteria2 | 支持 | 支持 | 支持 | 支持 |
| TUIC v5 | 支持 | 支持 | 支持 | 支持 |
| WireGuard 出站 | 单对端 | 支持 | 支持 | 支持 |
| Fake-IP | 支持 | 支持 | 支持 | 支持 |
| macOS TUN | IPv4 / IPv6 | 支持 | 支持 | 支持 |
| Windows TUN | IPv4 / IPv6，Wintun | 支持 | 支持 | 支持 |
| Linux TUN | IPv4 / IPv6 | 支持 | 支持 | 支持 |
| Windows 控制器命名管道 | 支持 | 支持 | 支持 | 支持 |
| mihomo 兼容模式 | `--mihomo-compat`，支持按文件名启用 | 原生 | `--compatibility` | `--mihomo-compat`，适配 Unix 控制器 |
| Clash Verge Rev | 三端提供 Alpha 安装与恢复工具 | 客户端内置 | 官方文档推荐使用兼容分支 | 可适配启动参数，按文件名启用需 `mihomo-bundle` |

功能范围依据上述版本的源码、发布说明和文档整理。具体支持取决于编译选项和配置。表中各项独立列出，未逐一验证所有协议组合。`未确认` 表示缺少足够依据。

- mihomo 的 [XHTTP 传输](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/transport/xhttp/client.go)、[TUN 协议栈](https://wiki.metacubex.one/config/inbound/tun/)和[控制器配置](https://wiki.metacubex.one/config/general/)。
- clash-rs 的 [XHTTP 参数](https://docs.oxi-proxy.dev/clash/en/config/types/)、[TUN](https://docs.oxi-proxy.dev/clash/en/config/tun/) 和 [Verge 适配说明](https://docs.oxi-proxy.dev/clash/en/quick-start/gui/)。
- meow-rs 的 [TUN](https://github.com/meow-rs/meow-rs/blob/v0.34.2/docs/tun.md)、[VLESS XHTTP over HTTP/3](https://github.com/meow-rs/meow-rs/pull/1316) 和 [mihomo 启动器兼容](https://github.com/meow-rs/meow-rs/pull/1317)。

## 选择下载包

到 [Releases](https://github.com/KawaroX/Seoto/releases) 下载对应的压缩包和 `SHA256SUMS`。GitHub 自动生成的 Source code 只包含源码。解压后进入对应目录，以下命令均在该目录运行。

| 系统 | 文件名后缀 | 运行方式 |
| --- | --- | --- |
| macOS，Apple 芯片 | `darwin-arm64.tar.gz` | 独立运行、Verge Alpha、utun |
| macOS，Intel | `darwin-amd64.tar.gz` | 独立运行、Verge Alpha、utun |
| Windows x64 | `windows-amd64.zip` | 独立运行、Verge Alpha、Wintun |
| Linux x86-64 | `linux-amd64.tar.gz` | 独立运行、Verge Alpha、TUN |
| Linux ARM64 | `linux-arm64.tar.gz` | 独立运行、Verge Alpha、TUN |

Linux 构建使用 Ubuntu 24.04，面向 glibc 2.39 或更新版本。Windows 包附带 Wintun 0.14.1 x64 和许可文件。请保留随包的 DLL，Seoto 会核对文件摘要。每个压缩包都包含安装工具、示例配置、可执行文件校验值和第三方声明。

在 macOS 或 Linux 上，先把下载包的 SHA-256 与发布页的 `SHA256SUMS` 对照。以 Apple 芯片版本为例，在下载目录中执行以下命令。

```fish
shasum -a 256 seoto-v0.2.0-darwin-arm64.tar.gz
```

核对一致后解压并进入目录。

```fish
tar -xzf seoto-v0.2.0-darwin-arm64.tar.gz
cd seoto-v0.2.0-darwin-arm64
./seoto --version
```

## 独立运行与配置校验

已经在使用 Clash Verge Rev 的用户，可以让 Seoto 读取本机生成的配置。第一条命令离线校验，第二条命令在前台启动独立的代理端口。Windows 将文件名换成 `seoto.exe`。

```fish
./seoto --verge -t
./seoto --verge --isolated 17890
```

这个模式只开放 `127.0.0.1:17890` 的 HTTP 和 SOCKS5 混合代理，关闭配置里的 TUN、局域网共享及控制器。它不替换 Verge 内核，也不会设置系统代理。可以在另一个终端用一次请求检查出口，按 Ctrl-C 停止。

```fish
curl --proxy socks5h://127.0.0.1:17890 --max-time 15 -o /dev/null -w '%{http_code}\n' https://cp.cloudflare.com/generate_204
```

预期返回 `204`。结果取决于订阅里的分流规则和节点可用性。现有系统 VPN 或 TUN 仍可能影响实际出站路径。

### 自备 Clash 配置

把配置放在 `config.yaml`，将配置使用的规则文件、`Country.mmdb`、`geosite.dat` 或 `geoip.dat` 放在对应位置。也可以用 `-d` 指定配置和数据库目录。Seoto 的 `-f` 接受本地文件路径。对于订阅链接，先由客户端生成完整配置。

```fish
./seoto -t -f config.yaml
./seoto -f config.yaml
```

Windows 解压后可以在同一个目录里运行以下命令。

```fish
./seoto.exe -t -f config.yaml
./seoto.exe -f config.yaml
```

如果希望按 mihomo 的默认值校验一份完整配置，包括 TUN 选项，请用以下命令。校验不会创建网卡或监听端口。

```fish
./seoto --mihomo-compat -t -f config.yaml
```

[example.yaml](example.yaml) 只有直连和拒绝规则，便于检查能否启动。示例的混合代理端口为 17890，DNS 端口为 11053。请自行提供订阅和节点。

## 在 Verge 中快速切换

三个平台的安装工具只替换 **Alpha** 入口，保留稳定版 mihomo。适用于已安装稳定版和 Alpha 两个内核的 Clash Verge Rev。需要 Python 3。先核对压缩包的 SHA-256，再从解压目录执行命令。

1. 在 Verge 里切到稳定版 mihomo，确认可以联网，再退出 Verge。退出和重连时，依赖 TUN 的连接可能中断。
2. 根据系统执行下方的预检和安装。示例针对**服务模式**。未使用服务模式时，安装和恢复命令都要去掉 `--service`。服务模式还需要通过 Verge 自带的安装器同步获准运行的内核副本。
3. 重新打开 Verge，在内核设置中选择 **Alpha**。界面仍可能显示 mihomo Alpha。请求本地控制器的 `/version` 时，`core` 应为 `seoto`，`version` 应为 `v0.2.0-seoto`。

**恢复时先切回稳定版并退出 Verge**，再执行对应的恢复命令。安装工具会保留首次安装前的 Alpha 备份。如果工具提示备份、签名或当前入口与记录不符，请保留现有文件，先使用稳定版。服务安装器执行失败时，应用目录会尝试回退，服务副本仍需单独确认。

### macOS

标准安装路径为 `/Applications/Clash Verge.app`。在当前桌面账户下运行。需要授权时由系统提示，无需对脚本使用 sudo。

```fish
python3 verge_install.py check --service
and python3 verge_install.py install --service
```

恢复原 Alpha 的命令如下。

```fish
python3 verge_install.py restore --service
```

备份保存在 `~/Library/Application Support/Seoto/Verge/`。安装工具会离线读取 Verge 生成的配置，并在服务模式下校验官方安装器签名。Seoto 发布包未经 Apple 公证。如果系统拦截，请使用独立模式或从源码构建，保留系统安全检查。

### Windows x64

服务模式要求 Verge 安装在 `Program Files` 下，服务安装器须通过 Windows 签名验证。在管理员终端中逐行执行，预检成功后再安装。

```fish
python.exe -I verge_desktop.py check --service
python.exe -I verge_desktop.py install --service
```

恢复原 Alpha 的命令如下。

```fish
python.exe -I verge_desktop.py restore --service
```

服务模式下，工具将带版本号的 Wintun 库放在 `Program Files\Seoto`，非服务模式放在 Alpha 所在目录。恢复时只清理由本工具创建且校验通过的库。Verge 自带的 DLL 保持原样。

### Linux

适用于系统软件包安装的 Verge。工具在 `/usr/bin`、`/usr/local/bin` 和 `/opt/clash-verge` 下查找两个内核。服务模式要求安装目录和服务安装器由 root 管理。只读 AppImage 请使用独立运行方式。

```fish
sudo python3 -I verge_desktop.py check --service
and sudo python3 -I verge_desktop.py install --service
```

恢复原 Alpha 的命令如下。

```fish
sudo python3 -I verge_desktop.py restore --service
```

Windows 和 Linux 的备份位于内核目录中的 `.seoto-verge`。如自动定位失败，在每条命令末尾加上 `--dir` 和同时含有稳定版、Alpha 的目录绝对路径。两端的预检负责核对安装位置、备份和安装包，配置兼容性请另用 `--mihomo-compat -t -f` 检查。

## 兼容范围

| 功能 | 已实现的主要范围 |
| --- | --- |
| 入站 | HTTP 正向代理、CONNECT、SOCKS5 TCP 和 UDP、混合端口、认证、命名监听器 |
| 出站 | VLESS、Vision、REALITY、VLESS Encryption、WebSocket、H2、gRPC、XHTTP H1/H2/H3、ECH、Hysteria2、TUIC v5、AnyTLS、Shadowsocks、Trojan、VMess、HTTP、SOCKS5、WireGuard、SSH |
| 策略 | select、url-test、fallback、load-balance、relay、代理提供器、规则提供器、子规则 |
| DNS | Fake-IP、上游分流、nameserver-policy、fallback、DoH、DoT、DoQ、直连和节点解析器 |
| 控制器 | 配置读取及重载、节点选择、测速、规则、连接管理、流量、日志、内存、DNS 查询和 WebSocket |
| 桌面 TUN | macOS、Windows、Linux，IPv4 / IPv6、TCP / UDP、DNS 劫持、Fake-IP、路由增删与运行中启停 |

### 从 mihomo 迁移时需要注意

- Seoto 实现了部分 mihomo 命令行和 API 约定。以 `mihomo`、`verge-mihomo`、`verge-mihomo-alpha` 或对应的 `.exe` 文件名启动时自动使用兼容模式，也可以显式传入 `--mihomo-compat` 或 `--compatibility`。非隔离运行时，该模式采用配置里的 LAN 和 TUN 设置。首次检查推荐用 `--verge -t`。
- VLESS XHTTP 支持 HTTP/1.1、HTTP/2、HTTP/3。`stream-up` 和 `packet-up` 可在 `xhttp-opts.download-settings` 中单独配置下行服务器、路径、TLS、ALPN 和连接复用。`stream-one` 共用一条流，不能指定独立下行。详见[下行配置解析](src/outbound/vless/download.rs)和[传输互通测试](scripts/transport_check.py)。
- [WireGuard](src/outbound/wireguard.rs) 支持单对端、IPv4 / IPv6、TCP / UDP、`reserved` 和远端 DNS。多对端 `peers` 和 AmneziaWG 尚未接入。[SSH](src/outbound/ssh.rs) 支持 TCP 转发、密码或内联私钥认证。使用 `host-key` 固定主机公钥，未指定时会核对运行账户的 `known_hosts`。服务账户与桌面账户可能使用不同的文件。
- 独立运行时，开放局域网需配置和 `--allow-lan`，开启 TUN 需配置、`--tun` 及系统权限。不要同时运行两个接管默认路由的 TUN。使用 `auto-route` 时请启用 `auto-detect-interface`。Linux 需要可用的 `/dev/net/tun` 和网络管理权限。
- TUN 使用 lwIP。兼容模式接受 `system`、`gvisor` 和 `mips` 的配置写法，启用时会记录警告并使用 lwIP。`strict-route` 不会额外配置系统防火墙。对严格路由、特定协议栈或防泄漏有强制要求的环境，请先验证实际策略。
- TCP 控制器仅接受回环地址并要求非空 `secret`。Unix 套接字使用绝对路径，Windows 支持 `-ext-ctl-pipe` 和 Verge 服务的管道访问控制。Seoto 的本地状态文件以 `.seoto-` 开头，和 mihomo 的持久化数据分别保存。
- [控制接口对照测试](scripts/mihomo_check.py)中，五组规则启停的路由结果、命中次数和响应状态与 mihomo 1.19.36 一致。测试配置下，`/configs` 不再缺少 `tun.inet6-address`，此前五项默认值差异也已消除。此结论限于该测试覆盖的字段和配置。`/restart`、`/upgrade`、`/upgrade/ui` 返回 501，重启和升级请由外部管理。
- 提交问题时请提供系统、架构、版本和脱敏后的最小复现。请删除订阅链接、密码、UUID、节点地址和控制器密钥。

### 平台验证

v0.2.0 的[原生构建](https://github.com/KawaroX/Seoto/actions/runs/53253694991)覆盖上表五个下载目标。[第二轮测试](https://github.com/KawaroX/Seoto/actions/runs/53255170023)复用了同一批可执行文件，检查了以下行为。

- 在临时应用目录安装 Alpha，按文件名进入兼容模式，校验配置，再恢复原文件。稳定版保持不变。
- 通过 macOS / Linux 的 Unix 套接字和 Windows 命名管道访问控制器，运行中关闭并重新启用 TUN。
- 在原生 TUN 设备上经 IPv4 和 IPv6 收发 TCP、UDP 和 DNS 流量，校验数据内容与 Fake-IP 还原的目标域名。

测试只接管指定的测试地址。它覆盖内核与 Verge 的启动和控制接口，未覆盖三端完整图形界面、真实管理员授权流程或整机默认路由下的长期运行。

## 内存和耗电

Seoto 通过共享只读地理数据库、复用连接、延迟分配和跳过无任务的 TCP 定时器减少开销。默认使用两个 Tokio 执行线程，可用 `--workers 1` 做同负载对照。设计目标是在保持缓存、保活截止时间和连接恢复行为的前提下降低开销。实际物理内存与唤醒次数受节点协议、活跃连接数及系统版本影响。

## 从源码构建

仓库固定 Rust 工具链和 Cargo.lock。需要 CMake、Clang、Perl 及相应平台工具链。macOS 使用 Xcode 命令行工具，Windows 还需要 MSVC、LLVM 和 NASM。具体依赖和构建步骤见 [GitHub Actions](.github/workflows/build.yml)。

```fish
cargo build --locked --profile compact
./target/compact/seoto --version
./target/compact/seoto -t -f example.yaml
python3 scripts/smoke.py --seoto target/compact/seoto
```

回环测试使用临时端口和合成配置，覆盖 TCP、UDP、代理认证、Fake-IP 和规则分流。macOS 可另外运行以下检查。

```fish
cargo test --locked
python3 scripts/controller_check.py --seoto target/compact/seoto
python3 scripts/mihomo_check.py --seoto target/compact/seoto
python3 -m unittest discover -s scripts -p test_verge_install.py
```

## 第三方源码

Seoto 使用 [meow-rs](https://github.com/meow-rs/meow-rs) 0.34.1 系列中的协议、DNS、策略组和传输组件，并包含本项目的适配。控制接口、入站调度、规则装配、转发和桌面平台路由管理在本仓库中实现。原项目许可与声明见 [meow-rs](vendor/LICENSE)、[lwIP](vendor/crates/meow-lwip/COPYING)、[AnyTLS](vendor/crates/meow-anytls/LICENSE)、[WireGuard](vendor/crates/meow-wireguard/LICENSE) 和 [shadowsocks](vendor/shadowsocks/LICENSE)。发布包另附 `THIRD_PARTY_NOTICES.txt`。
