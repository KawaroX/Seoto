# Seoto

**Seoto 是一款用 Rust 编写的轻量级代理内核，可以在常用的 Clash 配置和控制场景中替代 mihomo。** 它根据域名、IP 和规则为连接选择出口，处理 DNS、代理转发、策略组切换和连接复用。可以独立运行，也可以由 Clash Verge Rev 启动。

Seoto 本身不带图形界面。使用 Verge 时，订阅管理、配置合并、脚本和界面仍由 Verge 负责。Seoto 读取生成的配置文件，在本进程内完成转发，不需要后台再运行一个 mihomo。

[下载最新版本](https://github.com/KawaroX/Seoto/releases/latest) · [内核对比](#内核对比) · [在 Verge 中快速切换](#在-verge-中快速切换) · [兼容范围](#兼容范围) · [从源码构建](#从源码构建)

## 内核对比

### 性能与资源占用

在同一台 Apple M5 Mac 上用 3,562 条合成规则测试本机回环转发。四款内核都使用 `DIRECT` 出站，关闭 TUN 和 DNS。测试未经过远程节点，结果仅反映该负载下的进程开销和本地转发性能。

| 指标 | [Seoto 0.1.6](https://github.com/KawaroX/Seoto/releases/tag/v0.1.6) | [mihomo 1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) | [clash-rs 0.14.1](https://github.com/oxi-proxy/clash-rs/releases/tag/v0.14.1) | [meow-rs 0.34.2](https://github.com/meow-rs/meow-rs/releases/tag/v0.34.2) |
| :--- | ---: | ---: | ---: | ---: |
| 可执行文件大小（MiB） | **13.29** | 60.36 | 30.29 | 13.66 |
| 预热后空闲物理内存（MiB） | **3.72** | 17.74 | 7.42 | 6.81 |
| 保持 100 条连接时的物理内存（MiB） | **3.95** | 19.38 | 8.20 | 10.20 |
| 空闲中断唤醒（次/秒） | **0.00** | 7.02 | 2.25 | 0.22 |
| HTTP CONNECT 建连及首轮往返 P50（ms） | **0.222** | 0.590 | 0.260 | 0.234 |
| HTTP CONNECT 建连及首轮往返 P95（ms） | 0.384 | 0.720 | 0.411 | **0.375** |
| SOCKS5 建连及首轮往返 P50（ms） | **0.258** | 0.632 | 0.285 | 0.263 |
| SOCKS5 建连及首轮往返 P95（ms） | 0.454 | 0.804 | 0.448 | **0.432** |
| HTTP CONNECT 下载吞吐（MiB/s） | **5,289** | 2,337 | 3,909 | 4,271 |
| SOCKS5 下载吞吐（MiB/s） | **5,372** | 3,566 | 4,017 | 4,385 |
| HTTP CONNECT 下载 128 MiB 的 CPU 时间（ms） | **24.00** | 52.09 | 46.29 | 40.87 |
| SOCKS5 下载 128 MiB 的 CPU 时间（ms） | **23.54** | 43.95 | 45.80 | 39.52 |

内存、延迟、吞吐和 CPU 时间取四轮中位数。唤醒次数单独测量一次，四个进程在同一段 60 秒空闲期内分别记录到 0、421、135、13 次中断唤醒。零次仅表示该时段内计数未增加。实际 TUN 内存、外网速度和电池续航需在相应场景下测量。

<details>
<summary>测试条件与复现方法</summary>

- macOS 27.3，arm64。Seoto 使用 `compact` 构建，mihomo 使用 Clash Verge Rev 内置稳定版（`with_gvisor`），clash-rs 和 meow-rs 使用上表所列版本的 macOS ARM64 发布包。文件大小按解压后的可执行文件计算。
- Seoto 与 mihomo 一组，clash-rs 与 meow-rs 一组。每组按轮次交换运行顺序，每次启动独立进程，使用临时配置。若操作系统无法分配本地端口，该轮作废，端口释放后重新测量。
- 内存取 macOS 进程的 `phys_footprint`。预热后静置 5 秒采样。完成传输测试后，再同时保持 50 条 HTTP CONNECT 和 50 条 SOCKS5 空闲连接采样。
- 每轮每种协议新建 120 条隧道。计时从连接本地代理开始，包含协议握手和一次 4 字节请求、应答。吞吐按单条隧道连续下载 128 MiB 计算，接收端校验完整数据。CPU 时间为下载期间内核进程消耗的用户态和系统态 CPU 时间之和。
- 中断唤醒取 `proc_pid_rusage` 的 `ri_interrupt_wkups` 增量除以实际采样秒数。四个进程预热完成后静置 2 秒，再开始计时。采样期间不轮询控制器。

在仓库根目录[构建 Seoto](#从源码构建) 后运行[回环基准](scripts/bench.py)。将 `--all-cores` 后的两个路径分别换成 clash-rs、meow-rs 的可执行文件路径。默认使用标准安装路径下的 mihomo，也可用 `--mihomo` 指定路径。

```fish
python3 scripts/bench.py --seoto target/compact/seoto --all-cores ./clash-rs ./meow --rounds 4 --idle 5 --wake-window 60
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
| WireGuard 出站 | 不支持 | 支持 | 支持 | 支持 |
| Fake-IP | 支持 | 支持 | 支持 | 支持 |
| macOS TUN | 仅 IPv4 | 支持 | 支持 | 支持 |
| Windows TUN | 不支持 | 支持 | 支持 | 支持 |
| Linux TUN | 不支持 | 支持 | 支持 | 支持 |
| Windows 控制器命名管道 | 不支持 | 支持 | 支持 | 支持 |
| mihomo 兼容模式 | `--mihomo-compat`，支持按文件名启用 | 原生 | `--compatibility` | `--mihomo-compat`，适配 Unix 控制器 |
| Clash Verge Rev | macOS 可替换 Alpha | 客户端内置 | 官方文档推荐使用兼容分支 | 可适配启动参数，按文件名启用需 `mihomo-bundle` |

功能范围依据上述版本的源码、发布说明和文档整理。具体支持取决于编译选项和配置。表中各项独立列出，未逐一验证所有协议组合。`未确认` 表示缺少足够依据。

- mihomo 的 [XHTTP 传输](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/transport/xhttp/client.go)、[TUN 协议栈](https://wiki.metacubex.one/config/inbound/tun/)和[控制器配置](https://wiki.metacubex.one/config/general/)。
- clash-rs 的 [XHTTP 参数](https://docs.oxi-proxy.dev/clash/en/config/types/)、[TUN](https://docs.oxi-proxy.dev/clash/en/config/tun/) 和 [Verge 适配说明](https://docs.oxi-proxy.dev/clash/en/quick-start/gui/)。
- meow-rs 的 [TUN](https://github.com/meow-rs/meow-rs/blob/v0.34.2/docs/tun.md)、[VLESS XHTTP over HTTP/3](https://github.com/meow-rs/meow-rs/pull/1316) 和 [mihomo 启动器兼容](https://github.com/meow-rs/meow-rs/pull/1317)。

## 选择下载包

到 [Releases](https://github.com/KawaroX/Seoto/releases) 下载对应的压缩包和 `SHA256SUMS`。GitHub 自动生成的 Source code 只包含源码。解压后进入对应目录，以下命令均在该目录运行。

| 系统 | 文件名后缀 | 运行方式 |
| --- | --- | --- |
| macOS，Apple 芯片 | `darwin-arm64.tar.gz` | 独立运行、Verge Alpha、IPv4 TUN |
| macOS，Intel | `darwin-amd64.tar.gz` | 独立运行，含 macOS TUN 和 Alpha 适配代码 |
| Windows 64 位，Intel / AMD | `windows-amd64.zip` | 独立运行，HTTP、SOCKS5、DNS |
| Linux 64 位，Intel / AMD | `linux-amd64.tar.gz` | 独立运行，HTTP、SOCKS5、DNS |
| Linux ARM64 | `linux-arm64.tar.gz` | 同上 |

Linux 构建使用 Ubuntu 24.04，依赖 glibc 2.39 或更新版本，不适用于原生 musl 环境。Windows 使用 MSVC 工具链。每个发布包都附有示例配置、可执行文件校验值和第三方声明。各平台以发布页实际列出的附件为准。

在 macOS 或 Linux 上，先把下载包的 SHA-256 与发布页的 `SHA256SUMS` 对照。以 Apple 芯片版本为例，在下载目录中执行以下命令。

```fish
shasum -a 256 seoto-v0.1.6-darwin-arm64.tar.gz
```

核对一致后解压并进入目录。

```fish
tar -xzf seoto-v0.1.6-darwin-arm64.tar.gz
cd seoto-v0.1.6-darwin-arm64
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

[example.yaml](example.yaml) 只有直连和拒绝规则，便于检查能否启动。示例的混合代理端口为 17890，DNS 端口为 11053。请自行提供订阅和节点。

## 在 Verge 中快速切换

**目前提供 macOS 安装工具。** 使用 Clash Verge Rev 2.6.0 的标准安装路径，目标文件为 `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha`。只替换 Alpha，稳定版 mihomo 保留为回退入口。工具需要 Python 3，使用当前桌面账户运行。

1. 先在 Verge 切到稳定版 mihomo，确认可以联网，然后退出 Verge。若当前网络依赖 TUN，退出和重新连接期间可能短暂断网。
2. 进入解压目录。如果用的是服务模式，先执行只读预检，成功后再安装。系统可能要求管理员认证。无需对整个脚本使用 sudo。

```fish
python3 verge_install.py check --service
and python3 verge_install.py install --service
```

3. 重新打开 Verge，进入设置的内核选择，切到 **Alpha**。选择项仍可能显示为 mihomo Alpha。控制接口 `/version` 返回的 `core` 应为 `seoto`，版本号以 `-seoto` 结尾。

未使用服务模式时，去掉上面命令的 `--service`。服务模式下，Verge 另有一份获准运行的内核副本，脚本会调用通过身份校验的 Verge 官方安装器同步副本。只覆盖应用目录下的文件可能无法切换实际运行的服务。

**恢复原内核** 时，先切回稳定版、退出 Verge，再在解压目录运行以下命令。非服务模式同样去掉 `--service`。

```fish
python3 verge_install.py restore --service
```

首次安装会在 `~/Library/Application Support/Seoto/Verge/` 备份安装前的 Alpha 和校验值。后续更新保留这份备份。若 Verge 已更新、原文件被其他程序替换或校验不符，工具会拒绝覆盖。授权取消时会尝试恢复应用目录的原入口和安装记录。服务副本的状态需另行确认，出现异常先用稳定版。

macOS 发布包未做 Apple 公证。如果系统拦截、安装路径不一致、文件属于其他账户或官方安装器签名校验失败，请使用独立模式或从源码构建。不要关闭系统安全检查或强行覆盖其他内核。

**Windows 和 Linux** 当前只发布独立内核，不提供自动替换。可以使用 `--verge` 读取默认数据目录下的配置，路径不同请使用 `-f` 指定。自备配置请先关闭 `tun.enable`。Windows 尚未适配 Verge 的命名管道，两个平台均未接入系统 TUN。

## 兼容范围

| 功能 | 已实现的主要范围 |
| --- | --- |
| 入站 | HTTP 正向代理、CONNECT、SOCKS5 TCP 和 UDP、混合端口、认证、命名监听器 |
| 出站 | VLESS、Vision、REALITY、VLESS Encryption、WebSocket、H2、gRPC、XHTTP H2/H3、ECH、Hysteria2、TUIC v5、AnyTLS、Shadowsocks、Trojan、VMess、HTTP、SOCKS5 |
| 策略 | select、url-test、fallback、load-balance、relay、代理提供器、规则提供器、子规则 |
| DNS | Fake-IP、上游分流、nameserver-policy、fallback、DoH、DoT、DoQ、直连和节点解析器 |
| 控制器 | 配置读取及重载、节点选择、测速、规则、连接管理、流量、日志、内存、DNS 查询和 WebSocket |
| macOS TUN | IPv4、lwIP、DNS 劫持、自动路由、网络变化处理。支持 mixed 和 lwip |

### 从 mihomo 迁移时需要注意

- Seoto 实现了部分 mihomo 命令行和 API 约定。以 `mihomo`、`verge-mihomo`、`verge-mihomo-alpha` 或对应的 `.exe` 文件名启动时自动使用兼容模式，也可以显式传入 `--mihomo-compat` 或 `--compatibility`。非隔离运行时，该模式采用配置里的 LAN 和 TUN 设置。首次检查推荐用 `--verge -t`。
- Seoto 的 VLESS XHTTP 支持 HTTP/2、HTTP/3，暂不支持仅限 HTTP/1.1 的配置或 [`download-settings` 独立下行参数](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/adapter/outbound/vless.go)。[WireGuard 和 SSH 出站](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/adapter/parser.go)也尚未接入。
- 独立模式需要 `--allow-lan` 配合配置才能开放局域网代理。macOS 独立启用 TUN 需要配置、`--tun` 及相应系统权限。不要同时启用两个接管默认路由的 TUN。
- TCP 控制器仅接受回环地址并要求非空 `secret`。Unix 套接字使用绝对路径并限制访问者。Seoto 的本地状态文件以 `.seoto-` 开头，和 mihomo 的持久化数据分别保存。
- [控制接口对照测试](scripts/mihomo_check.py)中，五组规则启停用例的路由结果、命中次数和响应状态一致。同一测试配置下，Seoto 的 `/configs` 响应缺少 `tun.inet6-address`，另有 `global-ua`、`ipv6`、`tun.auto-route`、`tun.dns-hijack` 和 `tun.stack` 五项返回值不同。其他配置和接口仍需逐项验证。
- macOS TUN 不提供 IPv6 接管，`strict-route` 没有额外的系统过滤效果。Windows 暂不接受非空 `interface-name`。
- 提交问题时请提供系统、架构、版本和脱敏后的最小复现。请删除订阅链接、密码、UUID、节点地址和控制器密钥。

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

Seoto 使用 [meow-rs](https://github.com/meow-rs/meow-rs) 0.34.1 系列中的协议、DNS、策略组和传输组件，并包含本项目的适配。控制接口、入站调度、规则装配、转发和 macOS 路由管理在本仓库中实现。原项目许可与声明见 [meow-rs](vendor/LICENSE)、[lwIP](vendor/crates/meow-lwip/COPYING)、[AnyTLS](vendor/crates/meow-anytls/LICENSE) 和 [shadowsocks](vendor/shadowsocks/LICENSE)。发布包另附 `THIRD_PARTY_NOTICES.txt`。
