# Seoto

**Seoto 是一款用 Rust 编写的轻量级代理内核，可以在常用的 Clash 配置和控制场景中替代 mihomo。** 它根据域名、IP 和规则为连接选择出口，处理 DNS、代理转发、策略组切换和连接复用。可以独立运行，也可以由 Clash Verge Rev 启动。

Seoto 本身不带图形界面。使用 Verge 时，订阅管理、配置合并、脚本和界面仍由 Verge 负责。Seoto 读取生成的配置文件，在本进程内完成转发，不需要后台再运行一个 mihomo。

[下载最新版本](https://github.com/KawaroX/Seoto/releases/latest) · [在 Verge 中快速切换](#在-verge-中快速切换) · [兼容范围](#兼容范围) · [从源码构建](#从源码构建)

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

## 先试用，不改系统设置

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

- Seoto 实现了部分 mihomo 命令行和 API 约定。以 `mihomo`、`verge-mihomo`、`verge-mihomo-alpha` 为文件名启动时自动使用兼容模式，也可以显式传入 `--mihomo-compat`。此模式会采用配置里的 LAN 和 TUN 设置。首次检查推荐用 `--verge -t`。
- 独立模式需要 `--allow-lan` 配合配置才能开放局域网代理。macOS 独立启用 TUN 需要配置、`--tun` 及相应系统权限。不要同时启用两个接管默认路由的 TUN。
- TCP 控制器仅接受回环地址并要求非空 `secret`。Unix 套接字使用绝对路径并限制访问者。Seoto 的本地状态文件以 `.seoto-` 开头，和 mihomo 的持久化数据分别保存。
- 不保证完整替代所有 mihomo 配置和管理接口。对照测试发现 `global-ua`、`ipv6`、`tun.auto-route`、`tun.dns-hijack`、`tun.inet6-address` 和 `tun.stack` 的默认值或读回形式有差异。macOS TUN 不提供 IPv6 接管，`strict-route` 没有额外的系统过滤效果。Windows 暂不接受非空 `interface-name`。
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
