# Seoto

Seoto 是一个用 Rust 编写的独立代理内核。它读取 Clash 配置，按规则处理 HTTP、SOCKS5 和 DNS 流量，为已有客户端提供部分 mihomo 控制接口。Seoto 也可以独立运行，无需另启 mihomo。

本项目优先降低内存占用和空闲唤醒，保留 DNS 缓存、连接复用和协议握手能力。macOS 支持 IPv4 TUN。Linux 和 Windows 以用户态代理模式为目标，当前不接管系统 TUN。各平台以 [Releases](https://github.com/KawaroX/Seoto/releases) 中的已验证构建为准。

## 本地构建

需要 Rust 工具链、Clang、CMake 和 Perl。仓库固定了工具链及依赖版本。以下命令在项目根目录用 fish 执行。

```fish
cargo build --locked --profile compact
./target/compact/seoto -t -f example.yaml
./target/compact/seoto -f example.yaml
```

示例只使用直连和拒绝规则，默认在本机监听混合代理端口 17890 和 DNS 端口 11053。使用自己的配置时，请确保节点、规则、DNS 和所需数据库已经准备好。不要向 GitHub 上传私人配置。

## 第三方源码

Seoto 使用 meow-rs 0.34.1 系列的协议、DNS、策略组和传输组件，并包含本项目的适配。相关许可保留在 [meow-rs](vendor/LICENSE)、[lwIP](vendor/crates/meow-lwip/COPYING)、[AnyTLS](vendor/crates/meow-anytls/LICENSE) 和 [shadowsocks](vendor/shadowsocks/LICENSE) 源码目录中。
