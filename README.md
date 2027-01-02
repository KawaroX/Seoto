# Seoto

**English** · [简体中文](README.zh-CN.md)

Seoto is a lightweight proxy core written in Rust. It can replace mihomo for common Clash configurations in Clash Verge Rev or run on its own. It handles DNS, matches traffic against routing rules, selects outbound proxies and reuses connections.

When you use Clash Verge Rev, the app still manages subscriptions, merges profiles and runs your scripts. Seoto reads the resulting configuration and forwards traffic in a single process. You can keep the bundled stable version of mihomo available for rollback.

**New in v0.2.1** — Install Seoto as the Alpha core in Clash Verge Rev or restore the previous core with a single command on macOS, Windows or Linux.

[Downloads](https://github.com/KawaroX/Seoto/releases/latest) · [Replace the mihomo Alpha core in Clash Verge Rev with Seoto](#clash-verge-rev) · [Core comparison](#core-comparison) · [Compatibility](#compatibility) · [Build from source](#build-from-source)

## Core comparison

### Performance and resource use

We tested loopback forwarding on an Apple M5 Mac with 3,562 synthetic rules. Each core used `DIRECT` with TUN and DNS disabled. These figures measure local forwarding overhead. Remote proxies, daily TUN traffic and battery life require separate measurements.

| Metric | [Seoto 0.2.0](https://github.com/KawaroX/Seoto/releases/tag/v0.2.0) | [mihomo 1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) | [clash-rs 0.14.1](https://github.com/oxi-proxy/clash-rs/releases/tag/v0.14.1) | [meow-rs 0.34.2](https://github.com/meow-rs/meow-rs/releases/tag/v0.34.2) |
| :--- | ---: | ---: | ---: | ---: |
| Executable size (MiB) | 14.75 | 60.36 | 30.29 | **13.66** |
| Idle memory after warm-up (MiB) | **3.81** | 17.84 | 7.41 | 6.88 |
| Memory with 100 open connections (MiB) | **4.02** | 19.98 | 8.16 | 10.27 |
| Idle interrupt wakeups per second | **0.00** | 7.00 | 2.32 | 0.22 |
| HTTP CONNECT setup and first round trip, P50 (ms) | **0.237** | 0.534 | 0.262 | 0.239 |
| HTTP CONNECT setup and first round trip, P95 (ms) | 0.418 | 0.704 | 0.386 | **0.361** |
| SOCKS5 setup and first round trip, P50 (ms) | 0.273 | 0.574 | 0.288 | **0.272** |
| SOCKS5 setup and first round trip, P95 (ms) | 0.453 | 0.763 | 0.443 | **0.420** |
| HTTP CONNECT download (MiB/s) | **5,028** | 2,777 | 3,852 | 3,978 |
| SOCKS5 download (MiB/s) | **5,155** | 2,934 | 3,809 | 3,943 |
| HTTP CONNECT CPU time per 128 MiB (ms) | **24.49** | 52.76 | 47.14 | 40.25 |
| SOCKS5 CPU time per 128 MiB (ms) | **24.09** | 47.24 | 45.94 | 40.97 |
| HTTP CONNECT process energy per 128 MiB (mJ) | **29.08** | 46.98 | 46.96 | 40.16 |
| SOCKS5 process energy per 128 MiB (mJ) | **28.78** | 42.34 | 46.07 | 38.92 |

Seoto had the smallest memory footprint and the highest download throughput in this workload. meow-rs had lower P95 latency for both protocols. Memory, latency, throughput, CPU time and energy figures are medians across four rounds. During a separate 60-second idle window, the four cores recorded 0, 420, 139 and 13 interrupt wakeups, respectively. A zero count applies only to that window.

We also ran Seoto 0.1.6 alongside 0.2.0. The executable grew from 13.29 to 14.75 MiB and the warm footprint rose from 3.76 to 3.81 MiB. Both versions used about 4.02 MiB with 100 open connections. Process energy per download differed by about 1%, too little to draw conclusions about battery life.

<details>
<summary>Benchmark method and reproduction steps</summary>

- The host ran macOS 27.3 on arm64. Seoto 0.2.0 was built locally with the `compact` profile. Seoto 0.1.6, clash-rs and meow-rs came from their macOS arm64 releases. We used the stable mihomo binary bundled with Clash Verge Rev (`with_gvisor`). File sizes refer to unpacked executables.
- Both Seoto versions ran in the same group as mihomo. The second group paired clash-rs with meow-rs. We varied the order across rounds and started each process with a temporary configuration. If the OS ran out of local ports, we repeated that round once ports were available.
- We sampled macOS `phys_footprint` after warm-up and five idle seconds. After the transfer tests, we measured again with 50 HTTP CONNECT and 50 SOCKS5 connections held open.
- Each round opened 120 tunnels per protocol. Latency included the local connection, proxy handshake and one 4-byte request and reply. Each throughput test downloaded 128 MiB over one tunnel and checked the received data. CPU time combines user and system time. Process energy is the change in macOS `ri_energy_nj`, excluding the traffic generator and the rest of the system.
- After warm-up, all processes idled for two seconds before the shared measurement window. We divided the change in `ri_interrupt_wkups` from `proc_pid_rusage` by elapsed time. The benchmark did not poll the controllers during this window.

[Build Seoto](#build-from-source), then run the [loopback benchmark](scripts/bench.py) from the repository root. Supply paths to clash-rs and meow-rs after `--all-cores`. Omit `--previous` to compare only the four cores in the table. The default mihomo path points to a standard Clash Verge Rev installation. Use `--mihomo` to override it.

```fish
python3 scripts/bench.py --seoto target/compact/seoto --previous ./seoto-0.1.6 --all-cores ./clash-rs ./meow --rounds 4 --idle 5 --wake-window 60
```

</details>

### Features

| Feature | Seoto | mihomo | clash-rs | meow-rs |
| --- | --- | --- | --- | --- |
| Language | Rust | Go | Rust | Rust |
| Clash YAML | Yes | Yes | Yes | Yes |
| VLESS / REALITY | Yes | Yes | Yes | Yes |
| XTLS Vision | Yes | Yes | Yes | Yes |
| VLESS XHTTP / HTTP/2 | Yes | Yes | Streaming HTTP/2 POST only | Yes |
| VLESS XHTTP / HTTP/3 | Yes | Yes | No | Requires `xhttp-h3` |
| VLESS ECH | Yes | Yes | Unconfirmed | Yes |
| Hysteria2 | Yes | Yes | Yes | Yes |
| TUIC v5 | Yes | Yes | Yes | Yes |
| WireGuard outbound | Single peer | Yes | Yes | Yes |
| Fake-IP | Yes | Yes | Yes | Yes |
| macOS TUN | IPv4 / IPv6 | Yes | Yes | Yes |
| Windows TUN | IPv4 / IPv6 via Wintun | Yes | Yes | Yes |
| Linux TUN | IPv4 / IPv6 | Yes | Yes | Yes |
| Windows controller named pipe | Yes | Yes | Yes | Yes |
| mihomo compatibility | `--mihomo-compat` or executable name | Native | `--compatibility` | `--mihomo-compat` with Unix controller support |
| Clash Verge Rev | Alpha installation and rollback on all three platforms | Bundled | The project recommends its compatibility branch | Accepts launch flags. Filename detection requires `mihomo-bundle` |

The feature table covers Seoto 0.2.1 and the three other versions listed in the performance table. Support depends on build options and configuration. We reviewed the features individually and did not test every combination.

- mihomo’s [XHTTP transport](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/transport/xhttp/client.go), [TUN stacks](https://wiki.metacubex.one/config/inbound/tun/) and [controller configuration](https://wiki.metacubex.one/config/general/).
- clash-rs [XHTTP options](https://docs.oxi-proxy.dev/clash/en/config/types/), [TUN](https://docs.oxi-proxy.dev/clash/en/config/tun/) and [GUI integration](https://docs.oxi-proxy.dev/clash/en/quick-start/gui/).
- meow-rs [TUN](https://github.com/meow-rs/meow-rs/blob/v0.34.2/docs/tun.md), [VLESS XHTTP over HTTP/3](https://github.com/meow-rs/meow-rs/pull/1316) and [mihomo launcher compatibility](https://github.com/meow-rs/meow-rs/pull/1317).

## Downloads

Choose the [release archive](https://github.com/KawaroX/Seoto/releases) for your OS and CPU. Each build runs standalone or as the Alpha core in Clash Verge Rev.

| Platform | Archive suffix | TUN device |
| --- | --- | --- |
| macOS on Apple silicon | `darwin-arm64.tar.gz` | utun |
| macOS on Intel | `darwin-amd64.tar.gz` | utun |
| Windows x64 | `windows-amd64.zip` | Wintun |
| Linux x86-64 | `linux-amd64.tar.gz` | TUN |
| Linux ARM64 | `linux-arm64.tar.gz` | TUN |

Linux builds target glibc 2.39 or newer and use Ubuntu 24.04. The Windows archive includes Wintun 0.14.1 x64. Keep the files together when extracting the archive.

On a Mac with Apple silicon, extract the archive and enter its directory.

```fish
tar -xzf seoto-v0.2.1-darwin-arm64.tar.gz
cd seoto-v0.2.1-darwin-arm64
```

## Run standalone

### Use an existing Clash Verge Rev profile

Seoto can load the configuration generated by Clash Verge Rev and run a separate local proxy. On Windows, use `seoto.exe`.

```fish
./seoto --verge --isolated 17890
```

This starts an HTTP and SOCKS5 proxy on `127.0.0.1:17890` with TUN, LAN access and the controller disabled. Your system proxy and the core in Clash Verge Rev stay unchanged. Press Ctrl-C to stop Seoto.

To try the proxy from a second terminal, send a request through it.

```fish
curl --proxy socks5h://127.0.0.1:17890 --max-time 15 -o /dev/null -w '%{http_code}\n' https://cp.cloudflare.com/generate_204
```

The endpoint normally returns `204`. Your rules, proxy availability and any existing system VPN or TUN can affect the route.

### Use your own Clash configuration

Save a local configuration as `config.yaml`. Place any rule files, `Country.mmdb`, `geosite.dat` and `geoip.dat` where the configuration expects them. Use `-d` to set the configuration and database directory. The `-f` flag takes a local path. For a subscription URL, first let your client generate the configuration.

```fish
./seoto -f config.yaml
```

On Windows, run the executable from the extracted folder.

```fish
./seoto.exe -f config.yaml
```

### Optional offline configuration check

The `-t` flag parses the profile without opening listeners or creating a network interface. Use `./seoto --verge -t` for the local Clash Verge Rev profile. To apply mihomo defaults, including its TUN settings, to a local file, run the following command.

```fish
./seoto --mihomo-compat -t -f config.yaml
```

The [example profile](example.yaml) contains only direct and reject rules. It uses port 17890 for HTTP and SOCKS5 and port 11053 for DNS. Supply your own proxies or subscription.

<a name="clash-verge-rev"></a>
<a name="在-verge-中快速切换"></a>

<details>
<summary><h2>Replace the mihomo Alpha core in Clash Verge Rev with Seoto</h2></summary>

Seoto 0.2.1 can install itself into the **Alpha** slot and restore the original core. It leaves stable mihomo in place. The built-in commands require no Python installation and use the same backups as the Python tools.

1. In Clash Verge Rev, select stable mihomo and quit the app. TUN connections may drop until you reopen it.
2. From the extracted Seoto folder, run **one** command below for your OS and the action you want. The examples use **service mode**. If you run without the service, omit `--service` for both installation and restoration.
3. Reopen Clash Verge Rev and select **Alpha**. The menu may still show “mihomo Alpha”. After restoration, that entry runs the original core again.

Both bundled cores must be present. The first install saves the original Alpha. Subsequent updates keep that backup. Service mode also updates the service’s approved copy through the official Clash Verge Rev installer. The OS may ask for administrator credentials. The commands do not change system security settings.

### macOS

Use your desktop account **without sudo**. Service mode expects `/Applications/Clash Verge.app`.

**Install Seoto**

```fish
./seoto verge install --service
```

**Restore the original Alpha core**

```fish
./seoto verge restore --service
```

The backup is in `~/Library/Application Support/Seoto/Verge/`. The installer reads the generated profile offline. In service mode, it also verifies the official helper’s signature. Apple has not notarized the macOS builds. If macOS blocks the download, keep stable mihomo selected and leave system protections enabled.

### Windows x64

Open an administrator terminal in the extracted folder. Service mode requires a `Program Files` installation of Clash Verge Rev and a valid signature on its service installer.

**Install Seoto**

```fish
./seoto.exe verge install --service
```

**Restore the original Alpha core**

```fish
./seoto.exe verge restore --service
```

Seoto places its versioned Wintun DLL in `Program Files\Seoto` in service mode or next to Alpha otherwise. Restoration removes only the copy Seoto created, provided it has not changed. The DLL bundled with Clash Verge Rev stays in place.

### Linux

These commands target system packages. Seoto looks for both cores in `/usr/bin`, `/usr/local/bin` and `/opt/clash-verge`. Service mode requires a root-owned installation directory and helper. With a read-only AppImage, use standalone mode.

**Install Seoto**

```fish
sudo ./seoto verge install --service
```

**Restore the original Alpha core**

```fish
sudo ./seoto verge restore --service
```

On Windows and Linux, the backup lives in `.seoto-verge` inside the core directory. If auto-detection fails, append `--dir` followed by the absolute path to the directory containing both cores.

### If installation stops

Seoto refuses to overwrite an unexpected replacement or a damaged backup. If service approval fails, Seoto attempts to restore the previous files. The service keeps a separate copy. Use stable mihomo while resolving a service error.

<details>
<summary>Python 3 fallback for existing installations</summary>

The original scripts are included in each archive. Use the same service mode as before. Select stable mihomo and quit Clash Verge Rev before running either command.

| Platform | Install Seoto | Restore Alpha |
| --- | --- | --- |
| macOS | `python3 verge_install.py install --service` | `python3 verge_install.py restore --service` |
| Windows x64 | `python.exe -I verge_desktop.py install --service` | `python.exe -I verge_desktop.py restore --service` |
| Linux | `sudo python3 -I verge_desktop.py install --service` | `sudo python3 -I verge_desktop.py restore --service` |

</details>

</details>

## Compatibility

| Area | Supported features |
| --- | --- |
| Inbound | HTTP forward proxy, CONNECT, SOCKS5 TCP and UDP, mixed ports, authentication and named listeners |
| Outbound | VLESS, Vision, REALITY, VLESS Encryption, WebSocket, H2, gRPC, XHTTP over HTTP/1.1, HTTP/2 and HTTP/3, ECH, Hysteria2, TUIC v5, AnyTLS, Shadowsocks, Trojan, VMess, HTTP, SOCKS5, WireGuard and SSH |
| Routing | select, url-test, fallback, load-balance, relay, proxy providers, rule providers and sub-rules |
| DNS | Fake-IP, upstream selection, nameserver-policy, fallback, DoH, DoT, DoQ and separate resolvers for direct connections and proxy hosts |
| Controller | Configuration and reloads, proxy selection, latency checks, rules, connection management, traffic, logs, memory, DNS queries and WebSockets |
| Desktop TUN | IPv4 and IPv6, TCP and UDP, DNS interception, Fake-IP, route management and live toggling on macOS, Windows and Linux |

### Migrating from mihomo

- **Compatibility mode.** Seoto implements a subset of the mihomo CLI and controller API. It enables compatibility mode when launched as `mihomo`, `verge-mihomo`, `verge-mihomo-alpha` or the corresponding `.exe` name. You can also pass `--mihomo-compat` or `--compatibility`. Outside isolated mode, these options honor the profile’s LAN and TUN settings.
- **Ebbline.** In Settings → Core → Add file, import the extracted Seoto executable and choose Use. Stock Ebbline lists it as a mihomo-compatible core with Seoto in the version. The configuration and local controller arguments enable compatibility automatically, regardless of the filename. On macOS, Ebbline passes utun on descriptor 100 and manages routes and system DNS. Seoto validates the device and follows uplink changes.
- **VLESS XHTTP.** HTTP/1.1, HTTP/2 and HTTP/3 are supported. In `stream-up` and `packet-up` modes, [`xhttp-opts.download-settings`](src/outbound/vless/download.rs) can specify a separate downstream server, path, TLS settings, ALPN and connection reuse policy. In `stream-one` mode both directions share one stream.
- **WireGuard and SSH.** [WireGuard](src/outbound/wireguard.rs) supports one peer, IPv4 and IPv6, TCP and UDP, `reserved` and remote DNS. Multi-peer `peers` and AmneziaWG are unsupported. [SSH](src/outbound/ssh.rs) supports TCP forwarding with a password or an inline private key. Pin the server’s public key with `host-key` or use the running account’s `known_hosts`. A service account may use a different file from your desktop account.
- **LAN and TUN.** In standalone mode, LAN access requires both the profile setting and `--allow-lan`. TUN requires the profile setting, `--tun` and OS permissions. Only one TUN should manage the default route at a time. Enable `auto-detect-interface` with `auto-route`. Linux requires `/dev/net/tun` and permission to manage networking.
- **Routing limits.** Seoto uses lwIP. Compatibility mode accepts `system`, `gvisor` and `mips` as stack names, logs a warning and uses lwIP when TUN starts. The `strict-route` setting adds no firewall rules. Deployments that require a specific stack or leak prevention need separate safeguards.
- **Local control.** The TCP controller requires a loopback address and a nonempty `secret`. Unix sockets use absolute paths. Windows supports `-ext-ctl-pipe` and the pipe access controls supplied by the Clash Verge Rev service. Seoto stores its state separately from mihomo in files prefixed with `.seoto-`.
- **API coverage.** In five tests that enabled or disabled rules, Seoto matched mihomo 1.19.36 on routing decisions, hit counts and response statuses. For the tested profile, `/configs` includes `tun.inet6-address` and the five previously differing defaults now match. Manage restarts and upgrades externally. The endpoints `/restart`, `/upgrade` and `/upgrade/ui` return 501.
- **Reporting issues.** Include the OS, architecture, version and a minimal example. Remove subscription URLs, passwords, UUIDs, server addresses and controller secrets before posting.

### Platform tests

The [v0.2.1 native builds](https://github.com/KawaroX/Seoto/actions/runs/53259729941) covered all five downloads. A [second run](https://github.com/KawaroX/Seoto/actions/runs/53261530826) used the same binaries with synthetic profiles. The tests covered the following operations.

- Install Seoto in a temporary Alpha slot with Python absent from the command search path, update it and restore the original. Check that stable mihomo stays unchanged and that the Python fallback can read and restore the same backup.
- Reject damaged packages and unexpected changes to Alpha. On Linux, simulate service approval and refusal during both installation and restoration.
- Connect through macOS and Linux Unix sockets or a Windows named pipe, then disable and re-enable TUN at runtime.
- Transfer TCP, UDP and DNS traffic over IPv4 and IPv6 through native TUN devices. Check data integrity and recover the original domain from a Fake-IP address.

The tests routed only designated test addresses through TUN. They covered core startup and controller integration. Full GUI workflows, real administrator prompts and long-running default-route operation were outside their scope.

## Memory and power use

Seoto shares read-only geolocation databases, reuses connections, defers allocation and skips TCP timer work when idle. These optimizations preserve cache capacity, keepalive deadlines and connection recovery. The default is two Tokio worker threads. Use `--workers 1` to compare a single worker under the same load. Protocols, active connections and OS versions affect memory use and wakeups.

## Build from source

The repository pins the Rust toolchain and dependencies in `Cargo.lock`. Install CMake, Clang, Perl and your platform’s toolchain. macOS uses the Xcode Command Line Tools. Windows also needs MSVC, LLVM and NASM. See the [build workflow](.github/workflows/build.yml) for platform-specific prerequisites.

```fish
cargo build --locked --profile compact
./target/compact/seoto --version
./target/compact/seoto -t -f example.yaml
```

### Tests

Run the Rust tests with Cargo. The optional Python 3 loopback tests use temporary ports and synthetic profiles to exercise TCP, UDP, proxy authentication, Fake-IP and routing.

```fish
cargo test --locked
python3 tests/integration/smoke.py --seoto target/compact/seoto
```

On macOS, run the installer and rollback tests in temporary directories.

```fish
python3 -m unittest discover -s tests/integration -p 'test_verge_*.py'
```

## License

Seoto’s original code is available under the [MIT License](LICENSE). Third-party components retain their own licenses.

### Third-party code

Seoto uses adapted protocol, DNS, proxy group and transport components from [meow-rs](https://github.com/meow-rs/meow-rs) 0.34.1. This repository implements the controller, inbound dispatch, rule assembly, forwarding and desktop route management.

Licenses and notices are available for [meow-rs](vendor/LICENSE), [lwIP](vendor/crates/meow-lwip/COPYING), [AnyTLS](vendor/crates/meow-anytls/LICENSE), [WireGuard](vendor/crates/meow-wireguard/LICENSE) and [shadowsocks](vendor/shadowsocks/LICENSE). Release archives include `THIRD_PARTY_NOTICES.txt`.
