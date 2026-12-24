<div align="center">

<img src="assets/nagi.svg" alt="Nagi" width="76" height="76">

# Nagi · 凪

*Quiet by design.*

**为 OpenWrt 而生的轻量智能透明分流控制面**

[![Latest Release](https://img.shields.io/github/v/release/Xarth-Mai/Nagi?style=flat-square&label=release)](https://github.com/Xarth-Mai/Nagi/releases/latest)
[![Build APK](https://img.shields.io/github/actions/workflow/status/Xarth-Mai/Nagi/apk.yml?branch=main&style=flat-square&label=build)](https://github.com/Xarth-Mai/Nagi/actions/workflows/apk.yml)
[![Rules](https://img.shields.io/github/actions/workflow/status/Xarth-Mai/Nagi/rules.yml?style=flat-square&label=rules)](https://github.com/Xarth-Mai/Nagi/releases/tag/rules)
![OpenWrt / ImmortalWrt 25.12](https://img.shields.io/badge/OpenWrt%20%7C%20ImmortalWrt-25.12-00b5e2?style=flat-square)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue?style=flat-square)](LICENSE)

[快速开始](#快速开始) · [流量路线图](#流量路线图) · [故障策略](#故障隔离与恢复) · [端口策略](#端口策略与设备绕过) · [规则体系](#规则体系与自动更新) · [开发构建](#从源码构建与验证) · [技术文档](#技术文档与许可)

</div>

<p align="center">
  <img src="assets/overview.png" alt="Nagi 概览，LuCI Footstrap 实际界面" width="900">
</p>

<p align="center"><sub>LuCI 概览界面（Footstrap 主题）</sub></p>

---

## 核心特性

| 维度 | 说明 |
| --- | --- |
| **原生轻量** | 复用 `dnsmasq`、SmartDNS、`nftables`、`procd` 和原生 LuCI JS，不引入额外数据包处理层或常驻守护进程 |
| **低延迟分流** | 按四文件规则精准直连、代理或拦截，未匹配域名走 25ms 对冲智能双路 DNS，直连流量通过 `ct mark` 交回 `fw4` 硬件加速 |
| **故障防泄露** | 代理故障不影响全局与直连 DNS；明确代理目标宁断不漏、始终尝试转发；规则外网站平滑回退并在恢复后自动切回 |
| **安静保护** | 默认启用广告与追踪域名拦截，屏蔽端口（默认 QUIC UDP 443）在转发阶段快速拒绝以秒级回退 TCP |
| **可验证更新** | 规则由 GitHub Actions 每日构建并经 `usign` 签名发布，路由器端校验后试用、失败自动回滚 |
| **安全默认** | 默认禁用，零凭据与查询历史日志，运行时密钥目录权限 `0700`，遇到不支持的防火墙或策略路由时安全拒绝接管 |

## 快速开始

### 1. 下载发行包

前往 [最新正式版](https://github.com/Xarth-Mai/Nagi/releases/latest) 下载与固件匹配的 ZIP 压缩包（`immortalwrt` 或 `openwrt`，`ramips/mt7621`）

### 2. 安装出站核心

从固件官方软件源安装所选协议对应的核心程序：

- **Shadowsocks**（ImmortalWrt）：`apk add shadowsocks-rust-sslocal`
- **SOCKS5**（ImmortalWrt / OpenWrt）：`apk add hev-socks5-tproxy`

### 3. 校验并安装 Nagi

解压 ZIP 并将其中的 `.apk` 与 `SHA256SUMS` 上传至路由器同一目录后执行：

```sh
sha256sum -c SHA256SUMS && apk add --allow-untrusted ./*.apk
```

### 4. 配置并启用

打开 LuCI 的 **「服务 → Nagi」**，选择协议并填写服务器地址与端口（如需认证，填写用户名、密码或 Base64 密钥），保存并启用 Nagi

<details>
<summary>常用运维命令与卸载</summary>

```sh
# 校验当前已启用的配置
/etc/init.d/nagi validate

# 手动检查并应用签名规则更新
/etc/init.d/nagi update

# 重启或停止服务（停止时会完整撤销 nftables 表与策略路由）
/etc/init.d/nagi restart
/etc/init.d/nagi stop

# 查看运行事件（仅含服务状态、健康变化与规则更新，不含查询历史）
ubus call nagi logs

# 卸载全部组件
/etc/init.d/nagi stop
apk del luci-i18n-nagi-zh-cn luci-app-nagi nagi nagi-rules
```

</details>

## 流量路线图

### DNS 解析路径

`dnsmasq` 保留 DHCP、本地域名与条件转发，仅将发往全局上游端口 53 的解析请求交给 SmartDNS；内部直连与代理监听端口均禁用重复缓存（`-no-cache`），缓存与 `serve-expired` 统一由前端 `:61984` 管理

```mermaid
flowchart LR
    Client["LAN 客户端"] --> Dnsmasq["dnsmasq :53（DHCP / 本地域名 / 条件转发）"]
    Dnsmasq -->|"dns_output · dns_lease 生效"| Front["SmartDNS :61984（缓存 / serve-expired）"]
    Front -->|"health.nagi.invalid"| Probe["本地返回 127.0.0.1"]
    Front -->|"block-list / 自定义拦截"| Block["直接拦截 (#)"]
    Front -->|"direct-list / 自定义直连 / 节点域名"| DirectDoH["国内 DoH :61986（写入 @domain_direct4/6）"]
    Front -->|"proxy-list / 自定义代理"| ForeignDoH["代理 DoH :61987（写入 @domain_proxy4/6，3600s）"]
    Front -->|"未匹配域名"| Selector["dns-select.uc :61985"]
    Selector -->|"A/AAAA 首选 + 25ms 对冲"| DirectDoH
    Selector -->|"非大陆 IP 或对冲（代理健康）"| ForeignDoH
    Selector -->|"代理故障/熔断（含 HTTPS/TXT 回退）"| DirectDoH
    ForeignDoH -->|"SOCKS5 · -proxy outbound"| Node["代理节点"]
```

### TCP / UDP 转发路径

所有规则仅作用于受管 LAN 到 WAN 的原始、非 DNAT TCP/UDP 流量；已确立的直连流在后续报文命中 `ct mark` 快速路径或直接卸载至 `fw4` 软件/硬件 Flow Offloading，不进入用户态

```mermaid
flowchart TD
    LAN["LAN -> WAN 流量"] --> Capture["prerouting capture（lan_lease 生效）"]
    Capture -->|"绕过设备 / 原生源策略 / 已有 fwmark"| FW4["fw4 原生直连（支持软件/硬件 Flow Offloading）"]
    Capture --> Entry["eligible_entry（ct mark 快速路径）"]
    Entry -->|"ct mark = 0x4e470001（直连）"| FW4
    Entry -->|"ct mark = 0x4e470002（代理）"| Divert["divert: TPROXY :61982（sslocal / hev-socks5-tproxy）"]
    Entry -->|"ct mark = 0x4e470003（屏蔽）"| Reject["block_forward（TCP RST / ICMP 拒绝）"]
    Entry -->|"首包且出接口为 @wan"| Eligible["eligible 规则判断"]
    Eligible -->|"保留地址 / 节点 IP / 禁用 IPv6"| FW4
    Eligible -->|"命中屏蔽端口（默认 UDP 443）"| Reject
    Eligible -->|"不在代理端口范围内"| FW4
    Eligible -->|"@direct4/6"| FW4
    Eligible -->|"@proxy4/6 / @domain_proxy4/6（故障也绝不直连）"| Divert
    Eligible -->|"@domain_direct4/6 / @china4/6"| FW4
    Eligible -->|"未匹配非大陆 IP"| Lease{"proxy_lease 生效?"}
    Lease -->|"是（代理健康）"| Divert
    Lease -->|"否（代理降级）"| FW4
    Divert --> Outbound["代理节点"]
```

## 故障隔离与恢复

Nagi 将健康租约拆分为 `dns_lease`（20s）、`lan_lease`（30s）与 `proxy_lease`（30s），在「防泄露」与「不断网」之间划出明确边界：

| 流量类别 | 代理节点正常 | 代理节点故障 / 抖动 |
| --- | --- | --- |
| **明确直连域名 / 自定义直连** | 仅查国内 DoH，打标直连 | 不受影响，仍走国内 DoH 与原生直连（支持 Flow Offloading） |
| **大陆 IP（`@china4/6`）** | 经直连或智能双路识别后打标直连 | 不受影响，全程内核态直连 |
| **规则外网站（含 `HTTPS`/`TXT`）** | 25ms 对冲智能双路 DNS，非大陆走代理 | 连续 3 次失败/10s 冷却或探测降级后回退国内 DoH 与直连，首次探测成功即恢复 |
| **明确代理域名 / 自定义代理** | 仅查代理 DoH，写入 `@domain_proxy4/6` 并转发 | **宁断不漏**：固定仅查代理 DoH，已缓存 IP（保留 3600s）仍经 `lan_lease` 尝试转发，绝不直连泄露 |

- `probe_dns` 仅通过本地回环探测 `health.nagi.invalid`，代理故障绝不会误判并拖垮全局 DNS
- SmartDNS 若静默卡死 ≥ 30s，健康守护会按 120s 冷却自动重启 `dns` 与 `dns_selector` 进程
- 若节点地址填写域名，Nagi 强制将其固定到国内 DoH 解析，避免自循环死锁
- 仅在 `table inet fw4` 缺失、健康守护自身失联超过 30s 或手动停止服务时，才会撤销 `lan_lease` 并交回原生直连

<details>
<summary>端口、标记与七态生命周期速查</summary>

| 资源 | 取值 | 用途 |
| --- | --- | --- |
| `:61982` | TCP / UDP（`::`） | 出站 TPROXY 透明监听 |
| `:61983` | TCP（`127.0.0.1`） | `sslocal` 本地 SOCKS5（供 DoH、探活与规则更新） |
| `:61984` | TCP / UDP（回环及 scoped IPv6） | SmartDNS 前端监听与统一缓存 |
| `:61985` | UDP（`127.0.0.1`） | `dns-select.uc` 智能双路选择器 |
| `:61986` / `:61987` | UDP（`127.0.0.1`） | SmartDNS 隔离直连组 / 代理组（`-no-cache`） |
| `fwmark` / `table` / `priority` | `0x4e470000/0xffff0000` / `61982` / `11982` | 策略路由防回环标记与路由表 |
| `ct mark` | `0x4e470001` / `0x4e470002` / `0x4e470003` | 直连 / 代理 / 屏蔽快速路径标记 |

服务生命周期状态（`ubus call nagi status`）：`disabled`（未启用）、`stopped`（已停止）、`waiting_network`（等待网络就绪，退避 3s / 10s / 30s）、`starting`（正在启动）、`healthy`（正常运行）、`degraded`（已降级）、`error`（初始化失败）

</details>

## 端口策略与设备绕过

在 LuCI **「规则 → 端口策略」** 中可独立配置 TCP / UDP 的代理与屏蔽范围：

| 策略 | 默认预设 | 可选预设 |
| --- | --- | --- |
| **TCP 代理** | `common`：22、80、443、465、587、993、995、8080、8443 | `common` / `all` / `custom` |
| **UDP 代理** | `dns`：53 | `dns` / `all` / `custom` |
| **TCP 屏蔽** | `none` | `none` / `custom` |
| **UDP 屏蔽** | `quic`：443 | `quic` / `none` / `custom` |

- **屏蔽优先**：从有效代理区间中扣除屏蔽区间，其余未进入代理范围的端口走直连
- **快速拒绝**：屏蔽端口在 `forward` 阶段返回 TCP RST 或 ICMP/ICMPv6 Port Unreachable，消除静默丢包导致的客户端回退等待
- **QUIC 预设说明**：仅匹配目的端口为 UDP 443 的流量，不做协议嗅探（DPI）
- **自定义语法**：支持单端口（如 `443`）与闭区间（如 `10000-20000`）；空列表不匹配任何端口；当有效 UDP 代理列表为空时，自动省略 UDP 透明监听
- **设备绕过**：支持在「局域网设备」中按 MAC、IPv4 或 IPv6 将指定设备设为直连，其发往路由器的 DNS 仍由 Nagi 处理
- **平滑迁移**：旧版本中明确关闭 UDP 代理的配置会自动迁移为空的自定义 UDP 代理列表

## 规则体系与自动更新

Nagi 使用 `format: 2` 四文件规则包，所有上游来源在 `rules/sources.json` 中按 SHA-256 固定，并在构建期完成 IDNA 归一化、SmartDNS ART 最长匹配冲突消解与冗余压缩：

| 文件 | 用途 | 上游来源 | 许可 |
| --- | --- | --- | --- |
| `china-ip.txt` | 大陆 IPv4 / IPv6 网段（合并前缀 ≥ 8） | [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) | MIT |
| `direct-list.txt` | 国内、私有、Apple CN 与游戏直连域名 | [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata) + `rules/overrides/direct.txt` | GPL-3.0-only |
| `proxy-list.txt` | 代理域名（冲突默认代理，除非列入直连例外） | [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata) + `rules/overrides/proxy.txt` | GPL-3.0-only / LGPL-2.1-only |
| `block-list.txt` | 广告与追踪拦截（校验不屏蔽连通性探测域名） | [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) + `rules/overrides/block.txt` | GPL-3.0-only |

- **每日自动发布**：GitHub Actions（`Check rules`）每日拉取上游更新、校验并经 `usign` 签名发布至固定 [rules Release](https://github.com/Xarth-Mai/Nagi/releases/tag/rules)
- **路由器端原子更新**：默认每日带随机抖动检查（优先经代理下载，失败回退直连 HTTPS）；通过签名、文件清单、大小预算与语法校验后原子写入新版本目录，运行中先执行 `NAGI_RULES_TRIAL` 试用，健康通过后再切换符号链接并清理旧版本，失败自动回滚

## 支持的平台与边界

| 固件 | 目标架构 | 已验证出站 |
| --- | --- | --- |
| ImmortalWrt 25.12.2 | `ramips / MT7621` | Shadowsocks、SOCKS5 |
| OpenWrt 25.12.6 | `ramips / MT7621` | SOCKS5 |

- 历史版本已在双 WAN 路由器上验证 SOCKS5 的双栈 TCP / UDP 透明转发；最新防泄露与低延迟改动（[fail-closed-proxy-and-low-latency-routing.md](docs/proposed/fail-closed-proxy-and-low-latency-routing.md)）尚待 QEMU 与实机复测
- 为避免破坏既有网络，当存在自定义非 ICMP WAN 防火墙规则、`include` 脚本、端口/标记冲突或不支持的源/接口策略路由时，Nagi 会安全停在 `error` 状态并保留原生直连（兼容系统自带 IPv6 `netifd` 回退规则与常规 IPv4 源策略路由）

## 架构与隐私边界

- **最小依赖**：不依赖 `dnsmasq-full`、`resolveip`、`jsonfilter` 或 `od`，由 `ucode`（`fs` / `socket` / `uloop` / `uci` / `ubus`）、`ash`、`usign`、`curl`、`smartdns` 与 `firewall4` 构成
- **隐私保护**：绝不记录密码、密钥或 DNS/访问历史；运行时配置文件与密钥隔离在权限 `0700` 的 `/var/run/nagi/`；向 LuCI 暴露的错误原因经白名单过滤，日志接口仅读取 `Health:`、`Rule update:` 与 `Service:` 三类事件
- **连接调优**：`sslocal` 启用 `fast_open`（加密套件）、`no_delay: true` 与 `keep_alive: 15`；`hev-socks5-tproxy` 启用 `tcp-fastopen: true` 与 `misc.connect-timeout: 5000`；SmartDNS 关闭全局 `speed-check-mode` 并使用 `response-mode fastest-response` 减少冷查询阻塞

## 从源码构建与验证

```sh
# 运行主机单元测试（生命周期、健康故障隔离、规则构建、迁移与升级钩子）
python3 -m unittest discover -s tests -v

# 基于固定来源哈希本地构建规则包
python3 scripts/build-rules.py build/rules

# 通过官方 SDK 构建四件套 APK（需预先安装 OpenWrt 构建依赖）
scripts/build-apk.sh immortalwrt
scripts/build-apk.sh openwrt
```

CI（`.github/workflows/apk.yml`）会在每次推送与 PR 时同步执行 `unittest`、`sh -n`、`node --check`、固定提交版 `ucode -c` 编译检查与双固件 APK 打包；`tests/integration/` 内包含需 OpenWrt rootfs/QEMU 环境运行的端到端测试（`qemu-router.sh`、`smart-dns.py`、`doh-socks.py`、`dns-hedge.py`、`tfo-config.py`）

## 技术文档与许可

| 目录 | 说明 |
| --- | --- |
| [`docs/implemented/`](docs/implemented/) | 现行有效规格：透明代理与策略路由、SmartDNS 故障隔离、生命周期与租约、端口策略与绕过、四文件签名规则、LuCI 与 APK 打包 |
| [`docs/proposed/`](docs/proposed/) | 已批准待 QEMU/实机复测：[防泄露回退、DNS 隔离与低延迟调优](docs/proposed/fail-closed-proxy-and-low-latency-routing.md) |
| [`docs/archived/`](docs/archived/) | 历史归档决策：[静态无健康检查设计](docs/archived/static-healthless-routing.md) |

本项目代码遵循 [MPL-2.0](LICENSE) 许可，第三方规则许可文本随仓库及 `nagi-rules` 包一并分发于 [`rules/LICENSES/`](rules/LICENSES/)
