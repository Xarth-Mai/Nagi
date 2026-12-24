<div align="center">

<img src="assets/nagi.svg" alt="" width="72" height="72">

# Nagi · 凪

*Quiet by design.*

为 OpenWrt 而生的轻量智能网络分流方案

**OpenWrt** · **ImmortalWrt** · **MPL-2.0**

</div>

![Nagi 概览，LuCI Footstrap 实际界面](assets/overview.png)

| | |
| --- | --- |
| **轻量运行** | 复用 `dnsmasq`、SmartDNS、`nftables` 和原生 LuCI，不引入额外数据面守护进程 |
| **智能分流** | 按四文件规则直连、代理或拦截，未匹配域名使用智能双路 DNS |
| **安静保护** | 默认开启广告与追踪域名拦截，屏蔽端口（默认 QUIC UDP 443）快速拒绝回退 |
| **故障隔离** | 代理故障不影响全局与直连 DNS，明确代理目标仍尝试转发、绝不直连泄露，未匹配流量平滑回退并在恢复后自动切回 |

## 流量路线图

### DNS 解析路径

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

### 代理节点故障时的行为

| 流量类别 | DNS 解析 | TCP / UDP 转发 |
| --- | --- | --- |
| 明确直连域名 / 自定义直连 | 仅查询国内 DoH | 打标直连，后续包走 `ct mark` / Flow Offloading |
| 大陆 IP（`@china4/6`） | 同上或智能双路直连 | 打标直连，不进入用户态 |
| 规则外网站（含 `HTTPS`/`TXT`） | 降级或熔断后回退国内 DoH | `proxy_lease` 撤销后回退直连，恢复即切回 |
| 明确代理域名 / 自定义代理 | 固定仅查询代理 DoH（不查国内） | `lan_lease` 保持生效，仍尝试 TPROXY 转发、宁断不漏 |

## 快速开始

1. 从 [最新正式版](https://github.com/Xarth-Mai/Nagi/releases/latest) 下载对应固件的 ZIP
2. 从固件软件源安装所选协议的核心：Shadowsocks 使用 `shadowsocks-rust-sslocal`，SOCKS5 使用 `hev-socks5-tproxy`
3. 解压 ZIP，把文件上传到路由器上的同一目录，校验并安装：

   ```sh
   sha256sum -c SHA256SUMS && apk add --allow-untrusted ./*.apk
   ```

4. 打开 LuCI 的「服务 → Nagi」，填入服务器和端口；需要认证时填写用户名、密码或密钥，最后启用 Nagi

## 端口策略

在「规则 → 端口策略」中分别选择 TCP、UDP 的代理与屏蔽端口：

| 策略 | 默认值 |
| --- | --- |
| TCP 代理 | 常用：22、80、443、465、587、993、995、8080、8443 |
| UDP 代理 | DNS：53 |
| TCP 屏蔽 | 无 |
| UDP 屏蔽 | QUIC：443 |

屏蔽优先于分流，未进入代理范围的端口直连；QUIC 预设仅匹配 UDP 目的端口 443，不识别协议；自定义支持单端口和闭区间（例如 `10000-20000`），空列表不匹配任何端口

策略仅适用于受管 LAN 到 WAN 的流量，遵循 IPv6 开关、设备绕过、保留地址、代理服务器地址和原有线路保护；发往路由器的 DNS 保持原有处理方式，外部 DNS 遵循端口策略；节点健康检查失败时，明确指定的代理规则与端口策略仍保持生效，健康租约过期（30s）或服务停止时随之失效；旧版本明确关闭 UDP 代理的配置会迁移到空的自定义 UDP 代理列表

## 支持的平台

| 固件 | 架构 | 出站 |
| --- | --- | --- |
| ImmortalWrt 25.12.2 | ramips / MT7621 | Shadowsocks、SOCKS5 |
| OpenWrt 25.12.6 | ramips / MT7621 | SOCKS5 |

双 WAN 路由器已验证 SOCKS5 的双栈 TCP 和 UDP 透明转发

## 架构与文档

`dnsmasq` 继续提供 DHCP 和本地解析，SmartDNS 负责上游与缓存，`nftables` 按规则把流量交给选定的出口，系统服务由 OpenWrt 的 `procd` 管理

签名规则通过固定的 [rules Release](https://github.com/Xarth-Mai/Nagi/releases/tag/rules) 每日自动构建与更新

技术设计文档见 `docs/`：[已实现 Spec](docs/implemented/) · [待验证 Spec](docs/proposed/fail-closed-proxy-and-low-latency-routing.md) · [已归档 Spec](docs/archived/static-healthless-routing.md)

[MPL-2.0](LICENSE)
