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
| **轻量运行** | 复用 SmartDNS、nftables 和原生 LuCI。 |
| **智能分流** | 按规则直连或走代理，未匹配的域名使用智能 DNS。 |
| **安静保护** | 默认开启广告过滤和精选的第三方追踪保护。 |
| **故障保护** | 节点异常时明确代理目标仍尝试转发、绝不直连泄露，国内与未匹配流量平滑回退并在恢复后自动切回。 |

## 快速开始

1. 从 [最新正式版](https://github.com/Xarth-Mai/Nagi/releases/latest) 下载对应固件的 ZIP。
2. 从固件软件源安装所选协议的核心。Shadowsocks 使用 `shadowsocks-rust-sslocal`，SOCKS5 使用 `hev-socks5-tproxy`。
3. 解压 ZIP，把文件上传到路由器上的同一目录，再校验并安装。

   ```sh
   sha256sum -c SHA256SUMS && apk add --allow-untrusted ./*.apk
   ```

4. 打开 LuCI 的「服务 → Nagi」，填入服务器和端口。需要认证时填写用户名、密码或密钥，最后启用 Nagi。

## 端口策略

在「规则 → 端口策略」中分别选择 TCP、UDP 的代理与屏蔽端口：

| 策略 | 默认值 |
| --- | --- |
| TCP 代理 | 常用：22、80、443、465、587、993、995、8080、8443 |
| UDP 代理 | DNS：53 |
| TCP 屏蔽 | 无 |
| UDP 屏蔽 | QUIC：443 |

屏蔽优先于分流，未进入代理范围的端口直连。QUIC 预设仅匹配 UDP 目的端口 443，不识别协议。自定义支持单端口和闭区间（例如 `10000-20000`）；空列表不匹配任何端口。

策略仅适用于受管 LAN 到 WAN 的流量，遵循 IPv6 开关、设备绕过、保留地址、代理服务器地址和原有线路保护。发往路由器的 DNS 保持原有处理方式，外部 DNS 遵循端口策略。节点健康检查失败时，明确指定的代理规则与端口策略仍保持生效；健康租约过期或服务停止时随之失效。旧版本明确关闭 UDP 代理的配置会迁移到空的自定义 UDP 代理列表。

## 支持的平台

| 固件 | 架构 | 出站 |
| --- | --- | --- |
| ImmortalWrt 25.12.2 | ramips / MT7621 | Shadowsocks、SOCKS5 |
| OpenWrt 25.12.6 | ramips / MT7621 | SOCKS5 |

双 WAN 路由器已验证 SOCKS5 的双栈 TCP 和 UDP 透明转发

## 轻量架构

dnsmasq 继续提供 DHCP 和本地解析，SmartDNS 负责上游与缓存，nftables 按规则把流量交给选定的出口。系统服务由 OpenWrt 的 procd 管理。

签名规则通过固定的 [rules Release](https://github.com/Xarth-Mai/Nagi/releases/tag/rules) 更新

[MPL-2.0](LICENSE)
