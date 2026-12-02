<div align="center">

<img src="assets/nagi.svg" alt="" width="72" height="72">

# Nagi · 凪

*Quiet by design.*

为 OpenWrt 而生的轻量智能网络分流方案

**OpenWrt** · **ImmortalWrt** · **MPL-2.0**

</div>

<div align="center">
  <img src="assets/overview.png" alt="Nagi 概览，LuCI Footstrap 实际界面" width="92%">
</div>

| | |
| --- | --- |
| **轻量运行** | 复用 SmartDNS、nftables 和原生 LuCI。 |
| **智能分流** | 按规则直连或走代理，未匹配的域名使用智能 DNS。 |
| **安静保护** | 默认开启广告过滤和精选的第三方追踪保护。 |
| **自动恢复** | 出口故障时回到直连，恢复后自动切回。 |

## 快速开始

1. 从 [最新正式版](https://github.com/Xarth-Mai/Nagi/releases/latest) 下载对应固件的 ZIP。
2. 从固件软件源安装所选协议的核心。Shadowsocks 使用 `shadowsocks-rust-sslocal`，SOCKS5 使用 `hev-socks5-tproxy`。
3. 解压 ZIP，把文件上传到路由器上的同一目录，再校验并安装。

   ```sh
   sha256sum -c SHA256SUMS && apk add --allow-untrusted ./*.apk
   ```

4. 打开 LuCI 的「服务 → Nagi」，填入服务器和端口。需要认证时填写用户名、密码或密钥，最后启用 Nagi。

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
