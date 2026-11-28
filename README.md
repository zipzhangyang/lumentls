# LumenTLS v2

**LumenTLS v2** 是一款基于 **TCP 443** 的下一代抗审查传输协议，融合了 **REALITY**、**AnyTLS** 与 **NaiveProxy** 的核心优势：

## 核心特性

1. **零证书 0-RTT 鉴权 + 无缝透明回落（抗主动探测）**
   * 服务端无需域名和证书，仅持有一对 `X25519` 公私钥；
   * 客户端使用 `uTLS` 模拟最新 **Chrome TLS 1.3** 指纹（兼容后量子混合密钥交换 `X25519MLKEM768`）；
   * 复用 `ClientHello.Random` 前 12 字节作为 `ChaCha20-Poly1305` Nonce，将加密后的 `[时间戳 + ShortID]` 写入 32 字节 `SessionID`；
   * 服务端维护 **SessionID 防重放滑动缓存** 与 **预建回落连接池**，任何非法探测或重放攻击均会收到零自定义响应，整条连接透明拼接转发至真实大厂目标站（如 `learn.microsoft.com:443`）。
2. **服务端指纹与加密证书长度对齐**
   * 服务端启动时自动探测目标 SNI 的真实 `ALPN` 与加密证书链字节长度，对内部临时凭证做等长对齐填充，消除握手长度侧信道。
3. **短生命周期连接池 + 前 8 轮动态抗 ToT 填充**
   * 客户端自动维护多条短生命周期外层 TLS 1.3 连接（按时长与流量平滑轮换），避免单条长连接宏观异常与 TCP 队头阻塞；
   * 单隧道内部支持 `StreamID` 多路复用，对每条新开内层流的前 **8 轮** 传输实施随机分片与动态 Padding，消除 `TLS-in-TLS` 特征；第 8 轮后切回零填充全速透传。
4. **中文一键脚本 + 卡片式 Windows 客户端**
   * 服务端支持安装后直接开启临时 HTTP 下载页获取 [LumenTLS.exe](LumenTLS.exe)；
   * [LumenTLS.exe](LumenTLS.exe) 支持多节点卡片管理、一键导入 `lumentls://` 分享链接、HTTP + SOCKS5 二合一本地监听（`127.0.0.1:10808`）以及自动设置/恢复 Windows 系统代理。

---

## 服务器一键安装（Linux）

支持 Ubuntu / Debian / CentOS / Alpine（`x86_64` 与 `arm64`），使用 `root` 执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/zipzhangyang/lumentls/main/install.sh)
```

运行后按中文数字菜单提示操作即可：
* `1`：安装 / 更新 LumenTLS 服务端（自动生成 X25519 密钥与 ShortID，输出 `lumentls://` 分享链接与 `LumenTLS.exe` 下载链接）
* `2`：修改配置（端口 / 目标 SNI / 密钥 / 下载端口）
* `3`：查看节点信息与导入链接
* `4`~`6`：启动、停止与查看日志
* `7`：彻底卸载

> **安全提示**：使用云服务器时请在控制台放行对应 **TCP 端口**（默认 `443`）；如开启了临时下载端口（默认 `8080`），下载完 `LumenTLS.exe` 后建议在菜单 `2` 中将其设为 `0` 关闭。

---

## License

MIT / GPLv3
