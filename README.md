# 车机应用商店 · 第三方 APK 注入

在**自己的车机**上，通过笔记本开热点做网关，拦截应用商店的详情接口与 APK 下载，
把商店里的某个应用替换成你自己的 APK。

> **使用边界**：仅限本人拥有的设备与车辆，在自建热点网络内完成。
> 所用中间证书已被 Chrome / Firefox / Apple / Microsoft 于 2026-10 移除并吊销，
> 现代系统无法被此链欺骗；有效性只针对未更新信任库的旧车机。
> 请勿用于他人设备，仅供学习研究，24小时内删除。

---

## 图形界面（推荐）

零额外依赖（只用 Python 标准库 tkinter）：

```powershell
python gui.py          # 或直接双击 run_gui.bat
```

界面把原来的命令行流程整合到一个窗口：

| 区域 | 能做什么 |
|---|---|
| ① 目标 APK | 文件选择器选 APK，自动换算 KB/MB，一键写回 `store_rules.json` 的 `apk_path` / `apk_size` / 全部 `serve[].file` |
| ② 商店展示信息 | 应用名 / 包名 / `appActualSize` / `appDisplaySize` 同步改写并保存 |
| ③ 代理与网络 | 网关 IP、监听端口、回源 DNS 可改；「启动/停止代理」按钮带运行计时与状态灯；「运行自检」代跑 `selftest.py` |
| ④ 环境准备 | 环境体检 / 一键配置（hosts + 防火墙，自动弹 UAC）/ 还原 hosts / 重签证书 |
| 右侧日志 | 实时彩色日志（ERROR 红 / WARN 黄 / serve 蓝 / patch 绿），支持清空、复制、另存 |

操作步骤：先点「环境体检 / 一键配置」→ 选 APK 并保存规则 → Windows 开移动热点、车机连上 → 点「启动代理」→ 车机清除商店数据后进详情页安装。

命令行方式（`python proxy_server.py`）完全保留，GUI 只是外壳，不改动代理逻辑。

---

## TLS 明文抓包

`tools/` 下两个工具，都用项目自带的 `pki/chain.pem` + `pki/leaf.key.pem`：

| 工具 | 场景 | 命令 |
|---|---|---|
| `tools/capture_proxy.py` | 主动解密：把车机流量拐到本机代理，直接落盘明文 HTTP（serve/patch/透传全记录） | `python3 tools/capture_proxy.py --out capture` |
| `tools/pcap_decrypt.py` | 离线解密：抓好的 pcap 用 RSA 叶子私钥还原会话密钥（仅 RSA 密钥交换套件） | `python3 tools/pcap_decrypt.py --pcap x.pcap --out decrypted` |

主动抓包会输出 `capture.jsonl`、每个事务的 `*.req.bin` / `*.rsp.bin`；离线解密会输出 `sslkey.log`（可直接拖进 Wireshark）、双向明文和 `report.json`。ECDHE 套件没有前向保密以外的解密入口，走主动代理那一路。

抓包工具也有独立 GUI，不依赖主控制台：

```bash
python3 tools/capture_gui.py
# Windows: 双击 run_capture_gui.bat，或打包后的 MG4-Capture-GUI.exe
```

界面按参考程序 WanNengDns.exe 的控件清单逐项复刻（标题栏、分组框、字段名、默认值、状态栏口径都对齐）：

- **顶部**：标题 `万能 DNS + 万能代理` + 副标题 + 三个状态灯（抓包 / 解密 / 代理）
- **配置区两组**：
  - `DNS 服务器` —— 监听地址 `0.0.0.0`、端口 `53`、目标 IPv4 `192.168.137.1`、目标 IPv6（留空 = AAAA 返回 NODATA）、TTL `60`、输出目录，☑ 同时监听 TCP、☑ 写入日志文件
  - `代理 / 证书` —— 代理监听、代理端口 `80,443`、证书模式（自动签发（推荐）/ 指定证书 / 16 张弱证书链 / 不解密（纯隧道））、上游 DNS `223.5.5.5,114.114.114.114`、证书文件、私钥文件、弱证书链下拉 + 生成弱证书、SAN 域名，☑ 允许弱 TLS 1.0/1.1（证书降级）、☐ 强制 TLS1.2、捕获 `64` KB/条，并实时显示客户端代理地址
- **操作行**：▶ 启动 DNS / 代理、根证书、导出会话、导出域名 | ▶ 抓包、规则…、打开输出 | pcap…、解密 pcap
- **主体**：左侧会话列表四个标签页（抓包会话 / 解密流水 / DNS 查询 / 域名统计），右侧详情三个标签页（请求 / 响应 / 返回内容 / DNS 统计明细），下方深色日志区
- **状态栏**：`查询 N | 唯一域名 N | 会话 N | TLS 流 N | 解密 N`，右侧刷新 / 复制日志 / 关于，`作者 90apt.com · 版本 1.0.0`

GUI 只是外壳，底层仍是 `capture_proxy.py`、`pcap_decrypt.py`、`universal.py`、`certs/sign_leaf.py`。

第三组配置区补齐了参考版全部能力：DNS 万能解析、代理监听与端口（界面实时显示客户端代理地址）、证书模式 `auto` / `fixed` / `none` / `weak16`、16 张弱中间证书选择、指定证书与私钥、允许弱 TLS 1.0/1.1（证书降级）、强制 TLS1.2、链接替换规则、会话与域名 CSV 导出。选中 `weak16` 时先选证书链并填 SAN 域名，点「生成弱证书」会重签 `pki/chain.pem`，再把证书模式切到 `fixed` 重启代理。

GitHub Actions 的 `MG4-Capture-GUI-Single` 产物是**单文件 exe**：内置 `capture_proxy` / `pcap_decrypt` / `proxy_server` 模块和默认 `pki`、`store_rules.json`，首次启动会把这些资源释放到 exe 同目录，不依赖同目录的其他 exe。

---

## 万能 DNS / 代理（参考 WanNengDns.exe）

GUI 第 ⑤ 区集成了同类能力，命令行入口是 `tools/universal.py`：

```bash
python3 tools/universal.py --dns-port 53 --proxy-ports 80,443 \
    --target4 192.168.137.1 --cert-mode auto --out universal-out
```

| 能力 | 说明 |
|---|---|
| 万能 DNS | 任意域名（含不存在的）统一 A/AAAA 应答到指定 IP，UDP+TCP，查询流水与域名 CSV 导出 |
| 证书模式 | `auto` 自建根 CA 实时给每个域名签证书；`fixed` 用指定 cert+key；`none` 只做 TCP 隧道不解密 |
| 证书降级 | 勾选「允许弱 TLS 1.0/1.1」或「强制 TLS1.2」，关闭 OpenSSL SECLEVEL 限制以接住老车机 |
| 链接替换 | `replace-rules.txt` 写 `匹配模式 = 本地文件`，支持 `*`，改完即时生效 |
| 会话抓取 | `universal-out/proxy-sessions.jsonl` 记录请求/响应摘要，GUI 可导出可读 txt |

`auto` 模式先让目标设备安装 `universal-out/wannengdns-ca.crt`（同目录还有 `.pfx`，密码为空），之后 HTTPS 就能解密查看。`fixed` 模式填证书链与私钥文件，访问其它域名会报域名不匹配。

---

## Windows exe 打包（GitHub Actions）

`.github/workflows/build-exe.yml` 在 `windows-latest` 上用 PyInstaller 构建四个独立 exe，
连同规则、证书和 `setup.ps1` 压成便携包：

- **触发**：push 到 `main` / `master` / `gui-exe-build`，或在 Actions 页面手动 Run workflow；
  打 `v*` 标签会同时创建 Release
- **产物**：Actions 运行页的 Artifacts → `MG4-APK-Injector-Windows.zip`
- **包内容**：`MG4-GUI.exe`（双击启动控制台）、`proxy_server.exe`、`selftest.exe`、
  `sign_leaf.exe`、`store_rules.json`、`setup.ps1`、`pki/`、`certs/`
- **运行方式**：整个压缩包解压到任意目录，双击 `MG4-GUI.exe`。规则修改、日志、证书重签
  都写在 exe 所在目录，不依赖系统安装或注册表

> 冻结环境下四个脚本各自以 `sys.executable` 所在目录为根，GUI 会自动调用同目录的
> `proxy_server.exe` / `selftest.exe` / `sign_leaf.exe`，所以解压目录必须保持完整结构。

---

## 快速开始

```powershell
# 1. 依赖
python -m pip install cryptography brotli

# 2. 改 hosts + 开防火墙 (管理员 PowerShell)
.\setup.ps1 -All

# 3. 把你的 APK 放到 apk\ 目录, 按 docs\02 的第 4 节改 store_rules.json

# 4. 开 Windows 移动热点, 车机连上

# 5. 起代理 (保持窗口), 另开窗口自检
python proxy_server.py
python selftest.py          # 期望全部通过 / 0 失败 (需代理运行 + 上游可达 + APK 就位)
```

然后在车机上：**设置 → 应用管理 → 应用商店 → 清除数据**，
再进「最美天气」详情页 → 应该显示你填的名字和体积 → 点安装。

完整步骤见 **[docs/02-Windows10全新安装操作指南.md](docs/02-Windows10全新安装操作指南.md)**。

---

## 文档

| 文档 | 内容 |
|---|---|
| [docs/01-实现原理.md](docs/01-实现原理.md) | DNS 劫持 / TLS 冒充 / 内容替换 三层原理，证书链选择依据，所有踩过的坑 |
| [docs/02-Windows10全新安装操作指南.md](docs/02-Windows10全新安装操作指南.md) | 全新 Windows 10 从零到装完，含排查对照表 |

---

## 目录结构

```
car-apk-injector/
├── proxy_server.py        代理服务端 (443, 单 SSLContext 多 SAN)
├── selftest.py            端到端自检脚本 (53 项, 需代理/网络/APK 就位)
├── store_rules.json       规则: serve 2 条 + patch 1 条  ← 换 APK 改这里
├── setup.ps1              环境准备 (hosts / 防火墙 / 还原 / 体检)
├── pki/
│   ├── chain.pem          叶子 + 3 张中间件 (覆盖 3 个信任库)
│   └── leaf.key.pem       叶子私钥 (PKCS8)
├── certs/
│   ├── recover_keys.py    弱私钥还原 (d = 1..2^20, 雅可比 P-384)
│   ├── sign_leaf.py       叶子证书签发 (有效期从一年前起算两年)
│   ├── verify_jsse.py     JSSE 兼容性验证 (3/3)
│   ├── e2e_patch_test.py  patch 端到端验证
│   ├── JsseTlsClient.java JSSE 握手探针
│   ├── jsse_matrix_test.py 链组合矩阵
│   ├── keys/              还原出的 8 个中间证书私钥
│   ├── inter/             16 张中间证书副本
│   ├── fixtures/          车机真实响应固件 (chunked)
│   └── root_*.pem         4 张根证书
├── apk/                   放你要安装的 APK
└── docs/                  三份说明文档
```

---

## 工作原理一句话

```
车机 ──Wi-Fi──> 笔记本热点 192.168.137.1
                  ├─ hosts 劫持 + ICS DNS  → 商店域名解析到笔记本
                  ├─ 还原 eMudhra 弱私钥中间证书 → 签出车机信任的叶子证书
                  └─ 改写详情 JSON + 拦截下载路径直投你的 APK
```

---

## 换 APK 的三步

1. 把新 APK 放进 `apk/`
2. 改 `store_rules.json`：
   - `apk_path` 与**全部** `serve[].file` → 新 APK 路径（两条 serve 规则都要改）
   - `apk_size` → 新 APK 字节数
   - `patch[0].set` → 新应用名 / 包名 / `appActualSize`(字节//1024) / `appDisplaySize`(字节//1048576+"M")
3. 重启代理

体积换算：

```powershell
python -c "import os;s=os.path.getsize(r'apk\myapp.apk');print(s//1024, s//1048576)"
```

---

## 2026-11 更新：新下载域名

商店自 2026-11 起把 APK 下载切到新 CDN `prod-dp-public-es33-tos.z-onesoft.com`，旧 OSS 域名并存。
旧版本只劫持并签发了旧域名，会表现为**点安装直接显示「更新」、无法安装**
（日志：`SSLPeerUnverifiedException: Hostname ... not verified`）。本版已修复：

| 文件 | 改动 |
|---|---|
| `store_rules.json` | `serve` 增加新下载域名规则（`/ecology/` 前缀），与旧 OSS 并存 |
| `certs/sign_leaf.py` | `DOMAINS` 增加 `*.z-onesoft.com` 通配符，覆盖该域下任意子域 |
| `pki/chain.pem` / `leaf.key.pem` | 已重新签发，SAN 含通配符，到期 2027-11-10 |
| `setup.ps1` | `$Domains` 增加新下载域名（**Windows 特有**） |

> **部署时务必重跑 `.\setup.ps1 -All`（或 `-Hosts`）**，让 hosts 加入第三行。
> 否则车机直连真实 CDN、绕过代理，serve 规则根本不会被命中。这是与安卓版最大的差异：
> 安卓用 iptables REDIRECT 拦截全量 443，不依赖 DNS。

证书到期或商店再换下载域名时：

```powershell
python certs\sign_leaf.py     # 重签后自动写回 pki\, 重启代理即可
```

若新域名不在 `z-onesoft.com` 下，还需同步改三处：`certs\sign_leaf.py` 的 `DOMAINS`、
`setup.ps1` 的 `$Domains`、`store_rules.json` 的 `serve[].host`。

**已知限制**：全量 443 MITM 下，非商店域名会因证书 SAN 不匹配而握手失败。

---

## 排障速查

| 现象 | 看哪 |
|---|---|
| 车机报「网络异常」 | `selftest.py` 的 **响应完整性** 要 PASS |
| 商店一直转圈 | 代理窗口的 `[ERROR] 转发失败: The read operation timed out` |
| 详情页还是官方信息 | 代理窗口的 `[WARN] 响应不是 JSON` + `body前32字节=` |
| 详情页对但装到官方 app | 有没有 `[serve] 规则命中` 行 |
| 详情页改了但页面没变 | 车机 **清除商店数据** |
| TLS 握手失败 | `python certs\verify_jsse.py` 看哪个根不可用 |
| `SSLV3_ALERT_CERTIFICATE_UNKNOWN` | 设备不认下发的链：先跑 `cert_check`（见下节） |
| 抓包代理报端口占用 | 万能服务已占 80/443，抓包会话直接看 `universal-out/proxy-sessions.jsonl` |

### `certificate unknown` 三步处置

车机在握手时回 `sslv3 alert certificate unknown`，含义很明确：**它不认我们下发的证书链**，跟 DNS、端口、APK 都无关。按顺序做三件事：

```bash
# 1) 看链的结构、有几条可达路径、哪一级断了
python tools/cert_check.py --chain pki/chain.pem --key pki/leaf.key.pem

# 2) 重签：任意一张弱中间证书都会同时写两条交叉签名路径（AAA + emSign），叶子用 RSA 2048
python certs/sign_leaf.py

# 3) 重启万能服务，让 fixed 模式重新加载（日志里应看到「下发证书链 4 张」）
python tools/universal.py --cert-mode fixed --cert-file pki/chain.pem --key-file pki/leaf.key.pem
```

判定要点：

- **日志只显示「下发证书链 2 张」** → 链里只有 AAA 一条路径，没有 AAA 老根的设备必拒。重签即可补齐 4 张。
- **`cert_check` 里叶子是 EC** → 只能用 `ECDHE_ECDSA` 套件，老车机常直接失败。GUI 把「叶子密钥」改成 `RSA 2048` 再生成。
- **两条路径都在、仍是 `certificate unknown`** → 设备信任库里两条根都没有。改用「自动签发」，把 `universal-out/wannengdns-ca.crt` 装进设备信任库，这是唯一不依赖老根的做法。
- 想验证特定设备的信任库，先导出它的系统 CA 再本地模拟：

```bash
python tools/cert_check.py --ca device-ca-bundle.pem --sni prod-r-platform.z-onesoft.com
```

`cert_check` 输出里会直接给结论：几条路径、终点是哪张根、本地握手是成功还是「信任失败」，并区分信任问题和协议/套件问题。

更详细的排查见操作指南第 10 节。

**关于 `selftest.py`**：它是端到端自检，需「代理已在运行 + 笔记本能连上游 + `apk/2.apk` 已就位」
三个条件同时满足才会 53/53 全通过。若笔记本离线或未放 APK，网络类用例会 `TimeoutError`、
APK 锚点用例会 `FileNotFoundError`，且用例函数提前抛异常会让输出的**总项数少于 53**，属预期；
此时 chunked 解码、patch 字段改写、响应完整性等纯本地逻辑用例仍应全部 PASS。

---

## 还原

```powershell
.\setup.ps1 -Restore      # 还原 hosts
```

代理窗口 `Ctrl+C` 停止。
