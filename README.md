# mihomo-openwrt

面向 OpenWrt 的单进程 Mihomo Smart + Tailscale 原生路由服务。
使用内核 TUN，不引入 gVisor；通过 Jsonnet 生成配置，procd 管理生命周期，
Zashboard 提供运行界面。无需 ShellCrash 或独立 Tailscale/LuCI 应用。

## 安装

[GitHub Releases](../../releases) 直接分发 `aarch64_cortex-a53` 和 `mipsel_24kc`
`.apk` 包，Release 页面自带 SHA-256 校验值；不再单独生成校验清单或裸二进制压缩包。
APK 面向使用 APK 3 的 OpenWrt/ImmortalWrt；目前不提供 opkg/IPK 包。

先把生成的配置放到 `/etc/mihomo/config.yaml`，再安装下载的 APK：

```sh
apk add --allow-untrusted /tmp/mihomo-native-*.apk
```

当前包未签名。安装会注册、启用 procd 服务；存在配置时自动启动。
升级会重启原本运行的服务，保持主动停止的服务不启动。
包不包含私有配置、订阅或身份状态，卸载也不删除这些数据。
包定义和生命周期行为分别由 [APK 打包规则](openwrt/apk.bzl)、
[打包脚本](openwrt/mkpkg.sh) 和 [APK hooks](openwrt/apk-hooks.sh) 管理
（通过 `bazel build --config=release //openwrt:mihomo_apk_arm64 //openwrt:mihomo_apk_mipsel` 构建）。

从旧服务迁移时，先停止 ShellCrash 和 Tailscale，将需要的规则、订阅、UI 缓存
移到 `/etc/mihomo`，将原 Tailscale 状态目录移到配置指定的 `state-dir`。
移除旧服务后安装 APK；已有身份不需要重新登录。

## 配置与登录

[router.jsonnet](config/router.jsonnet) 将已有 Mihomo 配置与
[透明代理策略](config/capture.libsonnet)、[Tailscale 配置](config/tailnet.libsonnet)
组合。私有 Jsonnet 可以直接导入这些模块；端口例外、DNS 和路由参数均由它们生成。

默认只指定 LAN 接口 `br-lan`。核心读取系统 hostname，并从该接口的实际 IPv4
地址推导捕获范围和 Tailscale 广播路由；同一份 YAML 可用于不同路由器。
接口不存在或没有可用 IPv4 地址时启动失败，不会扩大捕获范围。
修改 hostname 或 LAN 地址后需重启服务，重新读取主机信息。

APK 创建持久的 `mihomo0` TUN，Mihomo 打开该设备收发包。停服期间，转发防护继续拦截按现有策略应接管的流量，DNS 分流记录按原 TTL 过期。

APK 安装固定的 `tailscale0`、`mihomo0` 防火墙区域和各自的 LAN 转发规则，保留 masquerade 和 MSS 调整。
捕获和 DNS 重定向只处理 LAN 入站。Tailnet 可以访问路由器服务及 LAN 主机；
直接转发限制到 LAN。卸载删除包拥有的区域。

原生配置使用 `redir-host` 返回真实 IPv4。LAN 流量先应用已有的地址和 UDP 端口例外，
`cn-ip` 命中即直连。DNS 应答命中 `tun.capture-policy.dns-bypass-domain-set`
指定的域名规则集（默认 `cn-domain`）时，该 IP 在内核直连，优先于 Mihomo 的策略组。
其余应答 IP 的 TCP/UDP 连接按任意目的端口进入 Mihomo，由现有规则选出口。

内核只记录实际应答的 IPv4，按 DNS TTL 到期；CNAME 取整条链的最短 TTL。
同一 IP 采用最近一次应答的分类。未观察到 DNS、记录过期或重建 TUN 后，
新连接先按 `ports` 捕获，下一次 DNS 应答会重新分类。
`router.jsonnet` 对只有 `cn-ip` 的旧配置沿用 fake-IP。

原生模板启用 `sniffer.sniff-dns-collision`。对已接管的 TCP 443，两个不同域名的
DNS 应答在同一真实 IP 上同时有效时，Mihomo 才读取 TLS ClientHello，用可见的
SNI 匹配规则并作为代理拨号目标。只剩一个有效域名时直接使用该域名。没有可用
SNI 时沿用 DNS 映射。反查缓存仍为 4096 项。手写配置要获得同样的行为，还需
关闭 `force-dns-mapping` 和 `parse-pure-ip`，TLS 设置 `override-destination: true`。

新路由器可在本机用 OAuth 换取一次性、非临时节点的 auth key。
OAuth 客户端需要 `auth_keys` 权限及相应的 tags，见
[Tailscale OAuth 文档](https://tailscale.com/docs/features/oauth-clients)。
OAuth secret 只保存在部署机；凭据文件路径相对于生成的 `provision.json`，也可用绝对路径。

```sh
jsonnet config/provision.jsonnet \
  --tla-str clientId=YOUR_CLIENT_ID \
  --tla-str clientSecretFile=/private/path/oauth.secret \
  --tla-code 'tags=["tag:router"]' > provision.json
python3 scripts/provision-tailnet.py provision.json secrets/tailnet.key
```

该脚本在本机运行版本锁定的官方 `get-authkey`，需要 Go 和网络访问。
它只写出权限为 0600 的节点 auth key，不覆盖已有文件，也不打印密钥。
将该文件单独传到路由器 `/etc/mihomo/secrets/tailnet.key`，保持目录 0700、文件 0600，
并通过 Jsonnet 的 `authKeyFile='secrets/tailnet.key'` 引用。
路由器自行生成并保存身份状态。首次登录后若要删除已使用的 key 文件，
先从 Jsonnet 清空 `authKeyFile` 并重新生成配置。

## 开发与更新

[PATCHES.md](PATCHES.md) 索引上游版本、独立补丁、Bazel 构建与 Linux 测试入口；
补丁的原因和来源保留在各自文件头。构建与打补丁流程由 [MODULE.bazel](MODULE.bazel) 与
[tags.bzl](tags.bzl) 声明，通过 `bazel build //:mihomo_linux_arm64` 构建，并由
`bazel test //tests:no_gvisor_test //tests/automation:all` 执行本地校验。升级 [MODULE.bazel](MODULE.bazel) 后，
配合 [deps.go](deps.go) 将 `github.com/metacubex/mihomo` 临时 `replace` 到 Bazel 拉取并打好补丁的目录执行 `go mod tidy` 即可刷新 [go.mod](go.mod) 与 [go.sum](go.sum)。
二进制从 overlay 直接执行，避免将完整核心解压并常驻 tmpfs。

[上游更新 workflow](.github/workflows/upstream.yml) 按需触发，生成含 changelog 的 PR，
不定时运行，也不自动合并。Native CI 验证 Linux 路由/DNS、APK 安装与升级生命周期，
并在合并 `main` 时直接发布包含两架构 `.apk` 的 GitHub Release。
