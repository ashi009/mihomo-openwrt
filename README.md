# mihomo-openwrt

面向 OpenWrt 的单进程 Mihomo + Tailscale 原生路由服务，直接基于上游 `MetaCubeX/mihomo` 维护轻量补丁集并内置可靠性加权 `Smart` 策略组。采用内核 `system` TUN（无 gVisor / MIPStack、裁剪未用出站与独立入站监听器），通过两层 Jsonnet 库声明配置，由 procd 管理生命周期，Zashboard 提供运行界面；无需 ShellCrash 或独立 Tailscale / LuCI 应用。

## 架构与核心特性

- **持久 TUN 与隔离捕获（`sing-tun` + fw4）**：APK 创建持久的 `mihomo0` 接口并配置固定 `mihomo0` / `tailscale0` 防火墙区域（含 masquerade 与 MSS 调整）；捕获与 DNS 重定向仅作用于 LAN 入站（默认 `br-lan`）。服务停止或升级重启期间转发防护与既有规则仍在，DNS 记录按 TTL 自然过期；卸载包时清理包拥有的区域与 TUN。
- **规则驱动内核 DNS 分流（`dns-bypass-rules` + Capture-Wins）**：原生配置启用 `redir-host` 返回真实 IPv4，LAN 流量先匹配静态地址/UDP 端口例外与 `cn-ip`，命中直连域名的应答按 CNAME 链最短 TTL 写入 `@dns4_direct`（否则写入 `@dns4_capture`）实现内核直连绕过。共用 IP 遵循 **Capture-Wins** 语义（同一 IP 只要同时服务代理域名就保持捕获），并在动态切换 `Selector` 策略组时即时清空 Resolver 缓存与 `@dns4_direct`。
- **DNS 碰撞按需嗅探（`sniffer.sniff-dns-collision`）**：在 `force-dns-mapping: false` 下维护 4096 项反向缓存；仅当多个有效域名在 TTL 内共用同一真实 IP 时，才对配置的 TLS 端口（如 `443`、`8443`）读取 ClientHello SNI 并重写目标域名，零多余探测开销。
- **原生可靠性加权 `Smart` 组（[native/component/smart/](native/component/smart/)）**：
  - 双时间窗口（30m / 8h 半衰期）Beta 可靠性 + EWMA RTT/抖动评分，配合迟滞阈值防抖动与正则节点倍率权重（`cost-regex` / `cost-power`）。
  - 区分节点故障（拨号与首字节读取失败指数退避冷却 `30s`–`300s`，按序故障切换最多 3 个候选）与本地 WAN 抖动（15s 内多节点连败触发群组 Panic Guard）；提供有界 per-host 粘性（256 项 / 15 分钟）并在故障或劣化时自动失效。
  - 状态写入 `cache.db`（`smart_stats`）；首字节回调封装在首次读取完成后即放行底层 `syscall.Conn`，不破坏 `VLESS + XTLS-Vision` 与 `DIRECT` 的 Linux `splice(2)` 零拷贝；同时为 Zashboard 暴露 `/group/weights`、`/group/{name}/weights` 与 `POST /cache/smart/flush`。
- **内嵌 Tailscale 子网路由（[native/component/tailnet/](native/component/tailnet/)）**：启动时读取系统 hostname 与 `br-lan` 实际 IPv4 前缀推导捕获范围和广播路由，同一份配置可通用于多台路由器；接口不存在或无可用 IPv4 地址时启动失败且不扩大捕获范围（另提供无 Tailscale 的 `no_tailnet` 变体）。
- **低内存与闪存保护（[openwrt/mihomo.init](openwrt/mihomo.init)）**：二进制从 overlay 直接执行；`cache.db` 通过 `/tmp/mihomo-cache.db` 软链运行并在停服时原子持久化回 `/etc/mihomo/cache.db.persist`；默认注入 `GOMEMLIMIT=128MiB`、`GOGC=50`（可通过 `/etc/mihomo/service.env` 覆盖）；`reload` 先以 `mihomo -t` 校验配置再重启。

## 安装与迁移

[GitHub Releases](../../releases) 直接分发面向 APK 3（OpenWrt / ImmortalWrt）的 `aarch64_cortex-a53` 与 `mipsel_24kc` `.apk` 包，Release 页面附带 SHA-256 校验值；不提供 opkg/IPK。包定义与生命周期脚本位于 [APK 打包规则](openwrt/apk.bzl)、[打包脚本](openwrt/mkpkg.sh) 与 [APK hooks](openwrt/apk-hooks.sh)。

先将生成的配置放到 `/etc/mihomo/config.yaml`，再安装下载的 APK：

```sh
apk add --allow-untrusted /tmp/mihomo-native-*.apk
```

当前包未签名。安装会自动注册并启用 procd 服务；存在配置时自动启动。升级会保留原本的启停状态（运行中的重启，主动停止的保持停止），包本身不包含任何私有配置、订阅或身份状态，卸载也不会删除这些数据。

从旧服务迁移时，先停止 ShellCrash 与 Tailscale，将需要的规则、订阅和 UI 缓存迁至 `/etc/mihomo`，将原 Tailscale 状态目录移到配置指定的 `state-dir`，移除旧包后安装新 APK 即可沿用既有节点身份。

## 配置与登录

配置层由两层 Jsonnet 构成，消除了与上游 Go 结构体的手工漂移：

- **生成式 Schema 层（[config/lib/api/](config/lib/api/)）**：由工具从上游 `mihomo`、`sing-tun` 与 `native/component/tailnet` Go AST 直接生成，受 `*_schema_test` 新鲜度校验约束（变更 Go 配置字段后运行 `bazel run //config/lib/api:update`）。
- **声明式原型库（[config/lib/mihomo.libsonnet](config/lib/mihomo.libsonnet)）**：提供 `Config`、`NativeCapture`、`Tailnet`、`SmartGroup`、`UrlTestGroup`、`FallbackGroup`、`Subscription` 与 `manifestYaml` 等高层构造，私有配置导入后即可渲染并通过真实 `mihomo -t` 验证。

新路由器可在本机用 OAuth 换取一次性、非临时节点的 auth key。OAuth 客户端需具备 `auth_keys` 权限及对应 tags（参见 [Tailscale OAuth 文档](https://tailscale.com/docs/features/oauth-clients)）；OAuth secret 只留在部署机，文件路径相对于生成的 `provision.json` 或使用绝对路径：

```sh
jsonnet config/provision.jsonnet \
  --tla-str clientId=YOUR_CLIENT_ID \
  --tla-str clientSecretFile=/private/path/oauth.secret \
  --tla-code 'tags=["tag:router"]' > provision.json
python3 scripts/provision-tailnet.py provision.json secrets/tailnet.key
```

[scripts/provision-tailnet.py](scripts/provision-tailnet.py) 在本机运行版本锁定的官方 `get-authkey`（需 Go 与联网），仅写出 `0600` 权限的密钥文件，不覆盖已有文件也不打印密钥。将该文件单独传到路由器 `/etc/mihomo/secrets/tailnet.key`（目录 `0700`、文件 `0600`）并在 Jsonnet 中通过 `authKeyFile='secrets/tailnet.key'` 引用；首次登录并持久化状态后，先清空 Jsonnet 的 `authKeyFile` 并重新生成配置，再删除路由器上的临时 key 文件。

## 仓库结构与开发

```text
native/     一等核心模块（native 生命周期、Smart 策略组、Tailnet 后端）
patches/    按上游仓库分目录管理的 git format-patch 补丁序列
config/     Jsonnet Schema 生成器、api/*.libsonnet 与高层库 mihomo.libsonnet
openwrt/    procd init、fw4 防火墙规则与 APK 打包规则
platforms/  cross-compile 平台约束（含 mipsle_softfloat）
scripts/    上游追踪、OAuth 签发与构建状态脚本
tests/      特征裁剪与 Linux Docker 端到端集成测试
```

上游源码版本、修订号、补丁应用顺序以及编译/分析配置全部单一权威地声明在 [MODULE.bazel](MODULE.bazel) 与 [tags.bzl](tags.bzl) 中；每个补丁的设计意图与上游追踪保留在各自 `.patch` 文件头（所有补丁均通过 `git format-patch --no-numbered --no-signature` 生成，禁止手改 `.patch`）。

常用构建与测试命令（[BUILD.bazel](BUILD.bazel)）：

```sh
# 交叉编译内核二进制
bazel build //:mihomo_linux_arm64
bazel build //:mihomo_linux_mipsle
bazel build //:mihomo_linux_mipsle_notailnet

# 构建发行版 OpenWrt APK（需 Linux 主机 / CI）
bazel build --config=release //openwrt:mihomo_apk_arm64 //openwrt:mihomo_apk_mipsel

# 运行测试（含 Go nogo 静态分析、Schema diff 测试、-race smart_test 与裁剪检查）
bazel test //...

# 在开启竞态检测下运行关键上游补丁测试
bazel test --config=race \
  @com_github_metacubex_mihomo//dns:dns_test \
  @com_github_metacubex_mihomo//tunnel:tunnel_test \
  @com_tailscale//net/dnscache:dnscache_test
```

升级 [MODULE.bazel](MODULE.bazel) 中的上游版本时，配合 [deps.go](deps.go) 将 `github.com/metacubex/mihomo` 临时 `replace` 到 Bazel 拉取并打好补丁的目录执行 `go mod tidy` 以刷新 [go.mod](go.mod) 与 [go.sum](go.sum)。[上游更新 workflow](.github/workflows/upstream.yml) 仅按需手动触发，生成带 changelog 的草稿 PR；[Native CI](.github/workflows/native.yml) 在 Linux ARM64 上执行全量测试与 APK 验证，并在合入 `main` 时自动发布双架构 Release。
