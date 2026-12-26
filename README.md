# fnSite 2.0 · 飞牛 fnOS 的 HTTPS 网关（Rust 版）

> 单端口按域名分流，证书全自动。纯 Rust 后端与数据面（`rustls` + `hyper`），**不内嵌 Caddy、无需 Docker**；fnOS 原生应用，常驻进程不以 root 运行。

> **自用说明**：这是楠哥的个人自用工具，**不上架任何应用商店**，也不对外发布 Release。
> 仓库里的 GitHub Actions 只做「单元测试 + 编译 x86 静态版 + 原版三脚本验收 + 用官方 `fnpack` 打一个未签名 `.fpk` artifact（保留 30 天）」，不创建 GitHub Release。
> 安装包未签名（`fnpack --nosign`）属于刻意接受的自用状态。

**状态：`2.0.0` 已在真实 fnOS NAS 上跑起来（正式替换包 `appname=fnsite`）。**
ACME DNS-01 已在 NAS 上用 Let's Encrypt staging + 真实 Cloudflare 凭据做过端到端验证（含裸域+泛域一张证书签发、SAN 完整、TXT 自动清零残留、失败保护不摘旧证书）。
CI 跑通原版未改一字的 `smoke.sh` / `stress-test.sh` / `lifecycle-test.sh`。

English: fnSite 2.0 is a pure-Rust native fnOS HTTPS gateway that terminates TLS with `rustls`, routes requests by exact SNI/Host to services on your NAS or LAN, and automates Let's Encrypt DNS-01 issuance — **wildcard and apex in a single certificate**, auto-renewed 30 days before expiry and hot-reloaded without dropping connections.

---

## 与原 Go 版（`fnsite`）的关系

本仓库是对原 Go 项目 [`cczhao12/fnsite`](https://github.com/cczhao12/fnsite) 后端核心能力的 **Rust 完整重写**，独立开发，不修改原仓库：

- **替代掉的部分**：Go 后端、内嵌 Caddy 内核 → 换成 Rust（`tokio` + `rustls` + `hyper`）自研 TLS 终止与反向代理；ACME 用 `instant-acme`，DNS-01 与权威 DNS 传播检查自研实现。
- **保持一致的部分**：功能边界与安全模型、配置文件 `state.json` 的 snake_case 字段结构（兼容读取原配置）、`secrets/master.key` 与 `secrets/cred/*.bin` 的凭据加密布局、前端 Vue3 管理界面（在 2.0 中做了视觉换新）以及原版三验收脚本。
- **证书存储、续期、热加载逻辑完全由 Rust 接管**，运行时不依赖外部 Caddy 二进制。

---

## 功能

| 模块 | 能做什么 |
|---|---|
| 证书 | DNS-01 自动签发（Cloudflare / 阿里云 / 腾讯云）：**一次订单一张证书包含裸域+全部泛域 SAN**，签发前落盘必过 SAN 全量核对（缺一报错不写文件）；到期前 30 天自动续期并热加载；支持导入 PEM（校验配对）、内置 ECDSA P-256 CA 自签并下载根证书；导出私钥需输入完整证书名二次确认并写审计事件 |
| 站点 | 域名 → NAS / 局域网 HTTP 上游；443 按 **SNI/Host 纯字符串精确匹配**分流，也支持每站点独立端口；证书自动匹配或指定绑定；HTTP→HTTPS（308）跳转；HSTS；请求体大小上限；客户端真实 IP 头（XFF / X-Real-IP / 不加）；WebSocket 透传；多上游 + 健康检查 + 加权/轮询/最少连接/IP 哈希；路径前缀分流；IP 白/黑名单；支持 `localhost` 等单级内部主机名 |
| 可观测 | 访问日志（筛选、列宽拖拽、长请求就地展开、二次确认清空）；证书签发与操作审计事件（含操作者与失败 CA 详情）；概览页待处理项（缺证书、临近到期、签发失败、core 异常）与 2.0 状态看板 |
| 安全 | DNS 凭据 AES-256-GCM 加密（AAD 绑定凭据 ID，主密钥 `master.key` 0600 与密文分离）；管理面生产只走飞牛统一网关 `app.sock` 并校验 `SO_PEERCRED` 对端凭据；非管理员经网关权限控制只读；每次配置修改前自动快照、滚动保留 10 份可一键回滚 |
| 进程 | 2 个进程（`run` 含管理面与监督 + `core` 数据面）；修改配置经 `core.sock` **热加载不重启进程**；core 异常退出退避重启；监督进程被 `kill -9` 时 core 在 2 秒内自退（无孤儿）；`run.lock` 单实例防多开 |
| 配网小工具 | `/api/v1/clientconfig` 一键生成 AdGuard Home DNS 重写与 mihomo（DIRECT + nameserver-policy）片段 |

**有意不做**（沿用原项目 M0 决策，理由充分不盲目扩功能）：DDNS（飞牛系统自带）、TCP/UDP 转发、NTRIP/RTK 直通、一键迁移向导。

---

## 界面（2.0 换新）

- 全新盾牌+分流主题应用图标，以及内嵌进二进制的前端 Logo。
- 顶部 `fnSite 2.0` 品牌栏与实时版本号（读取后端 `VERSION`，当前 `v2.0.0`）。
- **概览**：网关运行状态横幅、启用站点/有效证书/30 天到期/待处理项四宫格、待处理清单、证书有效期进度条与站点表。
- **站点**：带启停开关、证书匹配方式、HSTS/WS/IP 限制标签的状态卡片，保留测上游连通性、完整高级表单与内部主机名保护。
- **证书**：SAN 标签、有效期进度条、DNS-01 四阶段说明，以及完整的 DNS 凭据管理与测试。
- **响应式**：`≥768px` 桌面卡片/表格布局，`≤767px` 自动切单列卡片、底部导航栏、底部抽屉式弹窗（适配手机键盘与安全区），支持浅/深色模式。

---

## 在飞牛 NAS 上安装（正式替换包）

当前 CI 打出的安装包为正式包：`appname = fnsite`、`version = 2.0.0`、文件名 `fnsite_2.0.0_x86.fpk`、安装路径 `/vol1/@appcenter/fnsite`（以 fnOS `TRIM_APPDEST` 为准）、数据目录 `/vol1/@appdata/fnsite`。

1. **处理端口冲突**：如果 NAS 上还装着并行测试包 `fnsite-rs` 或其他占用 443 端口的网关应用，**先在应用中心停止并卸载它们**，再安装正式包（否则 443 绑定冲突起不来）。
2. **备份原数据**：覆盖升级 Go 版或升级旧版前，先备份 `/vol1/@appdata/fnsite`（包含 `state.json`、`secrets/`、`certs/`）。
3. 从本仓库 [Actions](https://github.com/cczhao12/fnsite-rs/actions) 最新成功的 `build` 运行里下载 artifact `fnsite-2.0.0-x86`，解压得到 `fnsite_2.0.0_x86.fpk`，在 fnOS 应用中心选择手动安装（自用未签名包按系统提示确认）。
4. 从飞牛桌面图标打开应用，按下面三步配置。

### 三步开始用

1. **DNS 凭据**：填 Cloudflare Token / 阿里云 AK / 腾讯云密钥，保存时程序会真实写入再删除一条测试 TXT——能读不代表能写，这一步专门验证写权限。
2. **证书**：填 `example.com` 与 `*.example.com`（一行一个），提交一次 DNS-01 签发，二者签进同一张证书。后端会写完全部 TXT、等权威 DNS 确认传播后才通知 CA 验证，成功后自动清理 TXT。
3. **站点**：填 `域名` + `HTTPS 端口 443` + 上游 `http://127.0.0.1:端口`（证书默认自动匹配）。保存即通过 `core.sock` 热加载生效，不会重启转发进程。

### 数据目录结构

```text
/vol1/@appdata/fnsite/
├─ state.json               # 唯一配置来源（snake_case JSON，与原 Go 结构兼容）
├─ snapshots/               # 修改前快照，滚动保留 10 份
├─ secrets/
│  ├─ master.key            # AES-256 主密钥（0600）
│  └─ cred/<id>.bin         # DNS 凭据密文（AES-256-GCM，AAD 绑定凭据 ID）
├─ certs/<cert_id>/         # fullchain.pem 与 privkey.pem
├─ core.sock                # admin 与 core 之间的热加载控制 socket
└─ logs/
   └─ last-config.json      # 当前下发给 core 的生效配置快照
```

管理面 Unix socket 位于应用安装目录 `${TRIM_APPDEST}/app.sock`，飞牛统一网关把 `/app/fnsite/` 转发到这里。

---

## API 速览（前缀 `/api/v1`）

| 资源 | 路由 |
|---|---|
| 状态与概览 | `GET /ping`、`GET /overview`、`GET /state`、`PUT /settings`（全量替换） |
| 站点 | `GET/POST /sites`、`PUT /sites/by-host/{host}`、`PUT/DELETE /sites/{id}`、`POST /sites/{id}/toggle`、`POST /sites/{id}/probe` |
| DNS 凭据 | `GET/POST /credentials`、`PUT/DELETE /credentials/{id}`（密钥参数放在 `fields` 对象里）、`POST /credentials/{id}/test` |
| 证书 | `GET/POST /certificates`、`POST /certificates/import`、`POST /certificates/selfsigned`、`POST /certificates/{id}/retry`、`DELETE /certificates/{id}`、`GET /certificates/{id}/export`、`GET /selfca.pem` |
| 快照与日志 | `GET /snapshots`、`POST /snapshots/{id}/restore`、`GET /logs/access`、`GET /logs/events`、`POST /logs/clear`（截断清空、保留文件句柄） |
| Agent 与配网 | `GET /agent`、`POST /agent/rotate`、`GET /clientconfig`（外部 Agent 端口默认关闭，默认端口 18790） |

> 说明：与 Go 原版保持一致，证书没有 `PUT /certificates/{id}` 修改域名的接口；如需换域名请重新申请。

---

## 技术栈与代码结构

- **后端 / 数据面**：Rust `edition 2021`（工具链锁定 `rust-toolchain.toml` `1.100.1`），`tokio` 异步运行时、`axum 0.8` 管理面、`hyper 1` + `rustls 0.23`（ring provider）反代与 TLS、`instant-acme 0.8.6` 做 ACME、`hickory-proto` 做权威 DNS 查询、`rcgen 0.13.2` + `x509-parser` 处理 CSR 与证书、`aes-gcm` 凭据加密、`include_dir` 内嵌前端产物。
- **前端**：`web/` 下的 Vue 3 + Vite 6 + TypeScript（无重型组件库，自绘卡片/开关/弹窗）。

```text
src/
├─ lib.rs       # 版本常量 VERSION
├─ main.rs      # CLI（run / admin / core / version / doctor）与目录解析（TRIM_PKGVAR）
├─ model.rs     # 数据模型（与 Go state.json 兼容）
├─ store.rs     # state.json、滚动 10 份快照、损坏条目 raw_shadow 保护
├─ secret.rs    # AES-256-GCM 主密钥与凭据加解密
├─ cert.rs      # 证书导入、内置 CA 自签、导出、SAN 核对
├─ m3.rs        # ACME DNS-01 编排、TXT 清理守卫、失败保护、凭据与 Agent API
├─ dns.rs       # Cloudflare/阿里云/腾讯云 DNS API、权威 NS 传播确认
├─ maint.rs     # 定时续期、1 小时失败冷却、启动 pending 任务恢复
├─ core.rs      # core 生效配置生成与 core.sock 热加载
├─ proxy.rs     # rustls SNI 证书池与 hyper 反向代理（替代 Caddy 的核心）
├─ process.rs   # core 子进程拉起、退避重启与生命周期守护
├─ admin.rs     # 管理面 axum 路由、app.sock 与 SO_PEERCRED 校验
└─ webui.rs     # include_dir! 内嵌 web/dist 静态资源
```

仓库内相关设计/验收留档：[`docs/M1-R-验收报告.md`](docs/M1-R-验收报告.md)、[`docs/M2-M4-设计与验收总报告.md`](docs/M2-M4-设计与验收总报告.md)。

---

## 从源码构建与本地验证

### 1. 构建前端（重要：dist 随源码提交）

`src/webui.rs` 在 Rust 编译期直接内嵌 `web/dist`，**CI 不跑 npm**，所以改动 `web/src/` 后必须先本地重建并提交 `web/dist`：

```bash
cd web
npm ci          # 已有 node_modules 可直接用，勿随便删
npm run check   # vue-tsc 类型检查
npm run build   # 产物输出到 web/dist（Vite base 为 './'，兼容 /app/fnsite/ 子路径）
cd ..
```

### 2. 单元测试

```bash
cargo test --lib --locked
```

### 3. 编译纯静态 Linux musl 二进制

Linux 下安装 `musl-tools` 后（Debian/Ubuntu）：

```bash
# CC 给 ring 等 C 依赖用；切勿设置 CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc，
# 否则可能链出依赖 /lib/ld-musl-x86_64.so.1 的动态 PIE。默认链接器产出自包含 static-pie。
export CC_x86_64_unknown_linux_musl=musl-gcc
cargo build --locked --release --target x86_64-unknown-linux-musl
file target/x86_64-unknown-linux-musl/release/fnsite   # 期望看到 static-pie linked
```

### 4. 原版三验收脚本（脚本未改一字）

```bash
mkdir -p build && cp target/x86_64-unknown-linux-musl/release/fnsite build/fnsite
# 注意：smoke 第一个参数才是端口基线，且内部固定占用 18787 / 18788，先确认没被占用
bash scripts/smoke.sh 18543
# 注意：stress 与 lifecycle 的第一个参数是【二进制绝对路径】，不是端口号！
bash scripts/stress-test.sh "$(pwd)/build/fnsite"
bash scripts/lifecycle-test.sh "$(pwd)/build/fnsite"
```

### 5. 打 fpk 安装包

仓库打包脚本依赖飞牛官方 `fnpack`（仓库 CI 固定用 `1.3.3`，从 `https://static2.fnnas.com/fnpack/fnpack-1.3.3-linux-amd64` 获取）：

```bash
# 正式替换包（默认 APP_NAME=fnsite），生成 dist/fnsite_2.0.0_x86.fpk（--nosign）
FNPACK=/path/to/fnpack APP_NAME=fnsite bash scripts/package-fpk.sh "$(pwd)/build/fnsite" 2.0.0

# 如需和正式版并存的隔离测试包（自动改 appname、网关前缀、data-share 目录），可传：
# APP_NAME=fnsite-rs FNPACK=/path/to/fnpack bash scripts/package-fpk.sh "$(pwd)/build/fnsite" 2.0.0
```

### GitHub Actions

`.github/workflows/build.yml` 在 push 到 `main` 或手动触发时自动执行：musl 单测 → `static-pie` release 编译 → 原版 `smoke/stress/lifecycle` 三脚本 → 下载官方 `fnpack` → 打正式包 `fnsite_2.0.0_x86.fpk` → 上传 artifact `fnsite-2.0.0-x86`（保留 30 天，不建 Release）。

---

## License 与致谢

- 本项目代码遵循 Apache License 2.0（见 [`LICENSE`](LICENSE)）。
- 设计与部分交互参考了原 fnSite / 上游 Site Station 的决策与踩坑履历；原项目附带的第三方声明见 [`NOTICE`](NOTICE)。本 Rust 版运行时**不再包含 Caddy 代码**。
