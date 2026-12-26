# fnSite Rust 重写 —— M1-R 验收报告

- 验收日期：2026-12-26
- 参照基线：Go 版 `cczhao12/fnsite`（只读参考 HEAD `99ddb6add4da0d4d5d254e512893385f5ba57638`）
- 权威代码仓库（本机独立新仓库，未配 remote、未 push）：`D:\agent\projects\fnsite-rs`
- M1-R 设计稿：`fnSite-Rust-M1-R设计稿.md`（用户已“全部同意”）

## 一、结论速览

| 项目 | 结果 |
|---|---|
| 单元测试（`cargo test --target x86_64-unknown-linux-musl`） | **19 / 19 通过** |
| 黑盒验收（`scripts/m1_verify.py` 直接跑 musl release 二进制） | **14 / 14 组全部 PASS，退出码 0** |
| 二进制形态 | `ELF 64-bit x86-64，static-pie linked，stripped`，无 `PT_INTERP`（纯 musl 静态） |
| 二进制大小 / SHA256 | **5,452,088 B**（约 5.2 MiB）/ `afacfd565cc837fe3f02035caa0924d514654c3414f74fc640ef3d1c6c3b05e6` |
| 本机产物位置 | `D:\agent\projects\fnsite-rs\dist\fnsite-linux-x86_64-musl`（SHA256 回传复核一致） |
| 原始黑盒日志 | `docs/m1-blackbox-result.txt` 与 `dist/m1-blackbox-result.txt` |
| 本机环境改动 | **未装 MinGW/WSL、未改系统工具链**；编译与测试全部在云主机 `/tmp/fnsite-rs-dev` 临时目录完成 |

## 二、完成了什么

1. **Rust 工程骨架与配置**：`Cargo.toml` / 固定 `Cargo.lock` / `rust-toolchain.toml`（Rust 1.100.1 + musl target + minimal profile）/ `.cargo/config.toml`（crates 源替换为 `rsproxy.cn` 稀疏镜像）。
2. **模型层（`model.rs`）**：`State/Settings/Credential/Certificate/Site/Upstream/TlsBinding/Route/Acl/RateLimit`、字段默认值与 `Normalize/Validate`、域名与单级泛域覆盖 `covers`（`*.example.com` 只匹配一层，不匹配裸域也不匹配多级子域）、`EnabledPorts`（含启用站点的 https `port` 与 `http_port`，去重升序）、`host:port` 与禁用站点冲突判定、`ValidateHostname` 与 `ValidateName` 分离（内置自签/导入允许 `localhost`，ACME 场景拒单标签）。
3. **存储与快照（`store.rs`）**：`state.json`（0600、目录 0700）原子写、`state.shadow` 影子哈希、变更前快照滚动保留 **10 份**且内容未变不重复写快照、去重裁剪、`Restore`（回滚也产生快照与审计）、`SaveQuiet`（失败回滚用，不再产生快照与影子文件）。外部手改 `state.json` 注入字段或类型损坏时：先回退最近可用快照，再由 `Slim` 窄结构提取被抹除站点的 `host` 写 **`state.discard`（warn）审计**。
4. **密钥与加密（`secret.rs`）**：`AES-256-GCM`（格式 `FNS1` + 12B nonce + ciphertext/tag），AAD 绑定上下文；密钥分离（`secrets/master.key` 0600、HKDF/SHA-256 派生用途子密钥、内置 CA 证书与私钥分别存 `secrets/cred/selfca-cert.bin` / `selfca-key.bin`，AAD 为 `blob:selfca-cert` / `blob:selfca-key`）。**已用 Go 版生成的 FNS1 测试向量做跨语言解密互操作单测通过**。
5. **证书（`cert.rs`）**：
   - 内置 CA：ECDSA P-256、CN=`fnSite 内置 CA`、O=`fnSite`、10 年、KU KeyCertSign/CrlSign/DigitalSignature；重启后复用已持久化 CA。
   - 自签叶子：825 天、NotBefore `now-1h`、完整链 `fullchain.pem` 尾证书字节与原始 CA PEM 完全一致；审计动作 **`certificate.selfsigned`**，响应 `{"id","not_after"}`。
   - 导入 PEM：支持 RSA PKCS#1 / PKCS#8、EC SEC1 / PKCS#8；校验证书解析、公钥与私钥匹配（比对 SPKI 公钥位串）、显式 `names` 的 SAN 覆盖（缺一即报错）；拒绝加密私钥（`ENCRYPTED PRIVATE KEY`）；审计 `certificate.import`。
   - 导出：必须 `confirm` **精确等于**证书 `name`（区分大小写）；返回 zip（`fullchain.pem`、`privkey.pem`、`README.txt`）、`Cache-Control: no-store`、安全文件名 `Content-Disposition`；审计 `certificate.export`；**非管理员导出按用户确认的收紧策略返回 403**。
   - 删除保护：被站点 `pinned` 引用的证书删除返回 **400**，并提示引用站点。
   - 落盘权限：证书目录与文件按约定权限写入，私钥 0600。
6. **管理面 API 子集与鉴权（`admin.rs`）**：
   - 生产挂载 `/app/<TRIM_APPNAME>/api/v1`；fnOS 模式要求 `TRIM_APPNAME/TRIM_APPDEST/TRIM_PKGVAR` 齐全，监听 `<TRIM_APPDEST>/app.sock`（0666）；无 `TRIM_APPDEST` 且未指定 `--addr` 且 `FNSITE_DEV!=1` 拒绝启动（防裸奔），`FNSITE_DEV=1` 默认 `127.0.0.1:8787`。
   - **SO_PEERCRED**：`app.sock` 对端 `uid != 0`（非 root）**直接关闭连接、不返回 HTTP 响应**。
   - **统一网关头**：必须 `X-Trim-Userid` 与 `X-Trim-Username` 非空，否则 403；`X-Trim-Isadmin == "true"` 才是管理员，非管理员非 GET/HEAD 一律 403（`"当前 fnOS 用户没有管理员权限，只能查看"`）。
   - 请求体 4 MiB 上限；`strict_json` 拒绝顶层未知字段（贴近 Go `DisallowUnknownFields`）；站点请求允许省略 `id/created_at` 等服务端生成字段。
   - 已实现：`ping/overview/state/providers/sites CRUD/by-host upsert/toggle/probe(http)/certificates list+selfsigned+import+retry(501 ACME)+delete+export/selfca.pem/snapshots list+restore/logs access+events+clear/settings PUT`。
   - `PUT /settings` **全量替换**语义；`OnFail = OnFail || Webhook != ""`；首次开启 `agent_api` 生成 `fns_` + 32 随机字节 base64url 的 token，加密存 `agent-token` blob，响应额外返回 `agent_token` 与 `warning`（token 不明文落盘、不明文存事件）。
   - `logs/clear`：`access/events/all`（默认 `access`），**只截断不删除文件**，清理后写入 `logs.clear` 审计事件，返回 `{ok,kind,files,bytes}`。
   - 静态 `providers` 返回 Cloudflare / 阿里云 / 腾讯云三家表单字段定义（`fields[].secret/required` 等），与 Go `provider.go` 对齐。
   - 变更统一走 `mutate`：互斥锁 → `Load` → 业务闭包 → `Save`（快照+原子写+discard 检测）→ `core.sock` 通知 `reload`；reload 失败时用 `SaveQuiet` 回滚并再次 reload。
7. **core 与双进程监督（`core.rs`、`process.rs`、`main.rs`）**：
   - `run`（admin + core 监督器）+ 1 个 `core` 子进程（`FNSITE_CHILD=1`）；`run.lock` 文件锁单实例，第二个实例打印 `已有实例在运行（run.lock 被占用），本次启动忽略` 并以 **退出码 0** 结束，不影响首个实例。
   - `core.sock`（0600，启动删旧、退出删除）一行 JSON 协议：`reload` / `status` / 未知命令与格式错误分别返回 `ok:false` 与中文错误说明；reload 成功后 `sites` 为**全部站点数**、`listen` 为 `EnabledPorts()`；配置热替换经 `ArcSwap` 原子生效并写 `logs/last-config.json`（0600），**core PID 不变**。
   - 监督策略：子进程异常退出按 `1→2→…→60s` 退避重启，稳定运行 >60s 重置退避，连续 3 次快速退出打建议；`SIGTERM` 停止 `run` 时先停 core（最多等 5s 再强杀）并清理 socket。
   - **孤儿防护**：core 监听 `PARENT_PID` 与进程退出 fd 机制，实测 **`kill -9 run` 后 core 在 1.40s 内自退**（要求 ≤2s 级守护、黑盒阈值 ≤8s 内早已完成）；手动复测 `SIGTERM run` 后 `run+core` 两个进程干净退出、无残留。

## 三、与 Go 版的行为对照（含本轮专门核对源码确认的“怪癖”）

| 场景 | Go 版行为 | Rust M1-R 行为 | 一致性 |
|---|---|---|---|
| 第二个 `run` 抢 `run.lock` | 打印“已有实例在运行”并返回退出码 0 | 同（输出到 stderr） | 一致 |
| 非 root 直连 `app.sock` | `SO_PEERCRED` uid≠0 直接 close，无 HTTP 响应 | 同（实测普通 uid 连接被拒） | 一致 |
| root 缺 `X-Trim-*` 头 / 非管理员写 | 403 / 403 | 403 / 403 | 一致 |
| 非管理员导出证书私钥 | Go handler 内未单独禁（因 GET 只读可导出） | **403（用户明确拍板的收紧项）** | 有意收紧（已确认） |
| `POST /sites` 传 `"APP1.example.com"` 响应 host | `handleSiteCreate` 返回未 Normalize 的局部 `site`（大写），落盘由 `Store.Save` 统一小写 | **复现同一细节**：响应 `"APP1.example.com"`，`GET /sites` 落盘值 `"app1.example.com"` | 一致（黑盒已验证） |
| `Site.Normalize` 的 host 归一化 | 仅 `ToLower(TrimSpace)`，**不去末尾点** | 本轮修正掉了多余的 `trim_end_matches('.')`，完全对齐 | 一致 |
| `NormalizeNames` 排序 | 稳定排序，仅把裸域排到泛域前，同组保持原输入顺序 | 本轮改为稳定 `sort_by_key(是否泛域)`，对齐 Go | 一致 |
| `store.Load` 反序列化 vs `readJSON` | `Load` 普通 `json.Unmarshal` 宽容忽略未知字段；`readJSON` `DisallowUnknownFields` | `Load` 忽略未知字段；API 顶层 `strict_json` 拒未知字段 | 主路径一致（嵌套见第五节） |
| 外部改坏 `state.json`（含注入站点） | 有快照时回退快照，Save 检测 external 改动并由 Slim 提取 host 记 `state.discard` | 同（若连一份快照都没有且类型损坏，Load 明确报错而非盲写） | 一致（有单测与黑盒） |
| 自签审计 action | `certificate.selfsigned` | `certificate.selfsigned` | 一致 |
| 日志清空 | 截断不删文件，清空后再写 `logs.clear` | 同（清空 events 后查询恰好剩 1 条 `logs.clear`） | 一致 |

## 四、M1 阶段已知边界（设计稿内明确不在 M1 做，非缺陷）

1. **数据面端口与转发未开**：`core` 在 M1 只构建 `EffectiveConfig` 并热替换（写 `logs/last-config.json`），不绑定用户站点的 443/HTTP 端口，不做 rustls 终止、反向代理、WebSocket、308 跳转、HSTS、ACL 与限流执行（M2）。
2. **ACME 与 DNS 凭据写入/测试返回 501**：`POST /certificates`、`/certificates/{id}/retry`、`POST/PUT/DELETE /credentials`、`/credentials/{id}/test` 统一 501（M3）。`/certificates/{id}/retry` 对非 ACME 证书返回相应业务提示。
3. **`probe` 对 `http://` 上游已用裸 TCP 发 GET 实测连通；对 `https://` 上游在 M1 返回“不支持探测 https”的说明**（完整 https 探测随 M2 接入 rustls）。
4. **Agent HTTP 监听未开**：M1 只完成开关状态、`fns_` token 生成/加密保存与脱敏展示，`agent` 对象 `running:false`（M3）。
5. **前端未内嵌**（M4）；无静态目录/fileserver（沿用现状已移除 fileserver 的决定）。
6. 内置 CA 自签若 `names` 传纯 IP 字符串，`rcgen` 会放入 IP SAN（Go 版放 DNS SAN）；普通域名与 `localhost` 完全一致。`probe`/`by-host dry_run` 返回的 `config` 为内部规划配置 JSON 字符串而非 Caddy JSON。
7. 请求严格字段校验目前覆盖 `Site` 顶层（`strict_json`），未对嵌套 `Upstream` 等对象递归拒未知字段——避免在 `model` 上加 `deny_unknown_fields` 导致宽容的 `Store.Load` 拒绝旧 `state.json`。如需与 `DisallowUnknownFields` 100% 递归对齐，可在后续为请求专用 DTO 加嵌套校验。

## 五、小修正与设计稿已批准取舍

- `run` 拉起 `core` 时显式传了 `core --data <dir>`（Go 只传 `core` 靠环境变量继承），防止用户自定义 `--data` 时 core 读错数据目录。
- 按 M1 设计稿批准：`mutate` 因 core `reload` 失败触发的回滚返回 HTTP 500；字段/业务校验失败返回 HTTP 400。

## 六、验证环境复现方式（云主机临时目录）

- 工具链：Rust `1.100.1`（target `x86_64-unknown-linux-musl`），根目录 `/tmp/fnsite-rs-dev/toolchain`；`musl-tools / musl-dev / musl` 三个 Ubuntu 官方 deb（USTC pool 下载、SHA256 经 packages.ubuntu.com 核对）提供 `musl-gcc`。
- crates 镜像：`.cargo/config.toml` 指向 `sparse+https://rsproxy.cn/index/`。
- 构建环境变量：`CC_x86_64_unknown_linux_musl=musl-gcc`、`CARGO_BUILD_JOBS=2`、`CARGO_TARGET_DIR=/tmp/fnsite-rs-dev/work/target`。
- 命令：
  - `cargo test --target x86_64-unknown-linux-musl`
  - `cargo build --release --target x86_64-unknown-linux-musl`
  - `python3 scripts/m1_verify.py <release二进制路径>`（脚本内用 `sudo -n` 以 root 身份带 `X-Trim-*` 头测 `app.sock`，用普通 uid 直连验证 SO_PEERCRED 拒绝）

## 七、下一步（M2-R 建议范围，先出设计稿等你确认再动手）

- rustls `ServerConfig` 动态 SNI 证书选择（复用 M1 `EffectiveConfig` 证书自动匹配/手动 pinned，热加载不重启 core 换证书）；
- hyper HTTP/1.1+HTTP/2 反向代理：多上游健康检查+加权轮询、路径前缀分流、请求体上限、真实 IP 头、WebSocket 透传、HTTP→HTTPS 308 与 HSTS、IP 白/黑名单；
- 真实 443/HTTP 端口绑定与权限模型（core 非 root 运行下的 bind 能力）、访问日志 `access.jsonl` 落盘与概览待处理项联动；
- 对照 Go 版跑 HTTPS 反代与故障切换验收脚本。
