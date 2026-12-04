# SAST Link v2 PRD

## 1. 背景

### 1.1 定位

SAST Link 是南京邮电大学校大学生科学技术协会（SAST）的统一身份认证中心与人员信息管理系统。

### 1.2 目标

作为 SAST 基础设施的统一身份认证中心：

- 对内：提供密码 / GitHub / 飞书 多种登录方式，统一 SAST 内部应用的认证入口
- 对外：作为 OAuth 2.1 授权服务 + OIDC Provider，向第三方应用提供标准化认证

---

## 2. 功能需求

### 2.1 用户端

| 模块 | 功能 |
| ------ | ------ |
| 账号注册 | 使用 `@njupt.edu.cn` 或 `@sast.fun` 邮箱注册；注册流程两步（验证码 → 补充信息）；可选通过 OAuth 回调的 `registration_state` 同时绑定第三方账号 |
| 账号登录 | 邮箱密码登录；GitHub OAuth 登录；飞书 OAuth 登录（限 SAST 企业内用户） |
| 第三方绑定 | 已登录用户可绑定 GitHub / 飞书 / 第三方邮箱（最多 2 个）；绑定后可对应方式登录 |
| 账号管理 | 登出、改密（需旧密码）、重置密码（邮箱验证码）；修改个人资料；上传头像 |
| 个人卡片 | ~~生成公开个人主页链接（`https://link.sast.fun/card/{id}`），用于 homepage 友链展示~~ —— 已下线，待隐私重设计（见 §4.14） |

### 2.2 管理端

| 模块 | 功能 | 角色要求 |
| ------ | ------ | ---------- |
| 用户管理 | 用户列表（分页/筛选/搜索）、查看详情、编辑信息、创建账号（可直绑个人邮箱为登录身份）、软删除、恢复已注销用户 | admin / manager / lecturer（读，lecturer 无 phone 视角）；admin / manager（写；manager 不可写 admin 角色账号、不可授予 admin 角色，其余升降权含 manager/lecturer 均可） |
| OAuth 客户端管理 | 注册/查看/更新/停用 OAuth 客户端 | admin（manager 不接触技术信息） |
| 审计日志 | 分页查询，按用户/操作/时间/成功状态筛选 | admin |
| 限流与防刷 | 全局 + 按端点 + 按 IP 的多级限流中间件 | — |
| 头像内容审核 | 接入腾讯云 COS 内容审核（已实现，`STORAGE_AUDIT_ENABLED` 默认开启） | — |

---

## 3. 技术架构

### 3.1 技术栈

| 层 | 技术 | 细节 |
| --- | --- | ------ |
| 语言 | Go | 1.27.4 |
| Web 框架 | Gin | v1.12.0 |
| ORM | GORM | v1.31.1 |
| 数据库 | PostgreSQL | 16+（生产直连已有部署，开发用 Docker） |
| 缓存 | Redis | 8+ |
| 对象存储 | 腾讯云 COS | 头像上传 |
| 邮件 | SMTP | 验证码发送 |
| 密码哈希 | argon2id（单方案） | 默认 **m=19456 KiB / t=2**（OWASP 低内存底线）。16 字节随机盐，版本化哈希（`argon2id-v1$t$m$threads$salt$key`）；存量 `pbkdf2-sha512-v1` 哈希保留只读验证，登录成功时原地重哈希迁移到 argon2id。并发上限 `ARGON2_CONCURRENCY`（未设置时按 GOMAXPROCS，1c1g=1，内存硬上限）。派生排队可被 context 取消 |
| 认证授权 | OAuth 2.1 + EdDSA（Ed25519） | JWT（Access Token）含 `kid` 头，支持密钥轮换；通过 JWKS 端点分发公钥 |
| 集成测试 | testcontainers-go | — |

### 3.2 密钥管理

| 密钥类型 | 存储方式 | 轮换策略 |
|----------|----------|----------|
| JWT 签名密钥 (EdDSA) | 环境变量 / Secret Manager | 支持双密钥（`JWT_SECRET_KEY` + `JWT_SECRET_KEY_PREV`）；active 必须为 Ed25519 private PEM（PKCS8），新 Token 用 active key 签名；previous 可为 Ed25519 public/private PEM，仅用于验签，过渡期后废弃 |
| OAuth client_secret | DB 存储 SHA-256 hash（`sha256-v1$` 版本前缀，理由见 §4.10） | 可随时重置，不影响已签发 Token |

### 3.3 部署架构

- **容器化**：Docker 多阶段构建（golang:alpine → alpine），复用服务器上已有的 PostgreSQL 与 Redis 实例
- **高可用**：API 服务无状态（JWT 自包含），可水平扩展；auth-state 缓存仅是快速路径，命中即用、未命中或出错回退 `oauth_access_tokens.revoked_at` 的权威 DB 校验，缓存不一致不影响吊销正确性。PostgreSQL 是唯一必需依赖，Redis 故障时服务降级但仍可提供认证能力（见 §6.0）
- **定时任务**：API 进程内的 Go worker 按 ticker 清理过期数据，多实例通过 PostgreSQL advisory lock 协调（不用 pg_cron：生产库未装该扩展，且测试镜像无法加载）
- **Base URL**：`https://link.sast.fun/v2`

---

## 4. 功能详细设计

### 4.1 内部认证（SAST Link 内部）

SAST Link 内部使用 JWT EdDSA（Ed25519）签名 Access Token + opaque Refresh Token：

- **Access Token**：EdDSA（Ed25519）签名 JWT，有效期 1 小时，含 `jti`（撤销）、`sub`（user.id）、`role`、`state`、`token_version`、`scope`、`azp`（签发对象 client_id）等 claims。自包含，业务服务可离线验签
- **Refresh Token**：opaque 随机字符串，有效期 30 天，HMAC-SHA256 hash 后存 DB。采用 **rotation + family 链** 机制（见 4.6）
- **登录态校验**：每次请求校验 Access Token 签名 → 查 auth-state 缓存（命中即用；未命中或出错回退 DB）→ 单条 SQL join `oauth_access_tokens` 与 `user`，一次取回 `revoked_at`/`expires_at`/`state`/`role`/`token_version`，校验 token 未撤销未过期、账号非 is_deleted、`token_version` 与 claims 一致 → 校验 `azp` 为内置 first-party 客户端（见 §7.1「第三方 Token 隔离」）
- **角色鉴权**：角色判定读上述查询取回的 DB `role`，而非 Access Token 里的 `role` claim。claim 是签发时快照，降权后旧 token 仍带原角色；读 DB 使降权在下一个请求即生效，与 `token_version` 机制正交（后者依赖改 role 时同事务递增，见 §4.12）。`role` claim 仍参与非空校验，但不用于授权决策
- **登出**：撤销事务内将 Access Token 的 jti 写入 outbox 行，worker 失效对应 auth-state 缓存；Refresh Token family 链全部撤销（`revoked_at` = NOW）
- **改密**：`user.token_version` 自增，拦截所有旧 token

### 4.2 对外认证（OAuth 2.1 + OIDC Provider）

SAST Link 同时作为 OAuth 2.1 授权服务器和 OIDC Provider：

| 层面 | 标准 | 说明 |
| ------ | ------ | ------ |
| 授权框架 | OAuth 2.1 | PKCE-S256 强制（即使机密客户端），state 参数强制 |
| 身份层 | OpenID Connect | 当 scope 含 `openid` 时返回 ID Token（EdDSA JWT） |
| 客户端认证 | `none`（公开客户端）/ `client_secret_post`（机密客户端） | PKCE 与客户端认证是叠加的两层，不是二选一：PKCE 对所有客户端强制（见上一行），`client_secret` 在其之上再证明客户端身份。判断走哪条路径的唯一依据是 `client_secret` 是否存在。当前 `first_party` 注册不生成 secret（公开客户端），`third_party` 注册时获取 client_secret（SHA-256 存储，理由见 §4.10） |
| 端点 | authorize / token / revoke / userinfo / jwks / discovery | 详见 4.10 / 4.11 |

### 4.3 注册流程

**两步注册**：

1. `POST /auth/register/send-code` → 校验邮箱域名 → 生成 6 位数字验证码 → SMTP 发送 → 验证码写 Redis（key: `sastlink:verify:register:{email}`，TTL 5min）
2. `POST /auth/register/verify-code` → 校验验证码（匹配后删除；填错仅消耗一次尝试，验证码保留，最多 5 次后作废）→ 返回 Register-Ticket（`reg_` + 32 位 hex，Redis 5min，一次性）
3. `POST /auth/register` → 凭 Register-Ticket 获取已验证邮箱（先只读校验）→ 校验所有 user 字段已填且密码 ≥ 8 位 → 查邮箱/学号是否被占用 → 密码哈希（默认 argon2id m=19456KiB/t2）→ 创建 user + profile → 建号成功后才 DEL 消费 ticket → 签发 Token Pair

并发注册由 `user.login_email` 的 UNIQUE 约束串行化，不依赖 ticket 消费选主；因此 ticket 保留到建号成功为止，竞态失败者（40901/40902）可改字段后用同一 ticket 重试，无需重新发验证码。`user` 表有 `login_email` 与 `student_id` 两个 UNIQUE 约束，唯一冲突需按约束名区分后再映射错误码，否则学号冲突会被误报为「邮箱已被注册」

**可选 registration_state 绑定**：传入 `registration_state` + `oauth_state`（OAuth 标准 state 参数）时，注册成功后消费 `registration_state` + `oauth_state` → 验证双值匹配 → 自动创建 identities 记录。用于第三方 OAuth 首次登录的无绑定分支——用户先经 OAuth 回调拿到 `registration_state`，再走注册流程，注册后自动绑定

**约束**：

- 注册邮箱域名仅限 `@njupt.edu.cn` / `@sast.fun`
- PG 触发器 `auto_set_email_type` 自动根据域名设置 `email_type`
- 学号唯一（`student_id UNIQUE`），重复注册返回 40902

### 4.4 密码登录

```
POST /user/login
```

**流程**：

1. 校验邮箱格式 — `@njupt.edu.cn` / `@sast.fun` 查 `user.login_email`；第三方邮箱查 `identities(provider='other_mail').provider_id` 反查 user
2. 检查登录失败次数（Redis `sastlink:auth:login_failure:{email}`，15min 窗口 ≥ 10 次则锁定）
3. 查用户是否存在：不存在返回 40106（该邮箱尚未注册）；存在则执行密码哈希校验（默认 argon2id m=19456KiB/t2，按存储哈希参数分派）
4. 校验账号状态 — `is_deleted` 拒绝（40301）
5. 生成 Token Pair（family 即设备 ID），DB 写入 `oauth_refresh_tokens`、`oauth_access_tokens` 元数据，`audit_logs` 在同一事务内原子提交（audit 随 token pair 一起写入，不触发 compensate，也就不产生孤儿设备记录）
6. 设备登记（fail-open，Redis 不可用仅 WARN 不影响登录）：`ZADD devices:{uid}` + `HSET device:{id}`；该用户设备数超 5 时淘汰最旧设备并**撤销被淘汰设备的全部 token（RevokeFamily）+ 审计 `evict_device`**——设备记录读写失败不进入 compensate 路径

**token_version 机制**：`token_version` 存储在 `user` 表，改密/重置密码后递增。JWT Access Token 的 claims 中包含 `token_version`，登录态校验时与 DB 当前值比对，不一致即拒绝。此机制确保改密后所有旧 Token（无论是否在黑名单中）立即失效。

`token_version` 以 DB 为唯一权威，不单独走 Redis 缓存。登录态校验已实现 auth-state 缓存：整个 auth state（`revoked_at` + `expires_at` + `state` + `token_version` + `role`）按 token 缓存，短 TTL，命中时省掉 DB 查询；未命中或缓存出错时回退到 join `oauth_access_tokens` 与 `user` 的权威查询。登出、family 级联撤销、改密与账号注销四条路径在撤销事务内写 outbox 行，由 worker 批量失效对应缓存。

### 4.5 第三方 OAuth 登录

#### GitHub / 飞书 登录回调分支

```
GET /oauth/github/callback?code=...&state=...
GET /oauth/lark/callback?code=...&state=...
```

**已有绑定用户**：签发一次性 `login_code`（`lc_` + 32 位 hex，Redis，60s），302 重定向至前端 `?code=<login_code>`，前端调用 `POST /oauth/exchange-code` 换取 Token Pair

**无绑定用户**：

1. 生成 `registration_state`（Redis，15min，暂存 `provider` + `provider_id` + `identity_data` + `oauth_state`），其中 `oauth_state` 为原始 OAuth 回调的 CSRF `state` 参数
2. 302 重定向至注册补全页 `?registration_state=<registration_state>&oauth_state=<oauth_state>&provider=xxx&name=xxx&avatar=xxx`
3. 用户在注册补全页完成注册，`POST /auth/register` 时传入 `registration_state` + `oauth_state`（两者均从回调重定向的 URL 取）

   > `oauth_state` 由回调一并下发：发起登录的页面在跳转到 provider 时已被卸载，回调是一次全新的顶层导航，前端没有任何途径仍然持有那个 state（本服务不设 cookie）。这不削弱双重绑定：其目的是让单独泄露的 `registration_state`（被分享的 URL、日志、referrer）不可兑换，而能读到这次回调重定向的攻击者本就同时掌握两个值。
4. 服务端 GetDel 消费 `registration_state`，校验其内的 `oauth_state` 与传入的 `oauth_state` 匹配 → 注册成功 + 自动创建 identities 绑定

**安全约束 — 防账号接管**：

- 飞书登录仅限 SAST 企业内用户（校验 tenant_key），非 SAST 企业用户拒绝（40302）
- `registration_state` 仅能用于新建用户注册绑定，**不可**用于已存在用户的追加绑定——已存在用户的绑定必须走 `POST /user/identities/*` 接口（需登录态）
- `registration_state` 为 GetDel 一次性消费，与 Register-Ticket/Bind-Ticket 一致，防重放
- `registration_state` 与原始 OAuth `state` 参数 **双重绑定**：消费时校验 Redis 中暂存的 `oauth_state` 与请求传入值匹配，即使 `registration_state` 泄露，没有对应的 OAuth `state` 也无法滥用
- 回调 state 参数强制校验，防 CSRF

### 4.6 Token 管理

| Token 类型 | 格式 | 有效期 | 说明 |
| ------------ | ------ | -------- | ------ |
| Access Token | EdDSA（Ed25519）JWT | 1h | 自包含，含 jti/sub/role/state/token_version/scope/azp；kid 支持密钥轮换 |
| Refresh Token | opaque string | 30d | HMAC-SHA256 hash 存 DB（`oauth_refresh_tokens.token_hash`） |
| Register-Ticket | opaque string (`reg_` 前缀) | 5min | Redis 存储，一次性使用 |
| login_code | opaque string (`lc_` 前缀) | 60s | Redis 存储，一次性使用，OAuth 回调交换用 |
| registration_state | opaque string (`rs_` 前缀) | 15min | Redis 存储，GetDel 一次性消费。暂存 `{provider, provider_id, identity_data, oauth_state}`，消费时校验 OAuth state 匹配 |
| Bind-Ticket | opaque string (`be_` 前缀) | 5min | Redis 存储，一次性使用，待绑定邮箱地址内嵌 |
| Authorization Code | opaque string | 5min | DB 存储（`oauth_authorizations`），一次性使用 |

#### Refresh Token Rotation & 重放检测

```
Refresh Token Family 链：
family_id (UUID) ─── seq=0 (初始) ──rotated──► seq=1 ──rotated──► seq=2
```

- 合法用户刷新：旧 refresh_token 标记 revoked，签发新 token（family_id 不变，seq+1）
- 攻击者重放已 revoked 的 refresh_token：通过 family_id 检测到 seq 不连续 → **整条 family 链全部撤销**（级联撤销所有同 family_id 的 access_token + refresh_token），强制用户重新登录。轮换后 30s 内的并发刷新视为良性（`refreshGracePeriod`），不触发级联撤销；超出窗口的重放才撤销整条 family
- 过期处理：refresh_token 过期（`expires_at`）即失效，须重新登录，无宽限期

#### 登出

```
POST /auth/logout
Authorization: Bearer <access_token>
Body: {}（refresh_token 可选，忽略）
```

- 撤销的是**当前 access_token 所属的 refresh_token family**（会话家族从 access token 读取，不再要求 body 里的 refresh token 与之一致）
- 当前 access_token 的 jti 写入 outbox 行，worker 失效对应 auth-state 缓存
- 整条 refresh_token family 标记 revoked，同时清掉 httpOnly 会话 cookie（`sl_session`）
- 幂等：access token 恰好在校验与撤销之间失效时，清 cookie 并返回成功，不让用户卡在无法登出
- **权限面变化（自觉取舍）**：旧契约需要 access+refresh 双凭证才能登出；现在仅持 access token 即可撤销整个家族。一个被窃的 access token（XSS / sessionStorage / 日志泄露）在其 TTL 内可以持续踢掉受害者（登出 DoS）——这是换取「stale tab 登出不再假成功」「死会话幂等登出」的代价，access token TTL（1h）即为该能力的暴露窗口。若未来缩短 TTL 或引入 refresh 凭证校验的登出选项，此条目应同步修订

#### 浏览器会话 Cookie（sl_session）

新开标签页没有 sessionStorage 里的 token，无法自建会话。为此登录 / 注册 / 第三方登录兑换 / 刷新时通过 `Set-Cookie` 下发 httpOnly 会话 cookie，值即**轮换中的 refresh token**；新 tab 调 `POST /auth/refresh`（空 body `{}`）时由 cookie 充当 refresh 凭证，换取新 token pair 后写入 sessionStorage 并轮换 cookie。

| 属性 | 值 | 理由 |
| --- | --- | --- |
| Name | `sl_session`（`SESSION_COOKIE_NAME`） | — |
| Path | `/v2`（`SESSION_COOKIE_PATH`） | 外部 Caddy 代理以 `/v2` 前缀路由到本服务，cookie 只需到达 `/v2/*` |
| Secure | true（`SESSION_COOKIE_SECURE`） | 生产 HTTPS-only；纯 HTTP 本地开发置 false |
| HttpOnly | true | XSS 无法读 cookie（refresh token 不再暴露给脚本，比 sessionStorage 更安全） |
| SameSite | Lax | 跨站 POST 不携带 cookie（阻断 cookie-CSRF），同站导航正常 |
| Domain | 不设（host-only） | 子域不可读取 |
| Max-Age | = refresh token 剩余寿命 | cookie 与 token 生命周期同步，过期自动消失 |

- 登出 / 修改密码 / 重置密码时清 cookie（这些路径撤销了全部或该浏览器会话，cookie 不能引导回死会话）
- `POST /auth/refresh` 失败时的清 cookie 规则：仅当凭证**来自 cookie** 且错误码判定家族已死（40102 无效 token / 40301 账号注销）才清；body token 失败不清（可能误删更新的健康 cookie，且跨站 POST 不带 cookie 无法被利用来清 cookie）；并发刷新冲突（40108，见下）不清——同浏览器共享 cookie jar，赢家的 Set-Cookie 已更新 jar，客户端重读 cookie 重试一次即可拿到赢家 token；429/500 等瞬时失败永不清
- **40108（刷新请求冲突）**：cookie 里的 token 已被兄弟请求在 30s 宽限窗内轮换，家族保留。客户端应重读当前 cookie 后重试一次；拿旧 token 无限重试会在宽限窗后按真重放处理，撤销整个家族（连带赢家会话）。注意多浏览器容器（如隐身窗口）各自持有独立 cookie jar，跨容器并发仍按重放语义处理
- 与 per-IP 刷新限流的关系：cookie bootstrap 让每个新 tab 触发一次 `/auth/refresh`，校园 NAT 共享出口 IP，高峰注意 `RATE_LIMIT_REFRESH_RPM`（默认 300/min）的 429 尖峰；429 时 cookie 保留、客户端可稍后重试

### 4.7 密码管理

#### 修改密码（已知旧密码）

```
POST /auth/change-password
Authorization: Bearer <access_token>
Body: { "old_password", "new_password" }
```

- 验证旧密码正确
- 新密码 ≥ 8 位（NIST SP 800-63B 建议最小长度，不做强制复杂度，前端引导用户设置强密码）
- `user.token_version` 递增，级联撤销该用户所有 token family
- 当前 access_token 的 jti 写入 outbox 行，worker 失效对应 auth-state 缓存

#### 重置密码（忘记密码）

```
POST /auth/forgot-password/send-code  →  发送验证码到注册邮箱
POST /auth/reset-password             →  校验验证码 + 新密码
```

- `POST /auth/forgot-password/send-code`：邮箱未注册时返回 `40106`（该邮箱尚未注册），存在性检查位于限流之后；存在的账号进入有界内存队列异步发送验证码。响应只表示请求已入队，不保证邮件已经送达；队列满或进程重启时任务可能丢失，用户可在限流窗口后重试
- `POST /auth/reset-password`：校验验证码 + 新密码；账号不存在同样返回 40106
- 验证码正确后 `user.token_version` 递增，撤销所有 Token，设备记录清除
- 登录失败计数器清零

#### 登录锁定策略

- 同一邮箱 15min 内登录失败 ≥ 10 次 → 锁定
- 锁定自动过期（Redis key TTL 15min），超时后自动解锁
- 管理员可通过重置密码流程主动解锁

### 4.8 第三方账号绑定

#### 已登录用户绑定

| 绑定类型 | 端点 | 方式 | 约束 |
| ---------- | ------ | ------ | ------ |
| 飞书 | `POST /user/identities/lark?code=xxx&redirect_uri=xxx` | 飞书 OAuth 授权码 | 每用户 1 个飞书；每飞书账号 1 个用户；限 SAST 企业用户 |
| GitHub | `POST /user/identities/github?code=xxx&redirect_uri=xxx` | GitHub OAuth 授权码 | 每用户 1 个 GitHub；每 GitHub 账号 1 个用户 |
| 第三方邮箱 | `POST /user/identities/email` → `POST /user/identities/email/verify` | 两步：获取 Bind-Ticket → 验证码确认 | 每用户最多 2 个；`provider='other_mail'`；provider_id = 邮箱地址 |

绑定的授权码**不经过本服务的回调**：已登录用户在前端发起 provider 授权，provider 把 code 交给前端的绑定页，前端再带 `code` 与该绑定页地址调用上表的接口。`redirect_uri` 必须是签发该 code 时使用的回调地址——RFC 6749 §4.1.3 要求 token 交换重复它，省略时后端回退到登录回调，与绑定 code 不匹配会被 provider 以 `invalid_grant` 拒绝。

因此绑定回调与登录回调是两条不同地址，都要登记进 provider 应用。GitHub 只允许一条 callback URL 且要求路径位于注册路径之下，故两条须共享一个已注册父路径；配置细节见 `docs/runbooks/caddy-reverse-proxy.md`。

#### 解绑

```
DELETE /user/identities/:id
Body: { "password": "current_password" }
```

- 必须输入当前密码二次确认
- 主邮箱（`user.login_email`）不在 identities 中，不可通过此接口解绑
- 该约束由数据库保证：V005 在 `user` 与 `identities` 两侧各建一个 BEFORE 触发器，禁止同一地址同时作为主邮箱与 `other_mail` 绑定存在。两列的 UNIQUE 各自只覆盖本表，应用层预检查挡不住并发（两个未提交事务互相不可见），故触发器内先按地址取 `pg_advisory_xact_lock` 串行化。违反时抛 `unique_violation`，约束名为 `ck_user_login_email_not_identity` / `ck_identities_provider_id_not_login_email`

- 解绑限流：Redis `sastlink:ratelimit:user:{user_id}:unbind`，60s 窗口内最多 3 次，在密码校验**之前**检查（见 §6 键表）
- 不属于当前用户的绑定 ID 与不存在的 ID 均返回 40400，避免探测他人绑定记录
- 「唯一登录方式」判定：持有 `login_email` 的账号恒可解绑任意 identity；仅靠 identity 登录的账号在解绑最后一条时被拒（42200）

### 4.9 用户资料

#### 字段归属

| 表 | 字段 | 可修改途径 |
| ---- | ------ | ----------- |
| `user` | name, phone_number, qq_number, student_id, college, major | `PUT /user/profile`（本人） / `PUT /admin/users/:id`（admin / manager；manager 不可修改 admin 账号） |
| `user` | login_email, role, state, email_type | `PUT /admin/users/:id`（admin / manager；manager 不可修改 admin 账号或授予 admin） |
| `profile` | department | `PUT /user/profile`（本人） / `PUT /admin/users/:id`（admin / manager） / `PUT /admin/users` 批量（admin / manager，归置存量账号部门的通道，role 与 department 至少一项）；语义一致：传值设置、空串清空、缺省不改 |
| `profile` | nickname, intro, email, blog_url, github_url | `PUT /user/profile`（本人） |
| `profile` | avatar | `PUT /user/avatar`（multipart/form-data，≤1MB 且任一维 ≤4096，jpg/png/webp；前端压缩后上传） |

#### 部门值域与公开目录（V021）

`department_enum` 从迁移期的 software / media 两值扩到协会七部门（software 软件研发部 / media 多媒体部 / electronics 电子部 / office 办公室 / liaison 外联部 / publicity 科宣部 / competition 赛事部），`profile.department` 是所有角色均可自行修改的展示资料，不能单独作为部门归属证明或数据权限依据。下游（SAST People）的部门间数据权限必须依据独立核验的成员归属，不能信任这个自填字段。公开只读端点 `GET /departments` 返回全量 key + 中文展示名（与后端枚举同源，无需认证、不限流——七个组织公开名称非个人数据），集成方不再本地维护 key→label 映射，避免下次扩枚举时漂移。管理端归置存量账号部门走 `PUT /admin/users/:id`（单个）与 `PUT /admin/users`（批量，issue #99：下游按批次同步成员部门的通道）的 `department` 字段。

#### 迁移账号资料补全标志（V010）

旧库迁移账号的部分必填字段带着当前写入路径不会接受的值（空白，或 `name` 被填成了 `student_id`）。为引导这类用户补全，`user` 表新增只读生成列 `profile_needs_completion`（V010），并在登录 / 注册 / 第三方登录 / 资料接口的响应中附带：

- `profile_needs_completion: bool` —— 仍有必填字段为空，或 `name` 等于 `student_id`（比较忽略大小写，迁移数据中两种形式都有）
- `incomplete_fields: string[]` —— 待补全字段名（`name` / `phone_number` / `major`），恒为数组不为 `null`

**纯软提示**：不拒绝任何请求，不参与任何鉴权判断；重定向到补全页由前端自行决定。用户通过 `PUT /user/profile` 补齐字段后，生成列自动翻转为 `false`，无独立的「确认已补全」接口。

**判定边界**：`name` / `phone_number` / `qq_number` / `major` 四个可自助补的 NOT NULL 资料字段一视同仁，为空即触发提示——旧库无 `qq_number` 字段，迁移账号此列全空，老用户首次登录会被要求补全一次，这正是引导式补全的目的。不包含 `college`（`'其他'` 是合法枚举值，无法区分迁移默认与真实选择，且持有该默认值的行必同时存在其他空白字段，已被覆盖）；`student_id` / `login_email` / `password` 为标识或凭据，不在资料补全范畴。管理后台 `GET /admin/users?needs_completion=true|false` 可筛选并跟进。

#### 头像上传

- 上传至腾讯云 COS（`STORAGE_*` 配置；未配置时端点返回 `50002`），返回 URL 写入 `profile.avatar`
- 压缩由前端完成（canvas 缩放至 ≤512px，webp/jpeg 输出）；后端只判不救——超 1MB、非 jpg/png/webp、或任一维超 4096 直接拒绝，不做服务端重编码。这样服务端从不解码像素数据，内存平坦，COS 存储与流量都被 1MB 上限兜住
- COS 内容审核（不良信息识别）已接入：`STORAGE_AUDIT_ENABLED` 默认开启，fail-closed——审核服务不可用时返回 `50300` 拒绝上传，敏感内容删除对象并返回 `42203`；旧头像对象在写库成功后删除

### 4.10 OAuth 2.1 授权服务

#### 端点

| 端点 | 方法 | 说明 |
| ------ | ------ | ------ |
| `/oauth/authorize` | GET | 授权端点，**无认证**。强制参数：response_type=code / client_id / redirect_uri / scope / state / code_challenge / code_challenge_method；可选：nonce（OIDC） |
| `/oauth/authorize/consent` | POST | 授权确认端点，Bearer 认证。SAST Link 自有端点，使用标准信封 |
| `/oauth/authorize/consent` | GET | 同意页元数据，Bearer 认证。peek 暂存（不消费）返回已验证 `client_name` / `scopes` / `expires_in`——同意页展示值取自本端点而非可伪造的 consent URL 参数 |
| `/oauth/grants` | GET | 授权应用列表，Bearer 认证。SAST Link 自有端点，标准信封；读长效的 `oauth_grants`（V009），每客户端一行（联合主键保证），不随授权码过期或定时清理消失 |
| `/oauth/grants/:client_id` | DELETE | 撤销用户对某客户端的授权，Bearer 认证：撤销该 user×client 全部活跃 token（同事务 + 黑名单入队），再在一个事务内删除授权记录与在途授权码，须重新同意 |
| `/oauth/token` | POST | Token 端点。支持 grant_type: authorization_code / refresh_token。公开客户端用 PKCE（无 client_secret），机密客户端用 client_secret_post。scope 含 openid 时额外返回 id_token |
| `/oauth/revoke` | POST | 撤销整条 token family |

#### 两段式授权流程

`GET /oauth/authorize` 不需要认证——从第三方跳转来的浏览器不会携带 `Authorization` header。流程拆为两段：

```
GET /oauth/authorize     → 校验参数 → Redis 暂存（ar_，10min）→ 302 至 OAUTH_CONSENT_URL
POST /oauth/authorize/consent  → Bearer 认证 → GetDel 消费暂存 → 建授权码 → 返回 redirect_uri
```

**决策依据**：采用两段式而非 cookie session，是为保持 §7.1「JWT 不存 cookie，不存在 CSRF 攻击面」；保留标准 `GET /oauth/authorize` 入口 URL，则是为让第三方 OAuth 库无需特殊适配。

授权码的 client / scope / PKCE challenge / nonce 全部取自暂存内容，不采信 consent 请求体的回传值——否则调用方可以确认一个请求而为另一个客户端或另一组 scope 签发授权码。暂存以 GetDel 原子消费，一个 `request_id` 最多产出一个授权码。

`family_id` 在用户点击同意的那一刻生成，由授权码传递给后续 token pair。这正是授权码重放能够撤销「已由该 code 签发的 token」的原因。

#### 安全约束

- Authorization Code 有效期 5min，单次使用（is_used 标记），过期后由 retention worker 每小时清理
- PKCE-S256 强制，仅接受 `code_challenge_method=S256`。V001 数据库历史约束仍允许 `plain` 存量值，实际协议层由 V002 迁移收紧为 S256-only。
- State 参数强制，回调时必须校验
- Redirect URI 必须**精确字符串相等**于 `oauth_clients.redirect_uris` 之一。不做前缀匹配：前缀规则允许攻击者追加客户端从未注册的路径并在那里接收授权码
- `client_type` 只承载两件事：客户端认证方式（`first_party` 不生成 secret，即公开客户端；`third_party` 为机密客户端）与 admin scope 的可授予性。它不表达任何信任级别，代码中也没有据此放宽的检查
- **scope 一律受注册值约束**：任何客户端（含 `first_party`）请求的 scope 必须落在其注册 `scopes` 列内，超出返回 `invalid_scope`（`scope.ContainsAll`）。公开客户端曾被豁免此检查，已移除：该豁免使 `scopes` 列对公开客户端形同记录，且是追溯性的——新增任何 scope 都会被所有现存的公开客户端注册立即获得，不产生任何授予动作或审计行
- `admin:read` / `admin:write`（管理能力，见 §4.12）与 `user:read` / `user:write`（用户自助，见 §4.13）统称**能力 scope**，在上述约束之上按家族再加类型约束：`admin:*` **仅 `third_party`（机密客户端）可持有**，`first_party` 请求任一 admin scope 返回 `invalid_scope`，即使其注册值中含有——理由是凭证能力：`first_party` 是公开客户端，token 端点仅凭 PKCE 认证它（`authenticateClient`），从授权码被签出到管理 token 存在之间只有 `redirect_uri` 精确匹配一道屏障，而机密客户端有两道独立屏障。`user:*` **无客户端类型约束**，任何客户端皆可持有——`/user/*` 每个端点都只操作 token 主体本人的记录（读/改资料、绑/解绑身份、改密码、登出设备），持有 user scope 的应用永远不会成为「查任意人」凭据，主体由 token 钉死，与签发客户端无关。该判定在四处一致成立：authorize 首段、consent 复检、授权码兑换复检，以及控制台授予侧（`checkCapabilityScopeGrant`）。四个能力 scope 均不产生任何 OIDC claim（`scope.ClaimScopes` 过滤全部非 OIDC scope），仅用于 `/user/*` 与 `/admin/*` 的 scope 门禁。
- 四个能力 scope **均允许 refresh_token**：`/admin` 的角色门从数据库行读取 token 主体的角色（`RequireRole`）——刷新一个 admin-scoped token 只延长「该主体本就有资格使用」的使用，不会拓宽谁能用它。普通用户即使拿到 admin-scoped token，角色门照样拒绝；admin 角色用户持同一客户端的 token 才能让 admin scope 生效。能力由角色区分，而非客户端数量。**但能力 family 的 refresh 受生命周期封顶**（`JWT_REFRESH_CAPABILITY_MAX_LIFETIME`，默认 168h，0 关闭）：从 family 首次授权起算、到点即撤销并须重新授权，堵住「滑动 30 天窗口无限续期」的委托洞；普通 OIDC family 与内部会话 family 不封顶。
- 内置控制台持有完整管理权的方式与其他能力客户端不同：它靠 `RequireAdminAuth` 无条件放行、`RequireDelegatedScope` 豁免，以及一整套针对该注册的加固（`redirect_uris` / `scopes` 不可通过 API 修改、不可停用、启动时校验 scope 集合、`client_id` 由 `INTERNAL_OAUTH_CLIENT_ID` 固定）成立。通过 API 注册的能力客户端（`admin:*` 必为 `third_party`）不享受这些加固，其 admin-scoped token 仍需过 `/admin` 的角色门。

- 公开客户端携带 `client_secret` 会被拒绝而非忽略——这说明客户端搞错了自己的类型
- 授权码重放检测：`is_used=TRUE` 的同 code 再次出现 → 通过 `family_id` 级联撤销整条 token 链
- **PKCE 校验失败同样消耗授权码**。否则窃得授权码的攻击者可对着一个始终有效的 code 无限枚举 `code_verifier`
- 授权码过期不触发级联撤销：过期的 code 从未被兑换，没有需要惩罚的 family
- `client_secret` 以 SHA-256 存储（非 argon2id）。client_secret 是 32 字节 crypto/rand 高熵值，不存在字典攻击面；而 argon2id（默认 m=19456KiB/t=2）的派生成本会让 token 端点成为 CPU 瓶颈。这与 API key 存 SHA-256 是同一论证
- `GET /oauth/authorize` 按调用方 IP 限流（默认 100 次/60s）：该端点无认证且每次调用写一个 Redis 暂存键
- `GET /oauth/authorize/consent`（同意页元数据）按**用户**限流（默认 60 次/60s）而非 IP：该端点已认证，而校园 egress 共享一个 NAT IP，按 IP 限流会被单个学生耗尽全校配额；认证用户随机打 `request_id` 刷 Redis GET 有上限
- **不支持 scope 收窄**（已知偏差）。RFC 6749 §6 允许 refresh 时请求更小的 scope，但仓储层要求轮换后的 token pair 携带与当前完全一致的 scope。客户端如需更小的 scope 须重新授权

#### 错误重定向规则

错误分两条路径，取决于 `redirect_uri` 是否已通过校验：

| 阶段 | 去向 | 携带 `state` |
|------|------|--------------|
| `client_id` / `redirect_uri` 校验通过之前 | `OAUTH_CONSENT_URL` | 否 |
| 校验通过之后 | 客户端 `redirect_uri` | 是 |

RFC 6749 §4.1.2.1 禁止把错误重定向到未经校验的 `redirect_uri`——否则任何人填入任意地址即可让本服务把浏览器重定向到那里，端点退化为 open redirector。无法识别的错误按不可重定向处理：这恰恰是可重定向性无法确立的情形。

#### 响应格式

OAuth 端点不遵循 SAST Link 标准响应信封：

- `/oauth/authorize`：成功/错误均使用 redirect response。
- `/oauth/token`：请求体为 `application/x-www-form-urlencoded`；成功 `200` 返回 `{ "access_token", "refresh_token", "token_type", "expires_in", "scope", "id_token" }` 并携带 `Cache-Control: no-store` 与 `Pragma: no-cache`（RFC 6749 §5.1，防止共享缓存把一个客户端的 token 投递给另一个），错误使用 RFC 6749 JSON `{ "error": "invalid_grant", "error_description": "..." }`。`invalid_client` 为 `401` 且不附带 `WWW-Authenticate`（本服务只在表单体读取 client_secret，discovery 仅通告 `none` 与 `client_secret_post`），其余错误为 `400`（RFC 6749 §5.2）。
- `/oauth/revoke`：请求体为 `application/x-www-form-urlencoded`；遵循 RFC 7009，成功固定 `200 OK` 空响应体，错误使用 OAuth JSON 格式。未知/已过期/已撤销的 token 一律 `200`——客户端诉求已成立，反之会把端点变成探测 token 存在性的 oracle。
- 请求参数只从请求体读取，query string 被忽略；重复参数直接拒绝（RFC 6749 §3.2，避免与链路上代理对生效值产生分歧）。

**例外**：`/oauth/authorize/consent` 是 SAST Link 自有端点而非 RFC 定义端点，沿用标准信封与业务错误码。

### 4.11 OIDC Provider

SAST Link 基于 OAuth 2.1 提供 OpenID Connect 1.0 兼容的身份认证层。

#### OIDC 端点

| 端点 | 说明 |
| ------ | ------ |
| `GET /.well-known/openid-configuration` | Discovery 文档，含 issuer、各端点 URL、支持的 scope/claim/alg |
| `GET /.well-known/jwks.json` | EdDSA（Ed25519）公钥集（JWKS，RFC 8037 OKP），`kid` 与 JWT Header 匹配 |
| `GET /userinfo` / `POST /userinfo` | UserInfo 端点，Bearer Token 认证 |

#### ID Token

scope 含 `openid` 时，`POST /oauth/token` 响应额外返回 `id_token`：

```
Header: { "alg": "EdDSA", "kid": "link-v2-{year}-{month}", "typ": "JWT" }
Payload: {
  "iss": "https://link.sast.fun/v2",
  "sub": "1",                           // user.id 字符串
  "aud": "<client_id>",
  "exp": 1717400000, "iat": 1717396400,
  "nonce": "n-0S6_WzA2Mj",             // 与授权请求 nonce 一致
  // profile scope:
  "name": "张三",
  "picture": "https://cos.example.com/avatar/1.jpg",
  "preferred_username": "张三",
  "updated_at": 1717396400,
  // email scope:
  "email": "b2404****@njupt.edu.cn",
  "email_verified": true                // SAST Link 注册时已校验
}
```

#### Scope → Claims 映射

| Scope | ID Token / UserInfo Claims |
| ------- | --------------------------- |
| `openid`（必选） | `sub` |
| `profile` | `name`, `picture`, `preferred_username`, `role`, `updated_at` |
| `email` | `email`, `email_verified` |
| `admin:read` / `admin:write` | 无（不贡献任何 claim） |
| `user:read` / `user:write` | 无（不贡献任何 claim） |

授权范围之外的 claim **完全不出现**，而非返回空值：relying party 无法区分 `"name": ""` 与「该用户没有名字」。ID Token 与 UserInfo 共用同一套 claim 构造与同一道 scope 闸门，因此两个端点对同一 token 不会给出不一致的结论。

- `preferred_username` 取 `profile.nickname`，未设置或为空白时回退到 `user.name`
- `role` 是本服务自有 claim 而非 OIDC 标准，取自签发那一刻的数据库行，而非请求方 token 的 `role` claim（后者是签发时快照，降权后仍带原角色，本服务自身鉴权也不读它，见 §4.1）。它随所在 token 一同过期，relying party 应视其为展示提示，不得据以做授权判断。命名不加 URI 命名空间：OIDC 未保留 `role` 这一名称，本服务的 claim 集合是封闭且受校验的，加前缀只会让每个 relying party 多解析一段字符串
- `profile` URL claim 已移除（连同 `OAUTH_CARD_BASE_URL` 配置）。它指向的公开名片端点 `GET /card/:id` 因顺序 ID 可枚举全站成员名单而下线（见 §4.14），claim 若保留即等于给任何第三方客户端一条读取该投影的旁路。`profile` scope 现在只产出 `name` / `picture` / `preferred_username` / `updated_at`
- `auth_time` 已移除（历史：曾取授权码行的 `created_at` 顶替，但那是 consent 时刻而非认证时刻，闲置多日后再次授权会高报认证新鲜度）。服务端未持久化真实认证时刻，ID Token 不再签发该 claim，`claims_supported` 亦不含；`max_age` / `prompt` 未实现。待登录时持久化认证时刻后再加回
- ID Token 的 `aud` 是 `client_id`，与 access token（`aud` 为本服务）分属两条独立签名路径。若共用一条，要么破坏中间件的 audience 校验，要么签发出能被本服务当作自身 bearer 凭证接受的 ID Token

#### ID Token 与 Access Token 的关系

第三方 access token 仍使用服务 audience，因此能通过现有 JWT 中间件认证——`/userinfo` 正依赖这一点。`/userinfo` 自行完成认证而非挂在中间件之后，只是为了按 RFC 6750 格式应答（`WWW-Authenticate` 挑战头），token 校验逻辑本身复用中间件的 `AuthenticateAnyClient`（`Authenticate` 带 `azp` 内置客户端闸门，会拒绝第三方 token）。

### 4.12 管理后台

| 端点 | 方法 | 角色 | 委派 scope | 说明 |
| ------ | ------ | ------ | ------ | ------ |
| `/admin/users` | GET | admin / manager / lecturer | admin:read | 分页列表，支持按 role / state / department / student_id / keyword 筛选（phone 视角：admin / manager 返回，lecturer 无） |
| `/admin/users` | POST | admin / manager | admin:write | 创建账号（管理员建号；manager 不可建 role=admin，403）：name / student_id / phone_number / qq_number / login_email 必填；`login_email` 限注册白名单域名；可选 `personal_email` 在同一事务内直绑为 `other_mail` 登录身份，无需邮箱验证；绑定后可用于登录和密码重置（见 §4.13）；role 缺省 member，state 缺省由自动状态机推导（role + 学号入学年份 + 当前学年），显式传 state 则钉住；系统生成随机初始密码，仅在响应中返回一次；撞 `login_email` / `student_id` / 绑定邮箱唯一 → 409 |
| `/admin/users/:id` | GET | admin / manager / lecturer | admin:read | 用户详情（含 profile + identities） |
| `/admin/users/:id` | PUT | admin / manager | admin:write | 更新用户信息（含 role / state / state_auto / email_type / department；department 写 profile 行，语义同 `PUT /user/profile`（传值设置 / 空串清空 / 缺省不改）；manager 不可写 admin 角色账号、不可设 role=admin） |
| `/admin/users/:id` | DELETE | admin / manager | admin:write | 软删除（state → is_deleted），级联撤销所有 token（manager 不可删 admin 角色账号） |
| `/admin/users/:id/restore` | PUT | admin / manager | admin:write | 恢复已注销用户（manager 不可恢复 admin 角色账号）：state 按自动状态机重新推导并解除钉住（注销时 is_deleted 覆盖了一切旧值，钉住无从保留；恢复即回到自动推导，需重新钉住者再提交一次 state） |
| `/admin/users/batch` | GET | admin / manager / lecturer | admin:read | 批量查询：`ids` 逗号分隔（≤100），按请求顺序返回详情（字段同 `/admin/users/:id`），缺失 id 缺席，重复 id 只返回一次 |
| `/admin/users` | PUT | admin / manager | admin:write | 批量改角色：`ids`（≤500，去重）+ `role`（同单条枚举），逐条独立执行并复用单条全部守卫（自查角色 / 最后一名管理员 / 已注销 / manager 的 admin 边界），响应逐条 `results`（success / reason），审计逐条 `admin_user_update` 且 detail 带 `batch: true` |
| `/admin/oauth-clients` | GET | admin | admin:read | 客户端列表 |
| `/admin/oauth-clients` | POST | admin | admin:write | 注册新客户端（机密客户端返回 client_secret，公开客户端不返回） |
| `/admin/oauth-clients/:id` | PUT | admin | admin:write | 更新客户端（名称/回调地址/授权模式/scope/启用状态；`client_id`/`client_secret`/`id`/`client_type` 不可改）。收窄 scope 或新授予能力 scope 会撤销该客户端存量 token，扩大 scope 不会（见 §4.12） |
| `/admin/audit-logs` | GET | admin | admin:read | 分页查询，支持按 user_id / action / resource / success / actor_client_id / 时间范围 筛选；响应含 best-effort 的 `user_name` 显示名 |
| `/admin/stats` | GET | admin / manager | admin:read | 概览统计：账户聚合（total / by_role / by_state / by_department / no_department / incomplete_by_role / incomplete_by_state）；manager 仅用户聚合，客户端数与最近审计仅 admin 可见 |

**管理面**：`/admin/*` 是管理本服务数据的端点组，按端点分别要求 admin scope 与 admin / manager / lecturer 角色门；内置控制台 token 豁免 scope 门但仍检查角色——admin scope 仅 `third_party`（机密客户端）可持有（§4.10）。角色门与 scope 门互不蕴含，缺任一均 `403`：角色门回答「这个用户是否被允许」（角色读数据库行，降权下一请求生效），scope 门回答「这个凭证是否被授权」——内置控制台 token 豁免 scope 门，其上限即角色门。「管理 scope」列中 `admin:read` 处 `admin:write` 亦可通行（写蕴含读）。

能力身份**只由注册表的 `scopes` 决定**：任何 `third_party` 客户端的注册持有 admin scope，其 token 即可到达 `/admin/*`。代码中不存在被硬编码的客户端名单——`scope.ContainsAll` 把可请求 scope 钉死在注册值内，而 `first_party` 无论注册值如何都拿不到 admin scope（§4.10），所以「token 携带 admin scope」本身就证明了「控制台为该注册授予过它」。授予是一次控制台操作（`POST`/`PUT /admin/oauth-clients`），不需要改代码或写迁移。

授予由 `adminclient.checkCapabilityScopeGrant` 在注册与更新两扇门上把守：目标若是 `admin:*` 必须 `third_party`（公开客户端不得持有通往 `/admin` 的 scope）；发起请求的凭证必须是内置控制台客户端（能力客户端不能授予或维护其他能力客户端，否则能力集合会脱离运维批准自行增长）；不得与改写 `redirect_uris` 同请求完成。前两条基于**合并后的状态**判定而非本次提交的字段，否则「先授 scope、再单独改某个兄弟字段」的拆包写法即可绕过；第三条按本次新增的 scope 判定，已有 `user:*` 的行只改回调不算授予。refresh 允许——`/admin` 的角色门从数据库行读取主体角色，刷新一个 admin-scoped token 不会拓宽谁能用它（能力 family 受 `JWT_REFRESH_CAPABILITY_MAX_LIFETIME` 生命周期封顶，见 §4.10）。

`/admin` 面内部再按角色分三层：**lecturer** 只读用户目录（无 phone 视角）；**manager**（部长）拥有成员管理半边——用户读写与概览统计，但**不接触技术信息**（OAuth 客户端注册与密钥、审计日志、校友工单均 403），且在服务层被进一步约束：不可写 admin 角色账号、不可授予 admin 角色（含建号与批量，逐项拒绝），其余一切升降权（升 / 降 lecturer、manager——含把他人升为 manager 的自我复制）均可行；**admin** 不受限。manager 是学生角色账号：状态推导与资料补全跟进（`incomplete_by_role`）都把它当学生对待。

能力 token 的 `sub` 是用户本人，故权限上限始终是该用户角色——普通成员持 admin scope 被角色门拒绝，admin / manager 角色用户才能让对应角色门放行，降权下一请求即失效。收回是即时的：收窄 scope 或新授予能力 scope 都在同一事务内撤销该客户端存量 token，且 consent 与授权码兑换两处都会对活注册重新校验 scope，因此不留「已签发未兑换」的时间窗口。停用（`is_active = false`）仍是 kill switch，同一操作撤销其全部存活 token。

一个接入方（如 SAST People，注册为 `third_party` 机密客户端）用一个客户端即可承载全部能力：`{openid profile email user:* admin:*}` + refresh。普通用户经它自助读/改自己的资料，admin 角色用户经它查人/改角色/封禁——能力由 `/admin` 的角色门按 token 主体区分，无需拆客户端。接入应用读当前登录用户只能经 `/userinfo`（§4.11）。

### 4.13 用户自助面（/user/*）

普通用户操作自己账号的端点（读/改资料、头像、邮箱身份绑定、改密码、登出、设备管理；GitHub/Lark 绑定仍仅内置控制台会话）构成自助面，经 `user:read` / `user:write` 两个 scope 门禁。它与管理面（§4.12）的区别只在数据域：`/user` 作用于当前用户本人记录，`/admin` 作用于整个目录。`user:*` **无客户端类型约束**，任何客户端（含 `first_party` 公开客户端）皆可持有：

- `RequireUserAuth`（`Authenticator.AuthenticateUserScoped`）无条件放行内置控制台 token，放行**任何携带 user scope 的 token**。不查客户端类型——`/user/*` 每个端点都只操作 token 主体本人的记录，应用持有 user scope 不会是查他人凭据，因此无需按客户端类型设限。「token 携带 user scope」即证明「该注册被授予过自助能力」。`user:read` 门禁读端点（`GET /user/profile`、`GET /user/identities`、`GET /user/devices`），`user:write` 门禁写端点（`PUT /user/profile`、`PUT /user/avatar`、身份绑定/解绑、`POST /auth/change-password`、`POST /auth/logout`、`DELETE /user/devices/:id`）；写蕴含读（`sessionhandler.ReadScopes` 接受两者），内置控制台 token 豁免两门。
- 授予 user scope 是控制台动作（`POST`/`PUT /admin/oauth-clients`），`checkCapabilityScopeGrant` 把守：发起凭证必须是控制台；不得与改写 `redirect_uris` 同请求；**允许 `refresh_token`**（自助访问是会话，需要长期保活，与 admin scope 一致）。均基于合并后状态。user scope 不设客户端类型约束。
- 收窄能力 scope 或新授予能力 scope 在同一事务内撤销该客户端存量 token，扩大不撤销。
- **权限边界**：user scope 的 token 的 `sub` 是用户本人，所有 `/user/*` 端点都只操作该本人记录，不存在查他人视图；`sub` 的角色不参与 `/user/*` 的判定（自助是本人的事，与角色无关）。`/user/*` 与 `/admin/*` 的门禁分离：同一客户端可同时持有两组 scope，但 `user:*` 只开 `/user/*`、`admin:*` 只开 `/admin/*`，且 `/admin/*` 另有角色门（普通用户即使持 admin scope 也进不去）。admin / manager / lecturer 对他人数据的操作走 §4.12 的 admin 面；lecturer 只读，manager 可管理非 admin 账号。

`client_type` 不可通过更新接口修改：它同时决定客户端的凭据模型（是否持有 client_secret）与 admin scope 的可授予性（仅 `third_party` 可持有）。就地翻转类型而不同步 secret 会产出凭据模型与类型不符的客户端；需要换类型时重新注册一个客户端。

#### 角色权限矩阵

| 操作 | freshman | member | lecturer | manager | admin |
| ------ | ---------- | -------- | ---------- | ---------- | ------- |
| 本人信息读写 | ✓ | ✓ | ✓ | ✓ | ✓ |
| 绑定/解绑 | ✓ | ✓ | ✓ | ✓ | ✓ |
| 查看用户列表/详情 | — | — | ✓（无 phone） | ✓（含 phone） | ✓ |
| 编辑用户信息 / 创建账号 / 批量角色 | — | — | — | ✓（不可写 admin 账号、不可授 admin） | ✓ |
| 注销/恢复用户 | — | — | — | ✓（不含 admin 账号） | ✓ |
| 概览统计 | — | — | — | ✓（仅用户聚合） | ✓ |
| 管理 OAuth 客户端 | — | — | — | — | ✓ |
| 查看审计日志 | — | — | — | — | ✓ |

**角色变更**：`PUT /admin/users/:id` 实际修改 `role` 时，必须在同一事务内递增 `user.token_version` 并撤销该用户的全部 token family。`role` 未变化或仅修改普通资料时，不递增 `token_version`。旧 Access Token 继续携带签发时的 `role`，但会因版本不匹配在认证阶段失效。另外角色鉴权本身读 DB `role`（见 §4.1「角色鉴权」），因此即使未递增 `token_version`，降权也在下一个请求立即生效。

**注销语义的唯一入口**：`PUT /admin/users/:id` 不接受 `state: is_deleted`，返回 `422`；对已注销用户调用亦然。注销只能走 `DELETE`、恢复只能走 `PUT .../restore` —— 只有这两条路径在同一事务内撤销全部 Token。若允许 PUT 直接置为 `is_deleted`，会留下「账号已注销但 Refresh Token 仍可换新 Access Token」的窗口（refresh 流程不比对 `token_version`）。`njupter` / `on_sast` / `retired_sast` 三者之间可任意修改，供管理员纠正误设。

**管理员自我保护**（契约未写明，实现补充，均返回 `403`）：

| 规则 | 理由 |
| ------ | ------ |
| 不可修改自己的 `role` | 自我降权不可自行恢复：降权后失去改回自己角色的权限 |
| 不可注销自己的账号 | 同上，注销后无法调用恢复端点 |
| 不可降权或注销最后一名活跃管理员 | 系统将无人可管理，只能直连数据库恢复 |

「活跃管理员」指 `role = 'admin' AND state <> 'is_deleted'`。最后一名管理员的判定是对其他行的 count，因此必须在写事务内完成：PostgreSQL 无法对聚合加 `FOR UPDATE`，两个并发降权请求会各自读到「还剩一名」并同时提交。所有相关写路径先取同一个 `pg_advisory_xact_lock` 再计数，使其串行化（与 §V005 跨表邮箱唯一性同一手法）。

**`email_type` 的一致性**：该字段只能与 `login_email` 一同提交且必须与其域名一致，否则 `400`。V001 触发器 `auto_set_email_type` 仅在 `login_email` 出现在 UPDATE 列中时才重算，单独提交 `email_type` 会写入与邮箱域名矛盾的值。

**客户端注册**：`client_id` 由服务端生成，不接受请求指定 —— 否则可注册为内置 first-party 客户端的 ID 并绕过 §7.1 的 `azp` 隔离。`redirect_uris` 在注册阶段即校验（仅 https，http 限 loopback；禁 fragment/userinfo/相对路径/首尾空白），这是开放重定向的第一道闸门：`/oauth/authorize` 做字节精确匹配，但精确匹配无法保护一个本身就危险的注册值。

**客户端停用**：`is_active` 由 `true` 改为 `false` 时，在同一事务内撤销该客户端全部 Access / Refresh Token。停用是安全动作，语义为「立即断开」而非「一小时后随 Access Token 自然过期」。`scopes`、`grant_types` 注册后可通过 `PUT /admin/oauth-clients/:id` 修改（管理员操作，写入审计）。**能力收缩会回溯**：收窄 `scopes`（旧集合中有值不在新集合里）或新授予能力 scope，同样在事务内撤销该客户端全部 token——access token 携带的是签发时的 scope，若不撤销，注册表已收窄而凭证仍在断言被收回的能力；而新授予者必须撤销，是因为签发 token pair 时总会一并铸出 refresh 半边，被提升的客户端库里已有休眠的 refresh family。扩大 `scopes` 不撤销（存量 token 不会因此获得新 scope，撤销只是白白登出用户），仅改 `grant_types` 亦不撤销。此外 consent 与授权码兑换两处都会对活注册重新校验 scope，因此收回不留「已暂存未同意」或「已签发未兑换」的时间窗口。`client_type` 不可就地修改：它决定客户端的凭据模型（`third_party` 有 `client_secret`，`first_party` 走 PKCE）与 scope 授予规则（`admin:*` 仅 `third_party` 可持有，`user:*` 无客户端类型约束），翻转而不重发 secret 会产生无凭据的 `third_party` 客户端——这正是唯一能持有 admin scope 的类型。换类型应重新注册一个客户端。

### 4.13 审计日志

所有认证相关操作写入 `audit_logs`：

| 操作类型 | 触发场景 |
| ---------- | ---------- |
| `register` | 用户注册成功 |
| `login` | 密码登录 / OAuth 登录成功/失败 |
| `logout` | 用户登出 |
| `logout_device` | 登出指定设备（设备列表） |
| `evict_device` | 5 台上限淘汰设备（撤销被淘汰 family） |
| `change_password` | 修改密码 |
| `reset_password` | 重置密码 |
| `oauth_bind` / `oauth_unbind` | 第三方账号绑定/解绑 |
| `oauth_grant_revoke` | 用户在授权应用列表撤销某客户端授权（`resource = oauth`，`resource_id` 为被撤销客户端的主键；`actor_client_id` 是调用方自己的 `azp`，即发起撤销的客户端，与被撤销者不是同一方——这是本 resource 下唯一两者不同的 action） |
| `update_profile` | 修改个人资料 |
| `upload_avatar` | 上传头像 |
| `admin_user_update` / `admin_user_delete` / `admin_user_restore` | admin 编辑 / 注销 / 恢复用户（`resource = user`） |
| `user_purge` | retention worker 物理清除已过宽限期的注销账号（`resource = user`；`user_id` / `actor_client_id` 均为 NULL，`detail` 无 PII，台账用途：证明数据何时被销毁） |
| `admin_oauth_client_create` / `admin_oauth_client_update` | admin 注册 / 更新 OAuth 客户端（`resource = oauth_client`） |

日志字段：`user_id`、`action`、`resource`、`resource_id`、`detail`(JSONB)、`client_ip`(INET)、`user_agent`、`success`、`err_code`、`actor_client_id`。用户删除后 `user_id` SET NULL 保留日志。

`actor_client_id`（V007）记录**执行**该操作的 OAuth 客户端，即行为主体，区别于被操作对象（后者在 `resource_id`）。控制台操作记录内置客户端 id，委派调用记录该第三方客户端的 `client_id`，两者据此可区分「管理员亲自操作」与「工具代其操作」。目前写入该字段的是上表五个 admin action、`oauth_authorize` / `oauth_token` / `oauth_revoke`，以及 `/user` 自助面的 `logout` / `change_password` / `update_profile` / `upload_avatar` / `oauth_bind` / `oauth_unbind` / `bind_email_send_code` / `logout_device`（`user:*` 第三方 token 执行时记其 `azp`，控制台会话显式记内置客户端 id）；其余为 NULL，且 NULL 是有意义的取值——**没有任何 OAuth 凭证授权该操作**（未认证流程、后台任务，以及 V007 之前的历史行，后者的歧义随 90 天保留期自行消失）。可空且无外键，使审计行比它命名的注册活得更久。

**detail JSONB 结构**（按 action 类型）：

| action | detail 内容 |
| -------- | ----------- |
| `register` | `{"login_email": "xxx@njupt.edu.cn"}` |
| `login` | `{"method": "password" \| "github" \| "lark" \| "other_mail"}` |
| `logout` | `{}` |
| `logout_device` | `{"device_id": "uuid"}` |
| `evict_device` | `{"device_id": "uuid"}`（resource_id 亦为被淘汰 family） |
| `change_password` | `{}` |
| `reset_password` | `{}` |
| `oauth_bind` | `{"provider": "github" \| "lark" \| "other_mail", "provider_id": "xxx"}` |
| `oauth_unbind` | `{"provider": "github" \| "lark" \| "other_mail", "provider_id": "xxx"}` |
| `update_profile` | `{"changed_fields": ["name", "phone_number", ...]}` |
| `upload_avatar` | `{"avatar_url": "https://..."}` |
| 用户管理（`admin_user_create` / `admin_user_update` / `admin_user_delete` / `admin_user_restore`） | `{"target_user_id": 123, ...}`（`admin_user_create` 成功时另记 `login_email` / `role` / `state`，绑定个人邮箱时记 `bound_email`；失败时记 `login_email` 与 `attempted_personal_email`） |
| 客户端注册（`admin_oauth_client_create`） | `{"client_name": "string", "client_type": "third_party", "admin_scope": true}`（`admin_scope` 仅在提交含 admin scope 时出现） |
| 客户端更新（`admin_oauth_client_update`） | `{"changed_fields": [...], "is_active": bool, "revoked_tokens": 3, "admin_scope_granted": ["admin:write"], "admin_scope_revoked": true, "scopes_removed": [...]}`（后四项按发生情况出现） |

**数据保留**：audit_logs 默认保留 90 天，可调大或收紧至最低 30 天，由 retention worker 清理过期数据。

### 4.14 个人卡片

> **状态**：已下线（隐私重设计中，见 §10.4 端点列表）。顺序 ID 的公开 URL 可枚举全站成员名单；重开后为 owner-only + 不可枚举标识，不会原样启用。OIDC `profile` URL claim 已随卡片一并移除，当前无 claim 指向卡片 URL。

- URL 格式：`https://link.sast.fun/card/{user.id}`
- 展示内容：nickname、department、intro、avatar、blog_url、github_url
- 用途：homepage 友链、个人名片分享

---

## 5. 数据模型

详见 `docs\psql-db-design.md`。核心表：

| 表 | 用途 | 关键设计 |
| ---- | ------ | ---------- |
| `user` | 用户主表 | `token_version` 支持全局 Token 失效；`state` 状态机驱动 |
| `profile` | 用户展示资料 | 1:1 关联 user，department 为本人可修改的展示资料，不是授权依据 |
| `identities` | 第三方账号绑定 | provider + provider_id 全局唯一；github/lark 每用户仅 1 条（partial unique index）；other_mail 最多 2 条（触发器 + 应用层双重校验） |
| `oauth_clients` | OAuth 客户端注册 | first_party 的 client_secret 为 NULL；redirect_uris/grant_types/scopes 数组存储 |
| `oauth_authorizations` | 授权码 | PKCE 参数（code_challenge + method）+ OIDC nonce；`family_id` 支持重放检测级联撤销；无 updated_at；V009 起仅承载一次性授权码，不再是「已授权应用」列表的数据源 |
| `oauth_grants` | 授权记录（V009） | consent history，`(user_id, client_id)` 联合主键，重复同意为 upsert；长效数据，retention 永不清理；两个 FK 均 ON DELETE CASCADE；无 updated_at |
| `oauth_access_tokens` | JWT 元数据 | `token_id` = JWT jti；`family_id` 级联撤销；无 updated_at |
| `oauth_refresh_tokens` | Refresh Token | `token_hash` = HMAC-SHA256 存储；`(family_id, sequence)` 唯一约束实现 rotation 检测；无 updated_at |
| `audit_logs` | 操作日志 | user_id ON DELETE SET NULL；JSONB detail |

### 用户状态机

`njupter` / `on_sast` / `retired_sast` 由自动状态机推导（规则单一事实源在 `internal/validate`，不复制进 SQL 或 repository）：学号前两位数字为入学年份（格式保证），当前学年在东八区 9/1 切换，入学满 4 年一律 `retired_sast`（压过 role）；否则在校 `lecturer` / `admin` 为 `on_sast`，在校 `freshman` / `member` 为 `njupter`。

```
njupter ──(加入SAST)──► on_sast    ← 手动通道（PUT state 钉住），不再由状态机自动迁移
on_sast ──(离开SAST)──► retired_sast
njupter/on_sast/retired_sast ──(注销)──► is_deleted
is_deleted ──(恢复，仅限宽限期内)──► 按自动状态机重新推导
```

注销是两段式的：`DELETE /admin/users/:id` 软删（同事务撤销全部 token、盖 V023 的 `deleted_at` 章），宽限期（`RETENTION_DELETED_USER_AGE`，默认 30 天，0 禁用）内可 restore；超期后 retention worker 物理删除行——级联清除 profile / identities / token 元数据 / grants / badge，audit 与校友工单引用置 NULL，`login_email` / `student_id` 释放可重新注册，每账号同一事务写一条无 PII 的 `user_purge` 审计行，COS 头像对象事务外删除。

手动通道：管理员 `PUT /admin/users/:id` 提交 `state` 即钉住（`state_manual`），自动推导与清算批次全部跳过；`state_auto=true` 在同一事务内重推并解除钉住（与 `state` 互斥，同时提交返回 `400`）。`GET /admin/users`（列表 / 详情 / 批量）携带 `state_manual`，控制台据此判断某个 `state` 是人做的裁决还是机器推导，进而决定要不要发 `state_auto`。清算批次挂在 retention worker 每小时跑，只改 state、不 bump `token_version`、不撤销会话。

---

## 6. Redis 场景

| 场景 | Key | TTL | 数据结构 | 说明 |
| ------ | ----- | ----- | ---------- | ------ |
| 验证码 | `sastlink:verify:{purpose}:{email}` | 5min | String（Lua 原子比对，匹配后 DEL） | `purpose` ∈ `register` / `reset_password` / `bind_email`。按用途分键，使某一流程签发的验证码无法用于另一流程。填错不删除验证码（否则任何人都能用一次错误提交作废他人验证码），改为累计失败次数 |
| 验证码失败计数 | `sastlink:verify:attempt:{purpose}:{email}` | 跟随验证码剩余 TTL | String（INCR） | 每个验证码最多 5 次尝试，用尽即连同验证码一并删除，避免 6 位码被无限爆破。重新发码时清零 |
| 限流 | `sastlink:ratelimit:{ip}:{endpoint}` | 30s~15min | String（INCR 计数器 + EXPIRE） | 固定窗口计数器，按端点差异化配置（登录 15min/发验证码 60s 等） |
| 设备管理 | `sastlink:devices:{user_id}` | 30d | Sorted Set（score=login_ts, member=device_id） | 最多 5 台同时登录，详情另存 Hash。淘汰/登出见 §6.1 |
| 解绑限流 | `sastlink:ratelimit:user:{user_id}:unbind` | 60s | Fixed window（INCR + EXPIRE） | 限制单个用户的解绑频率。键按 `user_id` 而非 `provider_id`：后者会让 A 解绑某地址后，B 绑定同一地址再解绑时撞上 A 的窗口。在密码校验**之前**检查，否则爆破尝试不消耗配额。此处用限流而非复用登录失败计数：后者的键与密码登录共用，在本端点试错密码会连带锁死用户的登录入口，且其响应为「登录已被锁定」，在解绑上语义不符；若要改为累积锁定，需要独立的键命名空间与错误码。并发解绑同一条记录由 PostgreSQL 串行化：输的一方匹配不到行，返回 `40400` |
| auth-state 缓存 | `sastlink:auth:state:{jti}` | 短 TTL（默认 15s） | String（JSON，短 TTL） | 每请求的 token 状态缓存，命中省 DB 查询；撤销路径失效对应条目 |
| 幂等性 | `sastlink:idempotency:{key}` | 24h | String（SET NX，存响应体） | 敏感写操作（注册、绑定等）。key 由客户端传入（`Idempotency-Key` header），同一 key 重复请求返回首次结果 |
| OAuth State | `sastlink:oauth:state:{state}` | 10min | String（GetDel 消费） | OAuth 授权标准 state 参数，发起时写入，回调时 GetDel 校验防 CSRF |
| OAuth 注册暂存 | `sastlink:oauth:registration:{state}` | 15min | String（GetDel 消费，JSON 值） | OAuth 回调无绑定分支。暂存 `{provider, provider_id, identity_data, oauth_state}`，消费时校验双值匹配 |
| 登录码 | `sastlink:auth:login_code:{code}` | 60s | String（GetDel 消费） | OAuth 回调已有绑定用户分支，暂存 user_id，前端交换 Token Pair |
| 登录失败 | `sastlink:auth:login_failure:{email}` | 15min | String（INCR 计数器） | 连续失败 ≥ 10 次锁定，成功登录后 DEL 清零 |
| Register-Ticket | `sastlink:auth:register_ticket:{ticket}` | 5min | String（GET 校验 → 建号成功后 DEL） | 注册两步间暂存已验证邮箱。并发由 `login_email` UNIQUE 约束串行化，ticket 不承担选主职责，故保留到建号成功，竞态失败者可重试 |
| Bind-Ticket | `sastlink:auth:bind_ticket:{ticket}` | 5min | String（GET 校验 → 验证码通过后 DEL） | 绑定邮箱两步间暂存待绑定邮箱 + user_id。不在校验前消费，否则验证码填错会连 ticket 一起作废 |
| 授权请求暂存 | `sastlink:oauth:authorize_request:{request_id}` | 10min | String（SET NX 写入，GetDel 消费，JSON 值） | 两段式授权流程（§4.10）在 `GET /oauth/authorize` 与 `POST /oauth/authorize/consent` 之间暂存已校验的请求参数：`{client_id, client_name, redirect_uri, scopes, state, code_challenge, code_challenge_method, nonce}`。`client_name` 在 authorize 时从已验证客户端记录写入，供同意页经 GET 端点读取，URL 无法覆盖。GetDel 保证一个 `request_id` 最多产出一个授权码；写入用 SET NX 而非覆盖，使一个 ID 只能绑定一组授权参数。GET 端点以 PEEK（GET + PTTL）读取展示信息，不消费 |
| 同意页元数据限流 | `sastlink:ratelimit:user:{user_id}:consent_info` | 60s | String（INCR 计数器 + EXPIRE） | `GET /oauth/authorize/consent` 按用户限流（默认 60 次/60s）。键按 `user_id` 而非 IP：校园共享一个 NAT 出口 IP，按 IP 限流会被单个学生耗尽全校配额 |

### 6.0 Redis 不可用时的降级策略

每个 Redis 读写点必须明确声明故障行为，只有两类：

| 类别 | 判据 | 场景 | 故障行为 |
|------|------|------|----------|
| **Fail-closed** | Redis 是唯一存储，取不到值不等于校验通过 | 验证码、OAuth State、registration_state、login_code、Register-Ticket、Bind-Ticket、幂等性 key、授权请求暂存 | 拒绝请求，用户重走流程。所有 key 均带 TTL，冷启动自愈 |
| **Fail-open** | PostgreSQL 持有权威副本，或丢失仅放宽速率窗口 | auth-state 缓存（取代原 JTI 黑名单）、登录失败计数与锁定、限流（含解绑限流、authorize 限流）、设备记录 | WARN 日志后继续，不返回 5xx |

auth-state 缓存可以跳过的依据：缓存失效由撤销事务内写出的 outbox 行保证，而登录态校验在缓存未命中或出错时始终回退 `oauth_access_tokens.revoked_at` 的权威 DB 查询（§4.1），DB 拒绝的集合覆盖缓存可能放行的任何 token。缓存是快速路径，不是权威。

**禁止**把 fail-open 依赖的错误转成 `ErrInternal`——那会让一个可选缓存变成认证链路的单点故障。

### 6.1 设备管理

数据结构：Sorted Set + Hash 组合。**device_id 复用 token family_id**（同为 UUID v4）：**一次登录即一台设备**（密码登录、注册、GitHub/Lark 第三方登录统一登记——第三方登录经由 `POST /oauth/exchange-code` 兑换会话，与密码登录共用同一 family 体系、同一 Redis 设备存储，登出/改密/刷新/淘汰全部生效），设备生命周期与会话生命周期天然同步——登出/改密撤销 family 时设备记录随之清除，不存在“设备挂着但会话已死”的不一致。**设备 = 内部会话流的 token family**：OAuth provider 授权码流（`/oauth/authorize` + `/oauth/token`，含内置控制台）签发的会话属接入应用授权场景，不参与设备登记与 5 台上限。

```
sastlink:devices:{user_id}    Sorted Set    score=login_timestamp  member=device_id
sastlink:device:{device_id}   Hash          {ua, ip, login_time, last_seen}
```

- **登录**：生成 `device_id`（UUID v4）→ `ZADD devices:{uid} {ts} {device_id}` → `HSET device:{device_id} ...`。两个 key TTL 均为 30d
- **淘汰**：`ZCARD` > 5 → `ZREMRANGEBYRANK 0 0`（移除最旧 1 条），对应 device Hash 同步删除，**并撤销被淘汰设备的全部 token（RevokeFamily）**——「最多 5 台同时登录」是会话级约束：被淘汰设备的 refresh token 立即失效，不会留下列表不可见、无法登出的幽灵会话
- **登出**：仅删除当前 `device_id`（`ZREM` + `DEL`），不影响其他设备
- **会话终止即清记录**：登出、登出指定设备、修改/重置密码、刷新重放/轮换失败/过期、淘汰撤销均同步清除设备记录（fail-open）；管理员**角色降级（触发会话撤销时）与注销账号**亦清空该用户全部设备记录（state 变更本身不撤销会话，故不清；`is_deleted` 状态不接受编辑，注销走 `DELETE /admin/users/:id`）。每次会话终止写审计：`logout` / `logout_device` / `evict_device` / `change_password` / `reset_password` / refresh 三态 outcome（审计 90 天保留，可回溯「谁杀死了我的会话」）
- **刷新 Token**：更新对应 device Hash 的 `last_seen` 字段，不续期 TTL（30 天不活跃则记录过期；过期后设备再次刷新视为重新登记，重置 TTL——会话仍在使用就不该变成列表不可见、无法登出的幽灵）

---

## 7. 安全设计

### 7.1 防攻击措施

| 威胁 | 措施 |
| ------ | ------ |
| 暴力破解 | 15min 内 10 次失败锁定；限流中间件按 IP 限制频率 |
| CSRF | OAuth state 参数强制；JWT 不存 cookie，不存在 CSRF 攻击面。授权确认走两段式 + Bearer 认证（§4.10）而非 cookie session，正是为了维持这一前提 |
| Open redirect | `/oauth/authorize` 的错误只在 `client_id` 与 `redirect_uri` 均校验通过后才允许重定向到客户端；`redirect_uri` 精确字符串匹配注册值（§4.10） |
| Token 泄露 | refresh_token rotation + 重放检测 + 全链撤销；token_version 改密全局失效 |
| 第三方 Token 越权访问内部接口 | Access Token 携带 `azp`（签发对象 client_id）；内部 API 中间件只接受 `azp` 等于内置 first-party 客户端的 token，第三方 token 一律 403。见下方「第三方 Token 隔离」 |
| 账号接管 | OAuth 绑定需登录态；registration_state 仅用于新建用户 + OAuth state 双重绑定，registration_state 泄露者无法单独滥用 |
| SQL 注入 | GORM 参数化查询 |
| 重放攻击 | 授权码/Register-Ticket/Bind-Ticket/login_code 均为一次性使用；幂等性 key 防敏感写操作重放 |

**第三方 Token 隔离**：内部会话 Token 与第三方 OAuth Access Token 共用同一个 `aud`（本服务），因为两种场景下内部 API 都是 resource server，`aud` 因此无法区分二者。若不加区分，一个仅获得 `openid` scope 的第三方 token 就能通过内部认证中间件拿到完整 principal，进而调用 `PUT /user/profile` 改资料、或走 `POST /user/identities/email` 绑定攻击者邮箱为登录方式——即账号接管。

因此 Access Token 增加 `azp` claim 记录签发对象，内部中间件（`middleware.Authenticate`）只接受 `azp` 等于 `INTERNAL_OAUTH_CLIENT_ID` 的 token，其余返回 403。`azp` 缺失视为内部会话 token（该 claim 引入前签发的 token 仅发给内置客户端）。

`/admin` 与 `/user` 是两个刻意放行的 scoped 入口：`/admin` 经 `RequireAdminAuth` 放行携带 `admin:*` 的 token（admin scope 仅 `third_party` 可持有，且最终受角色门约束，见 §4.12），`/user` 经 `RequireUserAuth` 放行携带 `user:*` 的 token（任何客户端可持有，只操作本人记录，见 §4.13）。除此之外，`/userinfo` 是唯一不要求能力 scope 就服务第三方 token 的端点：它走 `middleware.AuthenticateAnyClient`，claims 按 token 自身 scope 过滤。

`INTERNAL_OAUTH_CLIENT_ID` 未配置时中间件拒绝所有请求而非放行所有客户端：配置缺失应当显式失败，而不是静默关闭这道检查。

### 7.2 安全响应头

| Header | 值 |
| -------- | ----- |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Content-Security-Policy` | `default-src 'self'` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |

CORS 通过 `CORS_ALLOWED_ORIGINS` 环境变量配置白名单。

### 7.3 密码策略

- 最短 8 位（NIST SP 800-63B）
- 不做强制复杂度（大小写/数字/特殊字符），前端引导用户设置强密码
- 新密码不能与旧密码相同（42202）

---

## 8. 可观测性

| 维度 | 方案 |
| ------ | ------ |
| 日志 | JSON 结构化日志（slog），含 trace_id / user_id / client_ip / method / path / status / latency |
| 健康检查 | `GET /health` → `{ "status": "ok", "db": "ok", "redis": "ok" }`；Redis 故障时返回 200 且 `redis` 为 `degraded`（见 §6.0），仅 `db` 故障返回 500 |
| 审计追踪 | `audit_logs` 表记录所有认证操作 |
| 错误码 | 统一 5 位业务码（`{HTTP状态}{序号}`），详见附录 A |

---

## 9. 数据运维

### 9.1 定时清理

由 API 进程内的 Go worker（`internal/worker/retention.go`）按 ticker 执行，默认每小时一轮。
**不使用 pg_cron**：生产库未安装该扩展，安装需改 `shared_preload_libraries` 并重启；且集成
测试镜像 `postgres:16-alpine` 无法加载它，走 pg_cron 会让清理规则失去 CI 覆盖。多实例通过
`pg_try_advisory_lock` 协调，每轮只有一个实例执行。窗口均可通过 `RETENTION_*` 环境变量调整。

| 清理对象 | 默认窗口 | 说明 |
| --------- | --------- | ------ |
| `oauth_authorizations` 已过期（无论是否使用） | +1h | V006 增设全量 `expires_at` 索引，因 V001 的索引是 `WHERE is_used = FALSE` 的部分索引，而已兑换才是常态。本表曾是「已授权应用」列表的数据源，因此该列表在 consent 后约 65 分钟必然清空；V009 迁到长效的 `oauth_grants` 修正 |
| `oauth_access_tokens` 已过期元数据 | +24h | 中间件对「JTI 不存在」与「已撤销」返回同一个 401，窗口过短会把仅仅过期的 token 呈现为已撤销，客户端读成被强制登出而不去刷新。校验拒绝小于 `JWT_ACCESS_TOKEN_EXPIRY` 的值 |
| `oauth_refresh_tokens` 已撤销、已过期且 `sequence > 0` | +24h | 每个 family 的 sequence-0 行永久保留：它是 capability 封顶（`JWT_REFRESH_CAPABILITY_MAX_LIFETIME`）的起始基准，且从首次轮换起即带 `revoked_at`；删掉会让活跃 family 的刷新返回 500 |
| `user.state` 派生重算（更新，非删除） | 每轮 | 未钉住的活跃账号按 `internal/validate` 的规则重算，写入与现值不同者；不撤销会话。按 id 游标推进，超预算时跨 tick 续扫 |
| `audit_logs` 超过保留期 | 90d | 审计日志属运维用途而非合规强制，故 90 天是**默认值**而非硬下限：可调大，也可收紧到 720h（30 天）的下限；低于下限启动时拒绝 |

`token_blacklist_outbox` 由 `sessionworker.TokenBlacklist` 自行清理，不重复接管。

### 9.2 备份策略

- PostgreSQL：每日全量备份（pg_dump），保留 30 天
- Redis：无需备份——所有 Key 均含 TTL，最长 24h（幂等性），丢失后自动冷启动，不影响数据正确性

---

## 10. API 设计

### 10.1 响应规范

- **标准端点**：统一响应信封 `{ "code": 0, "message": "ok", "data": {...} }`
- **OAuth 端点**：`/oauth/authorize` 成功/错误均使用 redirect response；`/oauth/token` 成功和错误均使用 RFC 6749 JSON 格式（成功另带 `Cache-Control: no-store`）；`/oauth/revoke` 使用 RFC 7009，成功固定 `200 OK` 空响应体，错误使用 OAuth JSON 格式。**例外**：`/oauth/authorize/consent` 是自有端点而非 RFC 定义端点，使用标准信封。
- **OIDC UserInfo 端点**：错误时 RFC 6750 格式 `{ "error": "invalid_token", "error_description": "..." }`，并附带 `WWW-Authenticate` Bearer 挑战头
- **OIDC Discovery / JWKS**：直接返回协议标准 JSON（`/.well-known/openid-configuration`、`/.well-known/jwks.json`）
- **健康检查**：直接返回 `{ "status", "db", "redis" }`
- **个人卡片公开端点**：`/card/{id}` 直接返回公开 profile 字段。**已下线**（顺序 ID 可枚举全站成员名单，隐私重设计中），重开后为 owner-only + 不可枚举标识

### 10.2 Base URL

`https://link.sast.fun/v2`

### 10.3 认证方式

`Authorization: Bearer <access_token>`（JWT EdDSA/Ed25519，1h 有效期）

### 10.4 完整端点列表

详见 [API 文档](API文档.md) 及 [OpenAPI 规范](openapi.yaml)。

---

## 附录 A：业务码速查

| 码段 | 类别 | 示例 |
| ------ | ------ | ------ |
| `0` | 成功 | — |
| `400xx` | 参数错误 | 40000 参数错误 / 40010 验证码错误 / 40020 邮箱域名不允许 |
| `401xx` | 认证错误 | 40100 未登录 / 40105 密码错误 / 40106 该邮箱尚未注册 |
| `403xx` | 权限错误 | 40300 无权限 / 40301 账号已注销 / 40302 非 SAST 企业飞书用户 |
| `404xx` | 资源不存在 | 40401 用户不存在 / 40402 OAuth 客户端不存在 |
| `409xx` | 资源冲突 | 40901 邮箱已注册 / 40903 第三方账号已绑定 / 40905 第三方邮箱绑定上限 |
| `422xx` | 业务校验失败 | 42201 密码长度不足 / 42202 新旧密码相同 |
| `429xx` | 频率限制 | 42900 请求过于频繁 |
| `500xx` | 服务端错误 | 50000 内部错误 / 50001 邮件发送失败 / 50002 对象存储上传失败 / 50003 数据库错误 |

## 附录 B：枚举值速查

| 枚举 | 值 |
| ------ | ----- |
| `user_role` | `freshman` / `member` / `manager` / `lecturer` / `admin` |
| `state` | `njupter` / `on_sast` / `retired_sast` / `is_deleted` |
| `department` | `software` / `media` / `electronics` / `office` / `liaison` / `publicity` / `competition` |
| `email_type` | `njupt_email` / `sast_email` |
| `login_method` | `github` / `lark` / `other_mail` |
| `client_type` | `first_party` / `third_party` |
| `college` | 贝尔英才学院 / 通信与信息工程学院 / 电光柔学院 / 集成电路科学与工程学院（产教融合学院）/ 计算机学院、软件学院、网络空间安全学院 / 自动化学院 / 人工智能学院 / 材料科学与工程学院 / 化学与生命科学学院 / 物联网学院 / 理学院 / 现代邮政学院、智慧交通学院 / 数字媒体与设计艺术学院 / 管理学院 / 经济学院 / 社会与人口学院、社会工作学院 / 外国语学院 / 教育科学与技术学院 / 波特兰学院 / 欧洲塞浦路斯学院 / 其他 |

## 附录 C：实现状态追踪

| 模块 | 状态 |
| ------ | ------ |
| Go 服务骨架 | 已完成 — 配置、PostgreSQL/Redis 连接、Gin router、结构化日志与健康检查 |
| 数据基础层 | 已完成 — V001–V007 SQL migrations、固定内置 `sast-link-web` first-party Client、token blacklist Outbox、baseline guard、persistence entities、Auth repositories 与 PostgreSQL 16 integration tests |
| 认证基础设施 | 已完成 — 单方案 argon2id 密码哈希（默认 m=19456KiB/t2，存量 pbkdf2-sha512-v1 只读验证 + 登录时重哈希迁移）、EdDSA（Ed25519）JWT/JWKS 与密钥轮换、opaque Refresh Token、PKCE-S256、统一 `openid/profile/email` scope（另有 `admin:read`/`admin:write` 管理 scope（仅 `third_party` 机密客户端可持有）与 `user:read`/`user:write` 自助 scope（无客户端类型约束，任何客户端可持有），均不产生 OIDC claim）、token-family rotation/replay、Redis 一次性状态/auth-state 缓存/登录失败计数与 fixed-window limiter |
| 内部会话业务 | 已完成 — 密码登录、Refresh Token rotation、登出、JWT middleware、当前用户资料查询、登录限流，以及登录 / 登出 / 刷新审计接入（刷新以 `outcome` 区分 `rotated` 与 `refresh_replayed`，后者即重放防御触发并级联撤销整个 token family） |
| 用户注册与密码管理 | 已完成 — 邮箱验证码注册、改密 / 重置密码、全量 Token 吊销、第三方邮箱绑定 |
| 用户资料管理 | 已完成 — 资料编辑（`PUT /user/profile`）、绑定列表、解绑（密码二次确认 + 唯一登录方式保护 + 60s 限流）、头像上传（`PUT /user/avatar`，腾讯云 COS + 内容审核，`STORAGE_*` 配置，未配置时返回 50002）。公开个人卡片 `GET /card/:id` 已下线（隐私重设计中）。**迁移资料补全标志（V010）**：`user.profile_needs_completion` 生成列 + 登录/注册/第三方登录/资料接口响应携带 `profile_needs_completion` / `incomplete_fields`（软提示，见 §4.9），管理台 `?needs_completion=true|false` 筛选 |
| OAuth/OIDC 业务 | 已完成 — 授权服务端（两段式 authorize / consent / token / revoke，PKCE-S256、授权码与 refresh 重放级联撤销）、同意页元数据（`GET /oauth/authorize/consent`，peek 暂存返回已验证 client_name / scopes / expires_in，防 consent URL 伪造应用名，按用户限流）、授权应用管理（`GET /oauth/grants` 列表 + `DELETE /oauth/grants/:client_id` 撤销：列表读 V009 长效 `oauth_grants` 表，consent 时与授权码同事务 upsert 且 retention 永不清理；撤销先切断该 user×client 全部活跃 token，再同事务删除授权记录与在途授权码，须重新同意）、OIDC Provider（discovery / JWKS / UserInfo / ID Token）、OAuth 客户端管理 endpoints（`GET`/`POST /admin/oauth-clients`、`PUT /admin/oauth-clients/:id`，服务端生成 `client_id`、注册期 redirect_uri 校验、内置客户端保护；更新侧 `grant_types` / `scopes` 可改，`client_type` 不可就地修改；能力收缩会回溯——收窄 scope 或新授予能力 scope 撤销该客户端存量 token，且 consent 与授权码兑换两处重校验 scope），以及第三方登录（GitHub / 飞书授权跳转与回调、`login_code` 交换、登录态绑定 `POST /user/identities/{github,lark}`、registration_state + oauth_state 双重校验的注册补全）。飞书以 `union_id` 作 `provider_id` 并校验 `tenant_key` 限 SAST 租户；回调重定向按精确匹配白名单校验；`oauth_state` / `registration_state` / `login_code` 三者均为 GetDel 一次性消费且 fail-closed。含跨层端到端集成测试（真实 PostgreSQL + Redis） |
| 管理后台 | 已完成 — OAuth 客户端管理、用户管理（分页列表 / 详情 / 更新 / 软删 / 恢复）、审计日志查询（含 best-effort 的 `user_name` 显示名）与概览统计（`GET /admin/stats`：账户聚合 / 客户端数 / 最近审计），读写分级鉴权（`GET /admin/users` 与详情开放 lecturer，其余 admin only），以及角色门叠加委派 scope 门（`admin:read`/`admin:write`，仅约束第三方委派 token，内置控制台 token 豁免）、委派管理的通用授予流程（控制台可为任意 `third_party` 客户端授予 admin scope，四道守卫基于合并状态判定，收窄/授予连带撤销 token，consent 与 code 兑换重校验 scope）与 `audit_logs.actor_client_id` 行为主体追溯，含跨层端到端集成测试（真实 PostgreSQL + Redis）。管理员自我保护：不可改自己的 role、不可注销自己、不可降权或注销最后一名活跃管理员（DB 事务内 advisory lock 串行化计数） |
| 其余运维接入 | 已完成 — 设备管理：`GET /user/devices` + `DELETE /user/devices/:id`（Redis ZSET + Hash，device_id 复用 token family_id，最多 5 台淘汰最旧，30d TTL；登录/注册登记、刷新更新 last_seen 不续期 TTL、登出删单台、改密/重置清空；设备读写 fail-open，登出指定设备的归属校验 fail-closed；按用户限流 `RATE_LIMIT_DEVICE_*`；审计 `logout_device`）。endpoint 限流已全量接入（见 §11）。数据保留清理已接入：由 `internal/worker/retention.go` 在 API 进程内按 ticker 执行，多实例用 advisory lock 协调；不用 pg_cron（生产库未装扩展，测试镜像亦无法加载），详见 §9.1 |
| 工单邮件通知 | 已完成 — 管理员可在设置中订阅「新工单」邮件并选择本账号已验证的接收邮箱（`GET/PUT /user/notification-settings`，V027）；校友建号与应用申请提交后由后台 worker 逐人发送，尽力而为无投递状态；应用申请审批结果邮件发给申请人登录邮箱（V028 投递状态、`notified` 过滤、手动重发） |

## 11. 实现顺序

- [x] Go 服务骨架（配置 / DB 与 Redis 连接 / Web 基础设施 / 健康检查）
- [x] 数据基础层（V001–V007 migrations / 内置 first-party Client / token blacklist Outbox / baseline / entities / repositories / integration tests）
- [x] 认证基础设施（单方案 argon2id 密码哈希（默认 m=19456KiB/t2，存量 pbkdf2-sha512-v1 只读验证 + 登录时重哈希）/ JWT + JWKS（EdDSA）/ Refresh Token / PKCE-S256 / scope / Redis auth-state 缓存 + limiter / token-family rotation）
- [x] 内部会话闭环（密码登录 / JWT middleware / Refresh rotation / 登出 / 当前用户资料 / 登录限流与审计）
- [x] 用户注册与密码管理（验证码 / 注册 / 改密 / 重置密码 / 第三方邮箱绑定）
- [x] 用户资料自助管理（资料编辑 / 绑定列表 / 解绑；公开个人卡片已下线，隐私重设计中）
- [x] 头像上传（腾讯云 COS + `STORAGE_*` 配置，≤1MB 且任一维 ≤4096，jpg/png/webp 魔数与解码校验，前端压缩后端只判不救，旧头像清理，按用户限流，审计 `upload_avatar`；未配置时端点返回 50002）
- [x] OAuth 登录（GitHub / 飞书 回调 + login_code 交换）
- [x] OAuth 绑定 / 解绑 + 注册补全（registration_state + oauth_state 双重校验流程）
- [x] 限流与防刷扩展（登录、验证码发信（邮箱 + IP 双键）、解绑、`/oauth/authorize`、`/oauth/token` + `/oauth/revoke`、`POST /auth/refresh`、`GET /oauth/{github,lark}`、`/oauth/exchange-code`、`POST /auth/register`、`GET /card/:id` 均已接入。全部按具名端点在 service 内生效，没有全局中间件——新增路由不会自动继承任何配额，必须显式声明。键的选择按端点实际承压对象而非一律按 IP：注册按 Register-Ticket（计量密码哈希成本的单位），解绑按 user，其余无认证端点只有 IP 可用。校园网 NAT 是这一取舍的主因——整栋楼共享一个出口 IP，按 IP 给注册设小额度等于全校每窗口只能注册数次。默认值按端点形状推定，尚未据真实流量校准）
- [x] 审计日志扩展（登录/登出/刷新、注册三步、改密与重置、邮箱与第三方绑定/解绑、资料修改、`oauth_authorize` / `oauth_token` / `oauth_revoke`、第三方登录与 `login_code` 交换、管理后台用户与客户端变更均已接入。Token 重放在两条路径上均以 `outcome: refresh_replayed` / `code_replayed` 落库，可单独检索——同一 action 同一错误码下，只有 outcome 能区分「令牌泄露并已级联撤销」与普通失败）
- [x] 头像内容审核（腾讯云 COS 图片审核，`STORAGE_AUDIT_ENABLED` 默认开启，fail-closed：审核服务不可用返回 50300 拒绝上传，敏感内容删除对象并返回 42203）
- [x] OAuth 2.1 授权服务端（两段式 authorize / consent / token / revoke + PKCE-S256 + 重放级联撤销）
- [x] OIDC Provider（discovery / JWKS / UserInfo / ID Token）
- [x] OAuth 客户端注册 API（`/admin/oauth-clients` 列表 / 注册 / 更新，打通第三方客户端创建入口与 `client_secret` 校验路径）
- [x] 管理后台用户管理与审计日志查询（用户列表 / 详情 / 更新 / 软删 / 恢复 / 审计日志）
- [x] 定时清理过期数据（Go retention worker，非 pg_cron；见 §9.1）
- [ ] 个人卡片端点（`GET /card/:id`）—— 曾实现后下线：顺序 ID 的公开 URL 可枚举全站成员名单。重开需 owner-only + 不可枚举标识（见 §4.14），handler / service / repository 代码保留待重设计
- [x] 设备管理（`GET /user/devices` / `DELETE /user/devices/:id`；device_id 复用 token family_id；Redis ZSET + Hash，5 台淘汰、30d TTL；登录/注册登记、刷新 last_seen、登出删单台、改密/重置清空；设备读写 fail-open，登出指定设备归属校验 fail-closed；按用户限流；审计 `logout_device`）
- [x] 迁移资料补全标志（V010 `profile_needs_completion` 生成列，软提示；登录/注册/第三方登录/资料响应带标志与待补全字段；管理台筛选跟进；SQL/Go 判定口径一致性测试）
- [x] 管理员建号 `POST /admin/users`（严格新建，可选直绑 `other_mail` 个人邮箱为登录身份；系统生成一次性初始密码仅响应返回一次；审计 `admin_user_create`）与忘记/重置密码开放给已绑定个人邮箱（请求路径、worker 与 reset 均按登录标识解析账号，验证码发到提交邮箱；不存在账号发送验证码时显式返回 40106）
- [ ] 测试、联调、上线
