# SAST Link v2 API 文档（兼容入口）

> 本文件保留用于兼容历史链接。新的 API 正文按调用场景拆分在 [`docs/api/`](api/README.md)，机器可读契约仍在 [`docs/openapi.yaml`](openapi.yaml)。
>
> 详细正文迁移地图：
>
> - 通用约定：[`api/conventions.md`](api/conventions.md)
> - 认证与密码：[`api/auth.md`](api/auth.md)
> - 用户、资料与设备：[`api/user.md`](api/user.md)
> - 身份绑定：[`api/identities.md`](api/identities.md)
> - OAuth/OIDC Provider：[`api/oauth-provider.md`](api/oauth-provider.md)
> - GitHub/Lark 登录：[`api/third-party-login.md`](api/third-party-login.md)
> - 管理后台：[`api/admin.md`](api/admin.md)
> - 校友申请：[`api/alumni.md`](api/alumni.md)
> - 健康检查：[`api/health.md`](api/health.md)
>
> 历史章节正文暂保留在 git 历史中。新增或修改接口时，应同时更新人类可读文档、OpenAPI 和相关测试。

- **Base URL**: `https://link.sast.fun/v2`
- **认证方式**: JWT Bearer Token（`Authorization: Bearer <access_token>`）
- **Content-Type**: 标准业务接口使用 `application/json`；OAuth Token/Revoke 使用 `application/x-www-form-urlencoded`
- **OAuth 2.1**: 授权端点使用 PKCE-S256，公开客户端无需 client_secret
- **OIDC**: 基于 OAuth 2.1 的 OpenID Connect Provider，scope 含 `openid` 时返回 ID Token
- **响应格式**: 标准业务接口使用标准化响应信封；OAuth/OIDC/健康检查等协议或直出端点见下方例外列表

---

## 标准化响应格式与业务码

### 响应信封

所有标准业务接口统一使用以下响应信封。直出响应例外完整列表见下文。

**成功响应**:

```json
{
  "code": 0,
  "message": "ok",
  "data": { ... }
}
```

**错误响应**:

```json
{
  "code": 40105,
  "message": "密码错误",
  "data": null
}
```

| 字段 | 类型 | 说明 |
| ------ | ------ | ------ |
| `code` | int | 业务状态码，`0` 表示成功，非 `0` 表示错误 |
| `message` | string | 可读的描述信息，成功时为 `"ok"`，错误时为具体错误原因 |
| `data` | object\|array\|null | 业务数据载荷，错误时为 `null` |

> 前文各端点示例中展示的响应体均为 `data` 载荷内容，实际响应均被信封包裹。

**直出响应例外**：

- `/oauth/authorize`：有三种出口，取决于浏览器是否已持有覆盖请求 scope 的 link session 授权：静默发码后直接 302 至客户端 `redirect_uri`（携带 `code` 与 `state`），或重定向至前端授权页（携带 `request_id`），或对已失效的请求重定向至授权页**错误形态**（携带 `error` / `error_description`，不带 `request_id`）。错误按可重定向性重定向至授权页或客户端 `redirect_uri`。详见 §5.1。
- `/oauth/token`：请求体为 `application/x-www-form-urlencoded`；成功和错误均使用 OAuth JSON 格式（RFC 6749），字段名使用 `scope`（单数）。
- `/oauth/revoke`：请求体为 `application/x-www-form-urlencoded`；遵循 RFC 7009，成功固定 `200 OK` 且响应体为空，错误使用 OAuth JSON 格式。
- `/userinfo`：成功直出 OIDC UserInfo claims；错误遵循 RFC 6750 Bearer Token 错误格式——token 被拒为 401 `invalid_token`（带挑战头），服务端自身故障（依赖不可用等）为 500 `server_error`（无挑战头），两者对客户端是相反指令：前者触发刷新/重新授权，后者只应稍后重试。
- `/.well-known/openid-configuration`：直出 OIDC Discovery JSON。
- `/.well-known/jwks.json`：直出 JWKS JSON。

`/oauth/authorize/consent` 是 SAST Link 自有端点而非 RFC 定义端点，**使用标准信封**，不在上述例外之列。

- `/health`：直出 `{ "status", "db", "redis" }`。
- `/metrics`：直出 Prometheus 文本格式指标，不鉴权（与 `/health` 同类），供监控拉取。

**OAuth 2.1 错误响应示例**：

```json
{
  "error": "invalid_grant",
  "error_description": "授权码已过期或已被使用"
}
```

### 业务码设计

业务码按 HTTP 状态码分段，5 位数字：`{HTTP状态}{序号}`。

#### 成功

| 业务码 | 说明 |
|--------|------|
| `0` | 成功 |

#### 参数错误（400xx）

| 业务码 | 说明 |
| -------- | ------ |
| `40000` | 请求参数错误（含缺少必要参数、参数格式错误） |
| `40010` | 验证码错误 |
| `40011` | 验证码已过期 |
| `40020` | 邮箱域名不允许（仅限 `@njupt.edu.cn` / `@sast.fun`） |
| `40022` | 邮箱前缀格式错误（`@njupt.edu.cn` 前缀须为学号样式：1 位字母 + 8 位数字，或纯 8 位数字） |
| `40021` | 人机校验未通过（Turnstile token 缺失、无效、已使用或 action 不符） |

> 参数类错误统一为 `40000`，不再细分「缺少参数」与「格式错误」：请求体解码是一次严格反序列化，缺字段与类型不符走同一条失败路径，拆成两个码只会让客户端依赖一个服务端无法稳定区分的差别。验证码发送超频返回 `42900`（与其他限流一致），不使用独立业务码。

#### 认证错误（401xx）

| 业务码 | 说明 |
| -------- | ------ |
| `40100` | 未登录（缺少或无效 Authorization Header） |
| `40101` | Access Token 已过期 |
| `40102` | Access Token 无效或已被撤销 |
| `40103` | Register-Ticket 无效或已过期 |
| `40104` | Bind-Ticket 无效或已过期 |
| `40105` | 密码错误（密码登录密码不匹配、修改密码旧密码校验失败） |
| `40106` | 该邮箱尚未注册（登录、找回密码发送验证码） |
| `40107` | login_code 无效或已过期 |
| `40108` | 刷新请求冲突（30s 宽限窗内被并发刷新，家族保留） |

#### 权限错误（403xx）

| 业务码 | 说明 |
| -------- | ------ |
| `40300` | 无权限。情形包括：角色不足（需 admin / manager / lecturer 角色，或 manager 试图写 admin 角色账号 / 授予 admin 角色）；token 打能力接口但无对应 scope（入口门 `该 Access Token 未携带管理接口所需的 scope` / `该 Access Token 未携带访问用户接口所需的 scope`）；路由级 scope 门未通过（`Access Token 缺少所需 scope`）；第三方 token 打严格内部接口（`该 Access Token 由第三方客户端签发，不可用于内部接口`） |
| `40301` | 账号已注销（`state = is_deleted`） |
| `40302` | 非 SAST 企业飞书用户 |

#### 资源不存在（404xx）

| 业务码 | 说明 |
| -------- | ------ |
| `40400` | 资源不存在 |
| `40401` | 用户不存在 |
| `40402` | OAuth 客户端不存在 |
| `40403` | 建号申请不存在 |

#### 资源冲突（409xx）

| 业务码 | 说明 |
| -------- | ------ |
| `40900` | 资源已存在 |
| `40901` | 邮箱已被注册 |
| `40902` | 学号已被占用 |
| `40903` | 第三方账号已被其他用户绑定 |
| `40904` | 该类型账号已绑定，不可重复绑定 |
| `40905` | 第三方邮箱绑定数量已达上限（2 个） |
| `40906` | 该学号已有待审的建号申请 |
| `40907` | 徽标已开启（客户端应展示现有徽标而非重试） |

#### 业务校验失败（422xx）

| 业务码 | 说明 |
| -------- | ------ |
| `42200` | 业务校验失败 |
| `42201` | 密码长度不足（最短 8 位） |
| `42202` | 新旧密码不能相同 |
| `42203` | 头像未通过内容审核 |
| `42204` | 申请已被处理（不能重复审批） |
| `42205` | 请先设置昵称再开启徽标 |

#### 频率限制（429xx）

| 业务码 | 说明 |
|--------|------|
| `42900` | 请求过于频繁，请稍后再试 |

返回 `42900` 时，响应可能附带 `Retry-After` 响应头，值为建议等待的整数秒（由剩余窗口向上取整，最小 `1`）。触发来源有两类：端点固定窗口限流，以及连续登录失败达到阈值后的账号锁定。客户端应优先按该头退避；头缺失时（例如剩余窗口无法确定）自行采用默认退避策略。

#### 服务端错误（500xx）

| 业务码 | 说明 |
| -------- | ------ |
| `50000` | 服务器内部错误 |
| `50001` | 邮件发送失败 |
| `50002` | 对象存储上传失败 |
| `50003` | 数据库错误 |

#### 服务暂不可用（503xx）

| 业务码 | 说明 |
|--------|------|
| `50300` | 服务暂不可用，请稍后重试 |
| `50301` | 建号申请通道暂不可用（人机校验未配置或不可达） |

`50300` 用于 fail-closed 依赖不可用场景：验证码、Register-Ticket、Bind-Ticket、OAuth 授权请求暂存等仅存于 Redis 的状态在 Redis 不可用时无法校验，服务端拒绝请求并返回 `50300`，客户端应提示用户稍后重试。头像内容审核服务（腾讯云 COS 图片审核）不可用时同样返回 `50300`：未审核的图片不放行，客户端应提示用户稍后重试。忘记密码发码端点在邮件投递队列满时同样返回 `50300`（投递已在积压，稍后重试是正确指令），客户端应提示稍后重试而非等待邮件。

`50301` 与 `40021` 必须区别对待，二者含义相反：`40021` 表示人机校验**跑过但没通过**，客户端应让用户重新完成验证后重试；`50301` 表示校验**根本没能进行**（未配置 `TURNSTILE_SECRET`，或 Cloudflare siteverify 超时/不可达），此时重做验证毫无意义，客户端应隐藏申请入口。把后者报成前者会让用户反复去解一个本来正常工作的验证组件。

免登录写端点在校验不可用时**拒绝而非放行**：`POST /alumni-requests` 是本服务唯一的未认证写入口，关掉人机校验只剩限流兜底，宁可短暂不可用。

> **`50300` 是本文档唯一不满足 `{HTTP状态}{序号}` 规则的业务码**：它对应两个 HTTP 状态。
>
> - **503**：本服务自身依赖不可用（Redis、COS 审核等），重试本服务有意义。
> - **502**：GitHub / 飞书等**第三方 provider** 不可用，出现在 `GET /oauth/{github,lark}/callback`、`POST /user/identities/{github,lark}` 上。此时本服务健康、请求也合法，故障在上游，返回 503 会误导客户端以为重试本服务能解决。
>
> 客户端不应假定 `50300` 必然是 503，两者都要按「稍后重试」处理。

OAuth 的 RFC 端点（`/oauth/authorize`、`/oauth/token`、`/oauth/revoke`、`/userinfo`）不使用上述业务错误码，改用 RFC 6749 / RFC 6750 的 `{error, error_description}` 格式，详见 §5。`/oauth/authorize/consent` 是 SAST Link 自有端点，沿用本表业务码。

密码派生有并发上限（`ARGON2_CONCURRENCY`，未设置时按 GOMAXPROCS 推导，1c1g=1），请求需排队等待槽位。若客户端在排队期间断开或超时，服务端放弃该次派生并返回 `50300`，且**不计入登录失败次数、不写入失败审计**——未完成的校验不构成密码错误的证据。

---

## 1. 认证（Auth）

### 1.1 发送注册验证码

```
POST /auth/register/send-code
```

**Request**:

```json
{
  "login_email": "b2404****@njupt.edu.cn"
}
```

**Response** `200`:

```json
{
  "message": "验证码已发送至邮箱",
  "expires_in": 300
}
```

**校验**: 邮箱域名必须为 `@njupt.edu.cn` 或 `@sast.fun`；`@njupt.edu.cn` 地址的前缀必须是学号样式（1 位字母 + 8 位数字，或纯 8 位数字），否则返回 `40022`。`@sast.fun` 前缀不限。

---

### 1.2 验证注册验证码

注册第一步：验证邮箱验证码，返回 Register-Ticket。

```
POST /auth/register/verify-code
```

**Request**:

```json
{
  "login_email": "b2404****@njupt.edu.cn",
  "code": "123456"
}
```

**Response** `200`:

```json
{
  "register_ticket": "reg_abc123def456...",
  "expires_in": 300
}
```

**说明**:

- Register-Ticket 存储在 Redis，有效期 5 分钟，一次性使用
- Ticket 内携带已验证的邮箱，第二步凭 Ticket 完成注册，无需再次传入 `login_email`
- 校验邮箱域名必须为 `@njupt.edu.cn` 或 `@sast.fun`；`@njupt.edu.cn` 地址的前缀必须是学号样式（1 位字母 + 8 位数字，或纯 8 位数字），否则返回 `40022`

---

### 1.3 完成注册

注册第二步：凭 Register-Ticket + 补充信息完成注册。

> **限流**：按 **Register-Ticket** 固定窗口限流（默认 5 次/5 分钟，`RATE_LIMIT_REGISTER_ATTEMPTS`），不按 IP。该配额限制的是成本：每个被接受的请求执行一次密码哈希派生（默认 argon2id m=19456KiB/t2），而 ticket 恰好代表「一个已验证邮箱」这一应被计量的单位。按 IP 限流会让校园网 NAT 后整栋楼共享一个计数桶，正是新生集中注册的流量形状。
>
> 限流检查排在**全部廉价校验之后**（密码长度、学院枚举、邮箱与学号占用），因此用户填错表单不消耗配额；同时排在 `registration_state` 消费**之前**，故被限流的请求既不消费 Register-Ticket 也不消费 `registration_state`，窗口恢复后可用同一 ticket 重试。窗口不得超过 Register-Ticket 的 5 分钟 TTL——否则窗口尚未恢复而 ticket 已过期，重试无从谈起——服务启动时校验这一约束。限流器故障时 fail-open（PRD §6.0），超限返回 `42900` 并带 `Retry-After`。

```
POST /auth/register
```

**Request**:

```json
{
  "register_ticket": "reg_abc123def456...",
  "password": "your_password",
  "name": "张三",
  "phone_number": "13800138000",
  "qq_number": "1234567890",
  "student_id": "B2404****",
  "college": "计算机学院、软件学院、网络空间安全学院",
  "major": "软件工程",
  "registration_state": "rs_abc123...",
  "oauth_state": "os_abc123..."
}
```

| 字段 | 必填 | 说明 |
| ------ | ------ | ------ |
| `register_ticket` | 是 | 注册验证码校验后获得的票据 |
| `password` | 是 | 密码，最短 8 位 |
| `name` | 是 | 姓名（仅汉字与间隔号 `·` 及其常见变体，规则见 §3.0 说明） |
| `phone_number` | 是 | 手机号 |
| `qq_number` | 是 | QQ 号 |
| `student_id` | 是 | 学号 |
| `college` | 是 | 学院，枚举值见附录 A |
| `major` | 是 | 专业 |
| `registration_state` | 否 | 第三方 OAuth 回调下发的注册暂存令牌（Redis 一次性消费），内含 provider + identity_data + oauth_state |
| `oauth_state` | 否 | 原始 OAuth 授权 state 参数（CSRF 校验值），需与 registration_state 内暂存值匹配 |

**Response** `201`:

```json
{
  "access_token": "eyJhbGciOiJFZERTQSIs...",
  "refresh_token": "rt_abc123...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "user": {
    "id": 1,
    "login_email": "b2404****@njupt.edu.cn",
    "name": "张三",
    "role": "freshman",
    "state": "njupter",
    "email_type": "njupt_email",
    "created_at": "2026-05-28T12:00:00Z",
    "profile_needs_completion": false,
    "incomplete_fields": []
  }
}
```

**说明**: Register-Ticket 已包含验证过的邮箱，无需再次传入 `login_email`；密码最短 8 位；注册成功后自动签发 Token，无需单独登录。

`registration_state` + `oauth_state` 为可选字段，来自第三方 OAuth 回调（GitHub / 飞书）的无绑定分支。两者**必须同时提供或同时省略**，只给一半返回 `40000`。传入双值时：GetDel 一次性消费 `registration_state`，比对其中暂存的 `oauth_state` 与请求传入值，匹配后在**同一事务内**创建账号、资料、第三方绑定与首个会话——注册即绑定是一个原子结果，不会出现建号成功而绑定缺失的中间态。

双重校验的意义：`registration_state` 单独泄露（被分享的 URL、日志、referrer）不足以兑换，还需要与之配对的 `oauth_state`。两者都由回调重定向下发到注册补全页——发起登录的那个页面已被跳转到 provider 时卸载，前端无从自行保留 `oauth_state`。校验失败时 `registration_state` 已被消费且不可重试（该对值已被提交并失败，留活会让持有泄露值的攻击者继续枚举 state）。`registration_state` 只能用于新建账号，**不可**用于给已存在账号追加绑定——后者只能走 §4.2 / §4.3 的登录态接口。

未配置第三方 provider（`OAUTH_*_ENABLED` 均为 false）时传入这对字段返回 `40000`；Redis 不可用时返回 `50300` 而非降级为无绑定注册。

**错误码**: 400xx（参数错误、`registration_state` 无效/已过期/与 `oauth_state` 不匹配/只提供其中一个）、40020（邮箱域名不允许）、40022（邮箱前缀格式错误）、40103（Register-Ticket 无效或已过期）、40901（邮箱已被注册）、40902（学号已被占用）、40900（其他唯一性冲突）、42201（密码长度不足）、50300（`registration_state` 存储不可用）

Register-Ticket 在建号成功后才消费。返回 40901/40902/40900 时 ticket 仍然有效，客户端可修正对应字段用同一 ticket 重试，不必重新发送验证码。`registration_state` 的消费排在这些可拒绝校验**之后**，因此邮箱或学号冲突同样不会消耗它，带 OAuth 双值的请求可以用同一对值重试；只有走到双重校验本身才会消费（无论匹配与否）。

---

### 1.4 密码登录

```
POST /user/login
```

> **限流**：按 **调用者 IP** 固定窗口限流（默认 500 次/15 分钟，`RATE_LIMIT_LOGIN_RPM` / `RATE_LIMIT_LOGIN_WINDOW`）。校园网 NAT 后多个用户共享同一出口 IP，因此该上限故意宽松；真正的账号防护是下面的登录失败锁定（`LOGIN_FAILURE_LIMIT`）。限流器故障时 fail-open（PRD §6.0），超限返回 `42900` 并带 `Retry-After`。
>
> 登录失败次数（`LOGIN_FAILURE_LIMIT`，默认 10 次/15 分钟）达到上限后，该账号会被锁定至窗口结束，返回 `42900`（与 IP 限流同码，见 §2 429xx）。锁定按账号计数，限流按 IP 计数，但两者对客户端呈现为同一业务码，只能靠 `Retry-After` 退避、无法区分来源。

**Request**:

```json
{
  "login_email": "b2404****@njupt.edu.cn",
  "password": "your_password"
}
```

**Response** `200`:

```json
{
  "access_token": "eyJhbGciOiJFZERTQSIs...",
  "refresh_token": "rt_abc123...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "user": {
    "id": 1,
    "name": "张三",
    "login_email": "b2404****@njupt.edu.cn",
    "role": "freshman",
    "state": "njupter",
    "email_type": "njupt_email",
    "created_at": "2026-05-28T12:00:00Z",
    "profile_needs_completion": false,
    "incomplete_fields": []
  }
}
```

**说明**:

- 教育邮箱（`@njupt.edu.cn` / `@sast.fun`）查 `user.login_email` 后验证 `user.password`
- 第三方邮箱查 `identities` 表 `provider = 'other_mail'` 的 `provider_id` 反查 `user_id`，同样验证 `user.password`
- 所有密码登录共用同一套密码（`user.password`），第三方邮箱仅作为登录标识
- `profile_needs_completion` / `incomplete_fields`：旧库迁移账号的资料补全提示，详见 §3.0

**错误码**: 400xx（参数错误）、40105（密码错误）、40106（该邮箱尚未注册）、40301（账号已注销）、429xx（频率限制与登录锁定）；不存在账号的尝试同样计入失败锁定（按邮箱维度计数）

---

### 1.5 刷新 Token

```
POST /auth/refresh
```

> **限流**：按调用方 IP 固定窗口限流（默认 300 次/60s，`RATE_LIMIT_REFRESH_RPM` / `RATE_LIMIT_REFRESH_WINDOW`）。本端点无认证且每次调用执行多条 DB 语句（查 token、查用户、轮换事务），不限流则单一来源可以零成本放大数据库负载。限流检查排在 token 哈希与查库**之前**——限流器若排在它要保护的工作之后就失去意义。与 `/oauth/token` 同为 300 次/60s 一档。限流器故障时 fail-open（PRD §6.0），超限返回 `42900` 并带 `Retry-After`。

**Request**:

```json
{
  "refresh_token": "rt_abc123..."
}
```

> `refresh_token` 可省略：为空时从 httpOnly 会话 cookie（`sl_session`，登录/刷新时下发）读取 refresh token。这是新开标签页 bootstrap 会话的路径——新 tab 没有 sessionStorage 里的 token，但浏览器会带同源 cookie。
>
> 请求体必须为 `Content-Type: application/json` 的 JSON 对象；省略 refresh_token 时发送空对象 `{}`（0 字节空 body 会被拒，返回 400）。

**Response** `200`:

```json
{
  "access_token": "eyJhbGciOiJFZERTQSIs...",
  "refresh_token": "rt_new_abc456...",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

**说明**:

- Refresh Token 旋转机制 — 每次使用后旧 token 立即撤销，下发新 token；同时通过 `Set-Cookie` 更新 `sl_session` cookie，保持其与最新 refresh token 同步
- `40108`（刷新请求冲突）出现在多 tab 并发冷启动：同一 cookie 的 refresh token 已被兄弟请求在 30s 宽限窗内轮换，家族保留。客户端应**重读当前 cookie 后重试一次**（此时 cookie 已携带赢家的新 token），不要拿同一枚旧 token 无限重试——超过 30s 宽限窗仍用旧 token 会按真重放处理并撤销整个家族（连带赢家会话）
- 被用户级批量撤销（改密/重置、管理员改 role、账号注销）切断的会话**不走** `40108`/重放分支：token 行记录了撤销原因（V018 `revoked_reason`），下一次刷新直接返回 `40102`，审计记为 `refresh` / `session_revoked`（detail 带具体 `revoked_reason`，包括服务预读后、轮换事务内才发现撤销的并发情形）而非 `refresh_replayed`——管理员编辑不再伪装成重放攻击，告警而不再污染。30s 宽限窗对这类撤销同样不适用：家族已死，宽限窗内的 `40108` 重试只会无限循环
- 账号已注销（`40301`）时，**cookie 来源**的刷新返回 `401`（错误码仍是 `40301`）而非 `403`：前端只在刷新以 401 结束时清会话并跳登录，已注销的账号必须让标签页脱离死会话壳。请求体携带 `refresh_token` 的调用保持 `403`——调用方已在带内认证，应当得到准确的账号状态
- 此端点用于内部登录（密码/第三方）的 token 刷新；OAuth 客户端刷新请使用 `POST /oauth/token`（grant_type=refresh_token）

---

### 1.6 登出

```
POST /auth/logout
```

**Headers**: `Authorization: Bearer <access_token>`

**Request**:

```json
{
  "refresh_token": "rt_abc123..."
}
```

> `refresh_token` 已不再参与登出，可省略：服务端按当前 access_token 所属的会话 family 撤销，请求体里的 `refresh_token` 字段被忽略。登出成功后服务端清掉 httpOnly 会话 cookie（`Set-Cookie: sl_session=; Max-Age=0`）。
>
> 登出使用**过期宽容认证**：access token 已过期（1h TTL 后）但签名有效时仍能登出——按其会话 family 撤销并清 cookie 返回成功；会话的 access 行已不存在或已撤销时同样幂等清 cookie 返回成功（`40102`）。缺失 Authorization Header 返回 `40100`（未登录）；伪造或签名无效的 token 返回 `40102`。
>
> 会话 cookie 是**浏览器级**的（同一浏览器的所有标签页共享）：单个标签页登出会清掉它，但不影响其他标签页 `sessionStorage` 里的凭据——它们下次刷新会通过 `/auth/refresh` 自动重建 cookie。因此「在一处登出，本浏览器其他标签页仍保有 session 直到其 token 过期」是预期行为。

**Response** `200`:

```json
{
  "message": "已登出"
}
```

**说明**: 撤销当前 access_token（jti）及整条 refresh_token family；同时清掉 httpOnly 会话 cookie。

---

### 1.7 修改密码

```
POST /auth/change-password
```

**Headers**: `Authorization: Bearer <access_token>`

**Request**:

```json
{
  "old_password": "old_password",
  "new_password": "new_password"
}
```

**Response** `200`:

```json
{
  "message": "密码修改成功"
}
```

**说明**: 新密码最短 8 位；修改成功后撤销该用户所有 token family，需重新登录。若新密码与旧密码相同，返回 42202。

**错误码**: 400xx（参数错误）、40105（密码错误）、42201（密码长度不足）、42202（新旧密码相同）

---

### 1.8 发送重置密码验证码

```
POST /auth/forgot-password/send-code
```

**Request**:

```json
{
  "login_email": "b2404****@njupt.edu.cn"
}
```

**Response** `200`:

```json
{
  "message": "重置密码请求已受理",
  "expires_in": 300
}
```

**说明**: 邮箱未注册时返回 `40106`（该邮箱尚未注册）。存在的账号仍为异步受理：响应只表示请求已入队，不表示邮件已经送达。服务端把请求放入有界内存队列；队列满时返回 `50300`（客户端提示稍后重试，而非等待邮件），进程重启时在途任务丢失、邮件依赖失败时投递不确认，用户可在限流窗口后重试。

`login_email` 可以是账号的主登录邮箱，也可以是已绑定为该账号 `other_mail` 身份的个人邮箱（例如管理员建号时直绑的邮箱，见 §6.2.1）。请求路径与 worker 均按登录标识解析账号，验证码发到本次提交的这个地址。毕业成员的主登录邮箱如果已不可用，可用绑定的个人邮箱自助重置密码。

**错误码**: 400xx（参数错误）、40106（该邮箱尚未注册）、429xx（频率限制）

---

### 1.9 重置密码

```
POST /auth/reset-password
```

**Request**:

```json
{
  "login_email": "b2404****@njupt.edu.cn",
  "code": "123456",
  "new_password": "new_password"
}
```

**Response** `200`:

```json
{
  "message": "密码重置成功，请重新登录"
}
```

**说明**: 新密码最短 8 位。若新密码与旧密码相同，返回 42202。`login_email` 字段与发送验证码一致，也接受已绑定的 `other_mail` 个人邮箱身份（§1.8）。

改密与重置密码在同一事务内写入新密码哈希、递增 `token_version`、并撤销该用户全部活跃 Access / Refresh Token。同时作废该用户尚未兑换的 OAuth 授权码：授权码是一张还没花出去的凭证，Token 端点签发时会现读用户行上的 `token_version`，因此一张跨过重置动作的授权码兑换出来的会话会带着新的 `token_version`，中间件照单全收。只撤销 token 不撤销授权码，会在「怀疑被入侵而重置密码」的场景留下一个等于授权码 TTL 的窗口。

**错误码**: 400xx（参数错误）、40106（该邮箱尚未注册）、40301（账号已注销）、42201（密码长度不足）、42202（新旧密码相同）

---

## 2. 第三方 OAuth 登录

> 注意本章描述的「SAST Link 作为 OAuth *客户端*」方向，与第 8 章「SAST Link 作为 OAuth *Provider*」方向相反。
>
> **provider 开关**：GitHub 与飞书各由 `OAUTH_GITHUB_ENABLED` / `OAUTH_FEISHU_ENABLED` 独立控制，未启用的 provider 路由仍然注册，调用返回 `40000`（不支持的第三方登录方式）而非 `404`。启用某个 provider 时其 client id / secret / redirect_uri 均为必填，飞书还必须提供 `OAUTH_FEISHU_TENANT_KEY`——留空会关闭租户校验，接受任意飞书企业的用户。
>
> **回调重定向白名单**：`OAUTH_LOGIN_REDIRECTS` 以精确匹配校验回调可返回的前端地址，不支持前缀匹配。回调会把 `login_code` 交给它重定向到的地址，前缀规则会让 `https://link.sast.fun.evil.test` 也通过。不在白名单内的 `redirect` 返回 `40000`。失败的回调重定向到 `OAUTH_LOGIN_ERROR_REDIRECT`，携带 `?error=&error_description=&provider=`（`provider` 取 `github`/`lark`，供错误页渲染一键重新发起该 provider 的登录）；该项留空时改为返回标准信封。state 失效/校验失败类文案为面向用户的行动指引（如「登录已中断，请重新发起登录」）而非描述性文案。
>
> **限流**：`GET /oauth/{github,lark}` 按调用方 IP 固定窗口限流（默认 300 次/60s，`RATE_LIMIT_OAUTH_LOGIN_RPM`）。两者与 §8.3 的 `/oauth/authorize` 形状相同——无认证、每次调用写一个带 TTL 的 Redis 键——故采用同一档配额。限流在解析 provider **之前**生效，因此被禁用的 provider 那条仍返回 `40000` 的路由也不是无成本探测面。`GET /oauth/{github,lark}/callback` 另有**独立**的 per-IP 配额（默认 120 次/60s，`RATE_LIMIT_OAUTH_CALLBACK_RPM`）：callback 是公开入口，扫描与 state 重放都打在这里，而 authorize 的配额管不到它，每次无效调用仍要读一次 state 并写一条审计。限流在读取 state **之前**生效，被限流的请求不消费 state、不写审计、不调用 provider。阈值刻意高于其他名额：出口 NAT 后每个用户每次登录只发一次 callback，配额定得太低会一次性锁死整个宿舍或社团；它刹住的是单一来源重放，**挡不住多 IP 分布式洪峰**——后者要靠边缘层，因为每个来源的成本本来就不高。`POST /oauth/exchange-code` 按 IP 限流（默认 300 次/60s，`RATE_LIMIT_EXCHANGE_CODE_RPM`），且检查排在空 `code` 校验之前——调用方控制输入，先直接拒空会让每次猜测一次 Redis GetDel 的昂贵路径保持敞开。被限流的请求不消费 `login_code`：否则触发限流即可销毁他人活跃凭证。`POST /oauth/lark/app-code` 同样按 IP 限流（与 `RATE_LIMIT_OAUTH_CALLBACK_RPM` 同档、独立桶）：每次被接受的调用消耗一次飞书侧兑换与若干 Redis 写，与 callback 同成本，但两条入口互不挤兑。限流排在 provider 兑换之前，被限流的请求不触达 provider。四处均 fail-open（PRD §6.0），超限返回 `42900` 并带 `Retry-After`。
>
> **PKCE 绑定**（RFC 7636，强制）：`GET /oauth/{github,lark}` 必须携带 `code_challenge`（S256 摘要，43 位 base64url）与 `code_challenge_method=S256`，缺失、格式错误或方法不符返回 `40000`。发起页先生成 verifier（43..128 字符，`[A-Za-z0-9-._~]`）暂存 sessionStorage，challenge 随请求进入 state；回调签发的 `login_code` 与该 challenge 绑定存储，`POST /oauth/exchange-code` 必须携带 `code_verifier`，`S256(verifier)` 与签发时的 challenge 不匹配返回 `40107`——与 login_code 无效同码同文案，且 code 已随之消费作废。`POST /oauth/lark/app-code` 的 body 同样必须携带 `code_challenge`（同一规则）。动机：`login_code` 经回调 URL query 下发，`Referer`、浏览器历史、日志都是泄漏面；verifier 只存在于发起页的 sessionStorage，不进任何 URL，泄漏的 code 因此无法兑换，也无法通过重试爆破（每次失败的验证都已烧掉 code）。

> **登录 CSRF 防护**（OAuth 2.0 §10.12）：`GET /oauth/{github,lark}` 响应同时下发 `sl_oauth_state` cookie（HttpOnly、SameSite=Lax、值为 `state` 的 SHA-256 摘要、Path/Secure 与 `sl_session` 相同、有效期与 state TTL 一致）。回调要求浏览器携带与 `state` 匹配的该 cookie，缺失或不匹配按 state 无效处理（重定向到错误页）；state 单次消费，回调结束后 cookie 即清除。**例外——provider 网络故障**：出站调用 GitHub/Lark 超时或不可达（区别于 provider 拒绝 code）时，已消费的 state 会被写回 Redis（剩余寿命上限 2 分钟，取 state TTL 与 2 分钟的较小者），配对 cookie 同步保留：callback 是可被刷新/重发的 GET，而故障期间的重试命中已消费 state 时只会看到「state 无效或已过期」，把网络抖动伪装成登录会话问题。写回后的重试能完整重走 exchange——code 在 provider 侧单次使用，若首次请求实际已到达 provider，重试得到 `bad_verification_code`，走正常的「重新发起登录」分支；CSRF 防护不受影响（cookie 仍绑定发起授权的浏览器）。出站调用另有一次 250ms 退避重试，仅针对传输层错误与 provider 5xx（4xx 与 code 被拒不重试）；单次 I/O 超时从 10s 收紧到 4s，重试后的最坏总时长低于原单次。

### 2.1 GitHub 登录

```
GET /oauth/github?code_challenge=<S256摘要>&code_challenge_method=S256
```

重定向至 GitHub OAuth 授权页。

---

### 2.2 GitHub 回调

```
GET /oauth/github/callback?code=...&state=...
```

**Response** `302` 重定向至前端。

**处理分支**:

- 已有绑定 → 签发一次性 `login_code`（Redis，60s），302 重定向至前端 `?code=<login_code>`
- 无绑定 → 生成 `registration_state`（Redis，15min，暂存 provider + provider_id + identity_data + oauth_state），302 重定向至注册补全页 `?registration_state=<registration_state>&oauth_state=<oauth_state>&provider=github&name=<login>&avatar=<url>`

---

### 2.3 飞书登录

```
GET /oauth/lark?code_challenge=<S256摘要>&code_challenge_method=S256
```

重定向至飞书 OAuth 授权页。

---

### 2.4 飞书回调

```
GET /oauth/lark/callback?code=...&state=...
```

**Response** `302` 重定向至前端。

**约束**: 仅限 SAST 企业内飞书用户。

**处理分支**:

- 已有绑定 → 签发一次性 `login_code`（Redis，60s），302 重定向至前端 `?code=<login_code>`
- 无绑定 → 生成 `registration_state`（Redis，15min，暂存 provider + provider_id + identity_data + oauth_state），302 重定向至注册补全页 `?registration_state=<registration_state>&oauth_state=<oauth_state>&provider=lark&name=<name>&avatar=<url>`
- 非 SAST 企业用户 → 拒绝，提示「仅限 SAST 成员登录」

---

### 2.5 飞书客户端内免登

```
POST /oauth/lark/app-code
```

飞书客户端内嵌网页（H5）的免登录入口。前端在飞书客户端内通过 JSSDK 调用 `tt.requestAccess`（客户端 <6.9.0 或 JSSDK 过旧时回退 `tt.requestAuthCode`）拿到一次性预授权 code（3 分钟、单次使用），POST 给本端点，后端兑换出用户身份后与 §2.4 回调走同一套分支与同一道租户闸门。普通浏览器不受影响：检测不到 `window.h5sdk` 时仍走 §2.3 授权页流程。

**Request**:

```json
{
  "code": "1d34ef4fdfdf12332fffd",
  "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
}
```

**Response**（已绑定，`bound=true`）：字段与 §2.4 回调 302 的 query 参数一一对应，`login_code` 续走 §2.6 兑换会话。

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "bound": true,
    "login_code": "lc_abc123...",
    "provider": "lark"
  }
}
```

**Response**（未绑定，`bound=false`）：前端跳注册补全页，提交 `POST /auth/register` 时同时携带 `registration_state` 与 `oauth_state`（双绑定校验与 §2.4 相同；此处的 `oauth_state` 由本端点签发，无需前端另行获取）。`name`/`avatar` 为预填提示。

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "bound": false,
    "registration_state": "rs_...",
    "oauth_state": "os_...",
    "provider": "lark",
    "name": "张三",
    "avatar": "https://..."
  }
}
```

**约束**：

- 仅限 SAST 企业内飞书用户（`40302`），与 §2.4 同一租户闸门；`union_id` 与 §2.3/§2.4 一致，已有飞书绑定的账号在两条入口间互通，无需重复绑定
- 预授权 code 被飞书拒绝（已使用/过期）→ `40000`「第三方授权码无效或已过期」
- 注册补全仍受注册侧全部约束（邮箱域名白名单与前缀规则 `40020`/`40022` 等）
- 按 IP 固定窗口限流：默认 120 次/60s（`RATE_LIMIT_OAUTH_CALLBACK_RPM` 同档配额、独立桶）

**飞书侧前置配置**（非本服务代码）：同一自建应用加「网页应用」能力并配置桌面/移动端主页 URL；`tt.requestAccess` 传 `scopeList: []`（仅授予「获取登录用户信息」，无需新申请 API 权限）；`requestAccess`/`requestAuthCode` 无需网页应用鉴权（JSSDK 鉴权）。前端接入要点：

```js
const base64url = bytes => btoa(String.fromCharCode(...bytes))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function beginLarkLogin() {
  // 在请求一次性飞书 code 之前准备证明；不要把 verifier 放进 URL。
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = base64url(new Uint8Array(digest));
  sessionStorage.setItem('oauth_pkce_verifier', verifier);
  const submitCode = ({code}) => api.post('/oauth/lark/app-code', {
    code, code_challenge: challenge,
  });
  tt.requestAccess({
    appID, scopeList: [],
    success: submitCode,
    fail: ({errno}) => {
      if (errno === 103) callRequestAuthCode(submitCode); // 旧 SDK 封装复用同一成功回调
    },
  });
}

if (window.h5sdk) {
  window.h5sdk.ready(() => { void beginLarkLogin(); });
} else {
  // 普通浏览器也先生成 verifier/challenge，再走 §2.3 的带参数授权 URL。
}
```

`callRequestAuthCode(onSuccess)` 表示应用对旧 SDK 的封装，两条 SDK 路径必须复用同一个 challenge 和成功回调。示例只发起免登；收到 `login_code` 后，按 §2.6 从 `sessionStorage` 取回本次 verifier，随 `code_verifier` 兑换，并在成功或终止本次登录后清理。畸形 challenge 在调用飞书前返回 `40000`，不消耗飞书 code。


---

### 2.6 交换登录码

用 OAuth 回调中的一次性 `login_code` 换取 token。

回调本身不返回 Token：它是一个到前端的 302，Token 出现在查询串里会进入浏览器历史与 `Referer` 头，因此投递一次性 `login_code`（60s），由本端点兑换。本端点**不需要**登录态——兑换 code 正是取得会话的方式。

`login_code` 为 GetDel 一次性消费，并发兑换同一 code 只有一个成功。账号状态在兑换时**重新校验**：code 有 60s 寿命，这期间被注销的账号不得凭它取得会话，返回 `40301`。

```
POST /oauth/exchange-code
```

**Request**:

```json
{
  "code": "lc_abc123...",
  "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
}
```

`code_verifier` 为发起登录时（§2.1 / §2.3 / §2.5）生成并暂存的 RFC 7636 verifier。缺失或验证失败返回 `40107`（与 login_code 无效同码同文案——不给持有泄漏 code 的一方区分「code 活着但 verifier 错」的预言机），且失败的验证同样烧掉该 code（GetDel 先于验证发生），不可重试爆破。

**Response** `200`:

```json
{
  "access_token": "eyJhbGciOiJFZERTQSIs...",
  "refresh_token": "rt_abc123...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "user": {
    "id": 1,
    "name": "张三",
    "login_email": "b2404****@njupt.edu.cn",
    "role": "freshman",
    "state": "njupter",
    "email_type": "njupt_email",
    "created_at": "2026-05-28T12:00:00Z",
    "profile_needs_completion": true,
    "incomplete_fields": ["name", "phone_number", "qq_number", "major"]
  }
}
```

**说明**: `login_code` 存储在 Redis，有效期 60 秒，一次性使用；交换成功后立即删除。签发的会话与密码登录完全一致（同一内置客户端、同一 `openid profile email` scope），第三方登录不因此更高或更低权限。

`user` 对象同样带 `profile_needs_completion` / `incomplete_fields`（§3.0）。上例故意展示 `true` 的情形：旧库迁移账号大多通过 GitHub / 飞书登录，这条路径是补全引导的主要入口。

**错误码**: `40000`（`code` 缺失、未知字段或 Content-Type 非 JSON）、`40107`（`login_code` 无效或已过期）、`40301`（账号已注销）、`40401`（用户不存在）、`50300`（Redis 不可用，fail-closed）、`50000`（服务器内部错误）

---

## 3. 用户资料（Profile）

### 3.0 资料补全标志（旧库迁移账号）

旧数据库迁移过来的账号，部分必填字段带着当前写入路径不会接受的值。两个只读字段把这个事实暂露给前端，以便引导用户补全：

| 字段 | 类型 | 语义 |
| ---- | ---- | ---- |
| `profile_needs_completion` | `bool` | 仍有必填字段为空、超长、含控制字符，`name` 含字符集规则（汉字 + 间隔号）之外的值，或 `name` 等于 `student_id` |
| `incomplete_fields` | `string[]` | 待补全的字段名，取值为 `name` / `phone_number` / `qq_number` / `major`；无待补全时为 `[]`（**不是** `null`） |

**出现位置**：密码登录（§1.4）、完成注册（§1.3）、交换登录码（§2.6，GitHub / 飞书登录）的 `user` 对象，以及 `GET`/`PUT /user/profile`（§3.1 / §3.2）的顶层。登录响应就带着它，所以前端无需额外请求即可判定是否跳转补全页。

**语义边界**：

- **纯提示，不影响任何正常路径**。没有任何端点会因为 `profile_needs_completion = true` 而拒绝请求，登录、刷新、OAuth 授权均不受影响。重定向完全由前端自行决定。
- 不是权限输入，不参与任何鉴权判断。
- 只读。该列是 PostgreSQL 生成列（V010 初建 / V015、V016 重建），用户通过 `PUT /user/profile`（§3.2）补齐字段后自动转为 `false`，无专门的「确认已补全」接口。判定与写路径的拒绝形状完全对齐：任何被 `PUT /user/profile` 拒绝的值（空白 / 超长 / C0/C1 控制字符，`name` 另有字符集规则与学号重名——**字符集规则与前端口径一致**：仅汉字与间隔号 `·` 及其常见变体（U+00B7 / U+30FB / U+FF65 / U+2027 / U+0387），即注册与编辑表单的 `realNameSchema`，后端全部写 `name` 的入口同规则拒绝）都会让对应字段留在 `incomplete_fields` 里，因此待补全账号总是能凭页面提示找到并修掉不可用值（旧版只判空白与学号重名，带控制字符的脏字段会从提示里消失，补完其他字段后该列翻回 `false`，残渣永久留存；再往前一版连字符集之外的 `"AAA"` 这类名字都不标记，编辑被整表单校验锁死且无引导）。
- **NOT NULL 自助字段一视同仁**：`name` / `phone_number` / `qq_number` / `major` 四个用户可自助补的必填字段只要为空（含纯空白）即触发提示。旧库无 `qq_number` 字段，迁移账号此列全空，老用户首次登录会被要求补全一次正是引导式补全的目的。
- **不包含 `college`**：`其他` 是合法枚举值，无法区分「迁移默认值」与「用户真实选择」，否则会产生用户无法消除的提示。`student_id` / `login_email` / `password` 是标识或凭据而非资料字段，不在补全范畴。
- `name` 与 `student_id` 的比较**忽略大小写**：迁移数据中同时存在 `B24040525` 与 `b24040525` 两种形式。
- 判空口径与 `PUT /user/profile` 完全一致（含 NBSP、U+3000 等 Unicode 空白），因此不会出现「提示已完成但提交被拒」或反之的死循环。

管理侧可见性见 §6.1（`needs_completion` 筛选）与 §6.2。

---

### 3.1 获取当前用户信息

```
GET /user/profile
```

**Headers**: `Authorization: Bearer <access_token>`

**Response** `200`:

```json
{
  "id": 1,
  "name": "张三",
  "login_email": "b2404****@njupt.edu.cn",
  "role": "freshman",
  "state": "njupter",
  "email_type": "njupt_email",
  "phone_number": "13800138000",
  "qq_number": "1234567890",
  "student_id": "B2404****",
  "college": "计算机学院、软件学院、网络空间安全学院",
  "major": "软件工程",
  "profile_needs_completion": false,
  "incomplete_fields": [],
  "profile": {
    "nickname": "张三",
    "department": "software",
    "intro": "自我介绍",
    "email": "display@example.com",
    "avatar": "https://cos.example.com/avatar/1.jpg",
    "blog_url": "https://blog.example.com",
    "github_url": "https://github.com/example",
    "created_at": "2026-05-28T12:00:00Z",
    "updated_at": "2026-05-28T12:00:00Z"
  },
  "identities": [
    {
      "id": 1,
      "provider": "lark",
      "provider_id": "on_xxx",
      "identity_data": { "name": "张三", "avatar_url": "...", "open_id": "ou_xxx", "union_id": "on_xxx" },
      "token_expires_at": "2026-05-28T14:00:00Z",
      "created_at": "2026-05-28T12:00:00Z",
      "updated_at": "2026-05-28T12:00:00Z"
    },
    {
      "id": 2,
      "provider": "github",
      "provider_id": "145339646",
      "identity_data": { "login": "github_username" },
      "token_expires_at": null,
      "created_at": "2026-05-28T12:00:00Z",
      "updated_at": "2026-05-28T12:00:00Z"
    }
  ],
  "created_at": "2026-05-28T12:00:00Z",
  "updated_at": "2026-05-28T12:00:00Z"
}
```

> `profile.email` 为对外展示邮箱；登录邮箱为顶层的 `login_email`，第三方登录邮箱在 `identities` 表中。

---

### 3.2 更新当前用户个人信息

```
PUT /user/profile
```

**Headers**: `Authorization: Bearer <access_token>`

更新当前登录用户可自助维护的个人信息。未传字段保持不变；`login_email`、`role`、`state`、`email_type`、`student_id` 等身份与权限字段不可通过此接口修改，传入未知字段（含 `student_id`）返回 `40000`——修改学号只能由管理员在 `PUT /admin/users/:id` 完成（§6.3）。

**Request**（所有字段均可选，至少传一个）:

```json
{
  "name": "张三",
  "phone_number": "13800138000",
  "qq_number": "1234567890",
  "college": "计算机学院、软件学院、网络空间安全学院",
  "major": "软件工程",
  "nickname": "新昵称",
  "department": "software",
  "intro": "新的自我介绍",
  "email": "display@example.com",
  "blog_url": "https://blog.example.com",
  "github_url": "https://github.com/example"
}
```

**字段语义**:

| 字段组 | 归属 | 传空字符串 |
| -------- | ------ | ----------- |
| `nickname` / `department` / `intro` / `email` / `blog_url` / `github_url` | `profile`（可空） | 清空为 `null` |
| `name` / `phone_number` / `qq_number` / `college` / `major` | `user`（NOT NULL） | 返回 `40000` |

- 未传的键与传空字符串语义不同：前者保持不变，后者对可空字段表示清空
- 传 `null` 等同于未传该键（保持不变），**不表示清空**；清空请用空字符串
- `college` 必须是 `college_enum` 完整枚举值（见附录 A），简称如「计算机学院」会被拒绝
- `department` 仅接受 `department_enum` 完整枚举值（见 `GET /departments` 与附录 A）或空字符串；**仅 `manager` / `admin` 角色可写**——部门是组织归属字段而非展示资料，其他角色提交该键返回 `40000`（与未知权限字段同姿），需要修改请联系管理员（或由管理员通过 `PUT /admin/users/:id` 归置）
- `blog_url` / `github_url` 必须是 http/https 绝对 URL——这两个字段会渲染为链接，故拒绝 `javascript:`、`data:` 等 scheme
- 所有文本字段拒绝控制字符（NUL、CR、LF、Tab 及其他 C0/C1），返回 `40000`；字段内部的空格保留，仅首尾被裁剪
- 字段长度上限按数据库列宽校验（`name`/`nickname`/`intro`/`email` 255，`phone_number`/`qq_number` 20，`major` 50，两个 URL 512）
- `email` 为展示邮箱（非登录邮箱），非空时校验格式，不合法返回 `40000`
- 可空字段传纯空白（如 `" "`）等同于传空字符串，首尾裁剪后为空即清空为 `NULL`；NOT NULL 字段传纯空白返回 `40000`

**错误码**: `40000`（参数/枚举/长度/链接校验失败、未知字段（含 `student_id`）、无任何待更新字段、**非 `manager`/`admin` 角色提交 `department`**）、`40900`（其他唯一性冲突）、`40102`（未认证）、`40301`（账号已注销）、`50000`（服务器内部错误）

审计日志 `update_profile` 的 `detail.changed_fields` 记录本次实际写入的字段名。

**Response** `200`:

```json
{
  "message": "个人信息更新成功",
  "user": {
    "id": 1,
    "name": "张三",
    "login_email": "b2404****@njupt.edu.cn",
    "role": "freshman",
    "state": "njupter",
    "email_type": "njupt_email",
    "phone_number": "13800138000",
    "qq_number": "1234567890",
    "student_id": "B2404****",
    "college": "计算机学院、软件学院、网络空间安全学院",
    "major": "软件工程",
    "profile_needs_completion": false,
    "incomplete_fields": [],
    "profile": { ... },
    "identities": [ ... ],
    "created_at": "2026-05-28T12:00:00Z",
    "updated_at": "2026-05-28T12:30:00Z"
  }
}
```

---

### 3.3 上传头像

```
PUT /user/avatar
```

**Headers**: `Authorization: Bearer <access_token>`
**Content-Type**: `multipart/form-data`

**Request**: `file` 字段（图片，输入上限 1MB 且任一维 ≤4096，格式 jpg/png/webp；按魔数检测，不信任文件名与 Content-Type。后端会重编码为 PNG，输出另设 4MB 上限：密集输入的无损重编码会显著膨胀，超限返回 `40000`；建议前端提交 ≤512px 的头像，避免触到该安全阀）

上传链路：后端接收图片 → 重新编码为 PNG（只保留真实像素以清除拼接尾缀；JPEG 输入的 EXIF 方向标签先被还原，手机竖拍不会横显）→ 上传腾讯云 COS（公开读）→ COS 内容审核（`STORAGE_AUDIT_ENABLED` 开启时）→ 写入 `profile.avatar` → 返回公开 URL。审核 fail-closed：审核服务不可用时上传失败，未审核图片不放行。旧头像对象在写库成功后删除（失败仅记日志，不影响响应）。

**错误码**: `40000`（非 jpg/png/webp、超 1MB 或任一维超 4096、重编码后体积过大、文件损坏或为空、缺少 `file` 字段）、`42203`（头像未通过内容审核）、`42900`（请求过于频繁，按用户限流）、`40102`（未认证）、`40301`（账号已注销）、`50002`（对象存储未配置/上传失败）、`50300`（内容审核服务不可用，fail-closed）、`50003`（数据库错误）

**Response** `200`:

```json
{
  "avatar_url": "https://cos.example.com/avatar/1/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx.jpg"
}
```

---

### 3.4 获取个人卡片（已移除）

端点与代码均已删除：顺序 ID 的公开 URL 可枚举全站成员名单，隐私重设计中不再提供 `GET /card/:id`。公开资料中的 `picture`（头像）与 `preferred_username`（昵称）能力由 OIDC 的 `profile` scope 承载，经 `GET /userinfo` 与 ID Token 签出（见 §8.3 / §8.4）。

公开个人卡片的可嵌入形态由个人徽标（§9）承载：能力 URL 随机 key，不可枚举，用户自主开关。

---

### 3.5 设备列表

```
GET /user/devices
```

**Headers**: `Authorization: Bearer <access_token>`

**Response** `200`:

```json
{
  "devices": [
    {
      "device_id": "6da1d5dd-02ec-4fc6-840e-67dc0dae52ac",
      "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ...",
      "ip": "10.0.0.2",
      "login_time": "2026-07-22T10:05:00Z",
      "last_seen": "2026-07-22T11:30:00Z"
    },
    {
      "device_id": "e99286a4-eef2-4fff-8ff2-cd4b647ee5de",
      "ua": "SAST-Link-App/1.0",
      "ip": "10.0.0.1",
      "login_time": "2026-07-22T10:00:00Z",
      "last_seen": "2026-07-22T10:00:00Z"
    }
  ]
}
```

**说明**:

- 按最近登录时间倒序返回（最新在前），每台设备对应一次登录会话（密码登录、注册、GitHub/Lark 第三方登录统一登记）
- `device_id` 即 token family_id（UUID）：一次登录即一台设备，设备生命周期与 token 会话生命周期同步
- 设备记录存于 Redis（`sastlink:devices:{user_id}` 有序集合 + `sastlink:device:{device_id}` Hash），最多 5 台，超出时淘汰登录时间最早的一台并**撤销该设备的全部 token**（被淘汰设备的 refresh token 立即失效，无法继续刷新）；TTL 30 天
- 登录/注册时登记设备；刷新 Token 时更新 `last_seen`（有效记录不续期 TTL，30 天不活跃则记录过期；过期后设备再次刷新会重新登记，同样受 5 台上限约束、超出时淘汰最旧并撤销其会话——会话还在使用就不该变成列表里看不见的幽灵）；登出删除单台；修改/重置密码时清空全部设备
- 会话终止一律同步清除设备记录并写审计：登出 `logout`、登出指定设备 `logout_device`、淘汰 `evict_device`、改密/重置 `change_password`/`reset_password`、刷新重放/轮换失败/过期（refresh 三态 outcome）；管理员角色降级（触发会话撤销时）与注销账号也会清空该用户设备记录
- Redis 不可用时降级返回空数组（fail-open），不影响登录能力

**错误码**: `40102`（未认证）、`40301`（账号已注销）、`50000`（服务器内部错误）

---

### 3.6 登出指定设备

```
DELETE /user/devices/{device_id}
```

**Headers**: `Authorization: Bearer <access_token>`

**Path 参数**: `device_id` — 设备 ID（token family_id，UUID），非数字字符串

**Response** `200`:

```json
{
  "message": "该设备已登出"
}
```

**说明**:

- 流程：校验设备归属当前用户（Redis 归属校验，fail-closed）→ 撤销该设备所属 token family 的全部令牌 → 删除设备记录 → 审计 `logout_device`
- 设备不存在或不属于当前用户均返回 `40400`，不区分两者，避免探测他人设备；空/空白的 `device_id` 同样走 `40400`（handler 先 trim 再判断），本端点不产生 `40000`
- 登出后该设备的 Access Token 与 Refresh Token 立即全部失效（token family 级联撤销），其他设备不受影响
- 当前设备登出请使用 `POST /auth/logout`（不依赖设备记录，不受 Redis 故障影响）
- 按用户限流，60s 内最多 3 次（`42900`，带 Retry-After）；按用户而非 IP，避免校园网 NAT 共享配额
- Redis 不可用时拒绝执行（fail-closed：无法校验归属时不执行撤销）

**错误码**: `40102`（未认证）、`40301`（账号已注销）、`40400`（设备不存在或不属于当前用户）、`42900`（操作过于频繁）、`50300`（设备服务暂不可用）、`50000`（服务器内部错误）

---

### 3.7 部门目录（公开）

```
GET /departments
```

**认证**：无需认证（公开只读）

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "departments": [
      { "key": "software", "label": "软件研发部" },
      { "key": "media", "label": "多媒体部" },
      { "key": "electronics", "label": "电子部" },
      { "key": "office", "label": "办公室" },
      { "key": "liaison", "label": "外联部" },
      { "key": "publicity", "label": "科宣部" },
      { "key": "competition", "label": "赛事部" }
    ]
  }
}
```

**说明**：

- 全量部门清单，`key` 即 `department_enum` 枚举值（写入 `profile.department` 的就是它），`label` 为中文展示名，按控制台展示顺序排列
- 与后端枚举同源，新增部门时目录同步更新——集成方不应在本地维护 key→展示名映射，那会在下一次扩枚举时漂移
- 七个部门名称是组织公开事实，无需认证也无个人数据，不限流（纯静态响应）


### 3.8 我的应用（OAuth 客户端所有者面）

```
GET    /user/oauth-clients
GET    /user/oauth-clients/:id
PUT    /user/oauth-clients/:id
POST   /user/oauth-clients/:id/rotate-secret
DELETE /user/oauth-clients/:id
```

**Headers**: `Authorization: Bearer <access_token>`（需 `lecturer` / `manager` / `admin` 角色），委派调用需 `user:read`（查询）或 `user:write`（写）scope

**说明**：

- 每个 OAuth 客户端都有一名**所有者**（`owner_user_id`）：控制台注册时默认为操作的管理员、也可指定；所有者必须是讲师及以上的在职账号。内置客户端与 V025 之前的存量客户端没有所有者（`owner_user_id: null`，"未认领"），由管理员在控制台认领。
- 本组接口只作用于**当前用户名下**的客户端（`owner_user_id` = 自己）。不是自己的 id 一律返回 `404`/`40402`，不区分"不存在"与"不是你的"。
- 所有者可做：改名、停用/启用、改 `grant_types`、改 `redirect_uris`（不含 `admin:*` 的客户端）、轮换 `client_secret`（`third_party`）、删除。所有者**不能**改 `scopes` 与 `owner_user_id`——这两项是控制台动作（§6.8），请求体携带即 `400`。
- **写操作要求当前凭证是控制台会话**：持 `user:write` 的委派 token 只能查询（列表 / 详情），任何写返回 `403`/`40300`。所有者的客户端面向其他用户签发授权码，改它的回调地址不是"改自己的资料"，不在 user scope 的承诺范围内。
- **持 `admin:*` 的客户端，所有者只能改名或删除**：停用是运维的 kill switch，所有者自行启用或改 `grant_types` 会推翻管理决定，返回 `403`/`40300`；删除是收回能力，允许。`user:*` 不在此列：这些 scope 只作用于授权用户本人的记录，所有者可像维护普通客户端一样维护它。
- 轮换密钥响应带 `Cache-Control: no-store`，明文只出现一次。
- 删除与控制台删除是同一事务：级联撤销该客户端全部 token，`200` 消息里会写明撤销数量。
- 所有者被降级为 `member` 后入口被角色门挡住，但客户端照常运行；管理员可在控制台改所有者。所有者账号被物理清除时 `owner_user_id` 置 NULL，客户端变为"未认领"。
- 审计：`oauth_client_update` / `oauth_client_rotate_secret` / `oauth_client_delete`（无 `admin_` 前缀，与 `/user` 面其他动作一致）。

**GET /user/oauth-clients Response** `200`:

```json
{
  "clients": [
    {
      "id": 3,
      "client_id": "9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5",
      "client_name": "Evento",
      "client_type": "third_party",
      "redirect_uris": ["https://evento.sast.fun/oauth"],
      "grant_types": ["authorization_code", "refresh_token"],
      "scopes": ["openid", "profile"],
      "is_active": true,
      "owner_user_id": 12,
      "created_at": "2026-05-28T12:00:00Z",
      "updated_at": "2026-05-28T12:00:00Z"
    }
  ]
}
```

**PUT /user/oauth-clients/:id Request**（部分更新，省略的字段不变）:

```json
{ "client_name": "Evento 2", "is_active": false }
```

**POST /user/oauth-clients/:id/rotate-secret Response** `200`:

```json
{ "id": 3, "client_secret": "3K7mDzX434GbFm9YAePJ9FXQNjT6MF0U" }
```

**错误码**：`40000`（含携带 `scopes` / `owner_user_id`、`redirect_uris` 非法、对无 `client_secret` 的 `first_party` 客户端轮换、对尚未领取密钥的 `third_party` 客户端轮换——先领取）、`40100`、`40300`（角色不足；委派 token 发起写操作；对持 `admin:*` 的客户端改 `redirect_uris` / `is_active` / `grant_types`；对尚未领取密钥的 `third_party` 客户端设 `is_active=true`）、`40402`（不存在或不在名下）、`40900`（并发修改：行已被他人改动，刷新后重试）。

---

### 3.9 应用申请（OAuth 客户端注册工单，讲师及以上）

```
POST   /user/oauth-client-requests
GET    /user/oauth-client-requests
GET    /user/oauth-client-requests/:id
POST   /user/oauth-client-requests/:id/claim
```

**Headers**: `Authorization: Bearer <access_token>`（需 `lecturer` / `manager` / `admin` 角色），委派调用需 `user:read`（查）或 `user:write`（提交）scope；领取密钥要求控制台会话

**说明**：

- 讲师及以上成员没有控制台权限也能拿到自己的 OAuth 客户端：在此提交注册申请（工单），管理员在控制台「工单中心」审批；**批准即注册**，所有者（§3.8 `owner_user_id`）就是申请人。
- 申请走与控制台注册同一套校验（`redirect_uris` / `grant_types` / `scopes` 规则见 §6.7），外加一条：**`admin:*` 不能通过申请授予**（`400`），需要 admin scope 的客户端请管理员在控制台直接注册；`user:read` / `user:write` 可以申请，批准即授予，且含 `user:*` 的申请只能由管理员用控制台会话批准。
- 每人待处理申请 ≤ 5 条，提交限流 5 次/小时（`42900`，带 `Retry-After`）。`description`（≤500 字）是给审批人看的用途说明，仅申请人本人与审批人可见。提交本身允许委派 token 代为发起（填表风险低），其余读写与所有者面一致：**领取密钥要求控制台会话**，持 `user:write` 的委派 token 返回 `403`——明文只出现一次，不能被代领。
- **third_party 客户端的密钥由申请人自己领取**：批准时客户端先以**未激活、无密钥**状态创建，申请人在此看到 `secret_pending: true` 后调 `POST .../claim`，服务端生成 `client_secret`、激活客户端、记录领取时刻，三者同一事务；明文只在该次响应中出现（`Cache-Control: no-store`），管理员全程不经手。重复领取返回 `422`/`42204`。`first_party` 客户端没有密钥，批准即激活，无需领取。
- 审批前先按**当时**规则复核申请快照：scope 已不受支持、`redirect_uri` 已不合法等，批准会被拒（`400`），工单保持待处理，由管理员驳回；通过后进入事务，事务内重读申请人的角色与状态，已降级或注销则返回 `422`/`42200`，同样保持待处理。批准后客户端被删除的申请 `secret_pending` 回到 `false`，再领取返回 `42204`。
- `client_id` 在批准后即可读取，便于申请人先接好授权流程再领取密钥；客户端被删除后 `client_id` 变为 `null`。
- **审批结果邮件**：批准或驳回后，后台 worker 向申请人的**登录邮箱**投递结果（申请人在自己的 `/user` 列表里看得到 verdict，邮件是补充告知）：批准带 `client_id`；机密客户端（third_party）未领取密钥时指引到「OAuth 客户端」面板「生成密钥」，明文仅一次；公开客户端（first_party）指引按申请时的回调地址接入；驳回带必填理由与支持邮箱（`ALUMNI_SUPPORT_EMAIL`）。邮件不含 `client_secret`。投递是尽力而为，重发由管理员在 §6.14 操作。
- 审计：`oauth_client_request_submit`（提交）、`oauth_client_request_claim`（领取，不记明文）；审批侧见 §6.14。

**POST /user/oauth-client-requests Request**:

```json
{
  "client_name": "活动报名页",
  "description": "部门活动报名与签到",
  "client_type": "third_party",
  "redirect_uris": ["https://events.example.com/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scopes": ["openid", "profile", "user:read"]
}
```

**Response** `201`（亦为 GET 列表项 / 详情的形状）:

```json
{
  "id": 12,
  "requester_user_id": 34,
  "client_name": "活动报名页",
  "description": "部门活动报名与签到",
  "client_type": "third_party",
  "redirect_uris": ["https://events.example.com/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scopes": ["openid", "profile", "user:read"],
  "status": "pending",
  "reject_reason": "",
  "client_id": null,
  "secret_pending": false,
  "reviewed_at": null,
  "notified_at": null,
  "notify_attempts": 0,
  "created_at": "2026-12-03T12:00:00Z",
  "updated_at": "2026-12-03T12:00:00Z"
}
```

- `status ∈ pending | approved | rejected`；`client_id` 批准后为注册出的客户端标识；`secret_pending` 仅在「已批准 + third_party + 未领取」为 `true`。
- `notified_at` 是审批结果邮件确认送达的时间（SMTP 接受后盖章），pending 工单恒为 `null`；`notify_attempts` 在每次投递**之前**递增——进程在发信中途被杀时它已增而 `notified_at` 仍为 `null`，读作「试过但未确认」，这正是真实状态。
- 请求体不接受 `owner_user_id`、`client_id`、`status`（strict decoder → `400`）。

**POST /user/oauth-client-requests/:id/claim Response** `200`:

```json
{ "client_id": "9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5", "client_secret": "3K7mDzX434GbFm9YAePJ9FXQNjT6MF0U" }
```

**错误码**：`40000`（校验失败、含 `admin:*`、携带未知字段）、`40100`、`40300`（角色不足；委派 token 领取密钥）、`40404`（申请不存在或不是自己的）、`42200`（待处理申请数已达上限）、`42204`（重复领取 / 该申请没有可领取的密钥）、`42900`（提交过于频繁，带 `Retry-After`）。

---

### 3.10 通知偏好（管理员订阅新工单邮件）

```
GET /user/notification-settings
PUT /user/notification-settings
```

**Headers**: `Authorization: Bearer <access_token>`（仅 `admin` 角色），委派调用需 `user:read`（查）或 `user:write`（改）scope

**说明**：

- 管理员可订阅「新工单落库」邮件提醒：校友建号申请（§6.13）与应用注册申请（§6.14）提交落库后，后台 worker 把工单摘要投递给所有已订阅的管理员。工单队列本身 admin-only，所以偏好也只对 `admin` 开放，其他角色 `403`/`40300`。
- 偏好存于 V027 表 `user_notification_settings`，**行的存在即开关**：`ticket_created=false` 直接删除偏好行（`email` 被忽略），再开启时重新写入，不会残留过期邮箱。
- 接收邮箱只能是本账号已证明能收信的地址——登录邮箱或已绑定的 `other_mail` 身份，`GET` 的 `eligible_emails` 逐条列出，因此无需再走一遍邮箱验证。比较前做大小写与首尾空白折叠，存储按 `eligible_emails` 里的写法保存。
- 发送时才解析收件人（`JOIN "user"`，仅取 `role = 'admin' AND state <> 'is_deleted'`）：已降级或已注销的账号即使残留偏好行也收不到；行内邮箱还必须是账号此刻仍拥有的地址（登录邮箱或仍绑定的 `other_mail`），解绑了订阅时所用的邮箱就收不到，直到换一个。
- 提醒邮件只含工单 kind（校友建号 / 应用申请）、申请人姓名、学号或客户端名、提交时间（北京时间）与工单队列链接（`TICKET_QUEUE_URL`），不含其他联系方式。
- 提醒是**尽力而为**：非阻塞入队，无投递状态、无重发、无手动补发——工单本身已在队列里，控制台下次打开就能看到，申请人不会等这封邮件。
- 审计：`update_notification_settings`（`resource = user_notification_setting`），detail 只含 `ticket_created`，**不记录邮箱**。

**GET /user/notification-settings Response** `200`:

```json
{
  "ticket_created": true,
  "email": "ops@sast.fun",
  "eligible_emails": ["ops@sast.fun", "ops@qq.com"]
}
```

- 未订阅时 `ticket_created: false` 且 `email: ""`；`eligible_emails` 恒为数组（可为空），登录邮箱在前、`other_mail` 在后。

**PUT /user/notification-settings Request**:

```json
{ "ticket_created": true, "email": "ops@sast.fun" }
```

`ticket_created` 必填，缺失或非布尔按 `400`/`40000` 处理——缺省不得被读作关闭。

**Response** `200`：与 `GET` 相同的形状（更新后的偏好）。

**错误码**：

| 业务码 | HTTP | 场景 |
|--------|------|------|
| `40000` | 400 | `ticket_created` 缺失或类型错误、未知字段；`ticket_created=true` 时 `email` 不在 `eligible_emails` 内（「接收邮箱必须是本账号的登录邮箱或已绑定的邮箱」） |
| `40300` | 403 | 非 `admin` 角色 |
| `40100` | 401 | 未认证 |
| `50000` | 500 | 读写偏好或写审计失败（存储故障） |

---

## 4. 第三方账号绑定（Identities）

### 4.1 获取绑定列表

```
GET /user/identities
```

**Headers**: `Authorization: Bearer <access_token>`

**Response** `200`:

```json
{
  "identities": [
    {
      "id": 1,
      "provider": "lark",
      "provider_id": "on_xxx",
      "identity_data": { "name": "张三", "avatar_url": "...", "open_id": "ou_xxx", "union_id": "on_xxx" },
      "token_expires_at": "2026-05-28T14:00:00Z",
      "created_at": "2026-05-28T12:00:00Z",
      "updated_at": "2026-05-28T12:00:00Z"
    },
    {
      "id": 2,
      "provider": "github",
      "provider_id": "145339646",
      "identity_data": { "login": "github_username" },
      "token_expires_at": null,
      "created_at": "2026-05-28T12:00:00Z",
      "updated_at": "2026-05-28T12:00:00Z"
    },
    {
      "id": 3,
      "provider": "other_mail",
      "provider_id": "myemail@qq.com",
      "identity_data": null,
      "token_expires_at": null,
      "created_at": "2026-05-28T12:00:00Z",
      "updated_at": "2026-05-28T12:00:00Z"
    }
  ]
}
```

**错误码**: `40102`（未认证）、`40301`（账号已注销）、`50000`（服务器内部错误）

---

### 4.2 绑定飞书

> 本节与 §4.3（绑定 GitHub）只接受登录态调用，`code` 走 query 参数。绑定路径**不接受** `registration_state`：该值只证明有人走完了一次第三方回调，不证明是哪个 SAST 账号在操作，因此追加绑定一律由 Bearer token 认定调用者。每个用户每种 provider 最多一条绑定（V001 partial unique index）：该第三方账号已属他人返回 `40903`，调用者自己已绑同类型返回 `40904`。
>
> **`code` 从哪里来**：绑定与登录走**不同的回调地址**，因此需要在 provider 后台各注册一条。
>
> 登录用的回调（`OAUTH_*_REDIRECT_URI`）指向**本后端**的 `/oauth/{lark,github}/callback`，由后端消费 code 后 302 到前端。绑定用的回调是**前端页面**（例如 `/oauth/bind/lark`）：已登录用户在前端发起 provider 授权，provider 把 code 交给该前端页面，前端再带着 `code` 与自己那个回调地址调用本接口。
>
> 两条回调都要登记进 provider 应用的重定向白名单（GitHub 与 Lark 均按精确地址登记，见下）。
>
> GitHub OAuth App 注册两条精确回调——登录 `https://link.sast.fun/v2/oauth/github/callback` 与绑定 `https://link.sast.fun/oauth/bind/github`——wildcard matching 关闭，redirect_uri 须与注册值完全相等。绑定回调是前端页面（不带 `/v2`，经反代兜底规则直归前端）。飞书两条（登录 `/v2/oauth/lark/callback`、绑定 `/oauth/bind/lark`）登记在 Lark 开放平台的重定向白名单，同为精确匹配。本地利用 loopback 免端口匹配的例外，注册 `http://127.0.0.1/oauth`。完整配置与 Caddy 分流规则见 `docs/runbooks/caddy-reverse-proxy.md`。
>
> 为绑定单独开一个 OAuth App **行不通**：`Bind()` 用 `OAUTH_GITHUB_CLIENT_ID/SECRET` 这一套凭据交换 code，另一个 App 签发的 code 会被拒绝。若要走这条路，需先为绑定增加一组 client 配置项。
>
> **限流**：两个绑定端点按**调用者（用户）**限流（`RATE_LIMIT_OAUTH_BIND_RPM`，默认 60 次/60s，fail-open）。限流在解析 provider 与 code 交换**之前**生效：被限流的请求不调用 GitHub / Lark、不消耗 `code`；超限返回 `42900` 并带 `Retry-After`。

```
POST /user/identities/lark
```

**Headers**: `Authorization: Bearer <access_token>`

**Query Parameters**:

| 参数 | 必填 | 说明 |
|------|------|------|
| `code` | 是 | 飞书 OAuth 授权码 |
| `redirect_uri` | 否 | 签发该 `code` 时使用的回调地址，即前端的绑定回调页。RFC 6749 §4.1.3 要求 token 交换重复这个值，飞书注册了多条回调时不一致会返回 `invalid_grant`。省略时回退到 `OAUTH_FEISHU_REDIRECT_URI`（登录回调），仅在绑定与登录共用同一回调地址时才适用 |

**Response** `200`:

```json
{
  "message": "飞书账号绑定成功",
  "identity": {
    "id": 1,
    "provider": "lark",
    "provider_id": "on_xxx",
    "identity_data": { "name": "张三", "avatar_url": "...", "open_id": "ou_xxx", "union_id": "on_xxx" },
    "token_expires_at": null,
    "created_at": "2026-05-28T12:00:00Z",
    "updated_at": "2026-05-28T12:00:00Z"
  }
}
```

**约束**: 每个用户只能绑定一个飞书账号；每个飞书账号只能绑定一个用户。

---

### 4.3 绑定 GitHub

```
POST /user/identities/github
```

**Headers**: `Authorization: Bearer <access_token>`

**Query Parameters**:

| 参数 | 必填 | 说明 |
|------|------|------|
| `code` | 是 | GitHub OAuth 授权码 |
| `redirect_uri` | 否 | 签发该 `code` 时使用的回调地址，即前端的绑定回调页。省略时回退到 `OAUTH_GITHUB_REDIRECT_URI`（登录回调）。GitHub 在 token 交换阶段用它校验与签发 code 时是否一致，见 §4.2 的回调说明 |

**Response** `200`:

```json
{
  "message": "GitHub 账号绑定成功",
  "identity": {
    "id": 2,
    "provider": "github",
    "provider_id": "145339646",
    "identity_data": { "login": "github_username" },
    "token_expires_at": null,
    "created_at": "2026-05-28T12:00:00Z",
    "updated_at": "2026-05-28T12:00:00Z"
  }
}
```

**约束**: 每个用户只能绑定一个 GitHub 账号；每个 GitHub 账号只能绑定一个用户。

---

### 4.4 绑定其他邮箱

```
POST /user/identities/email
```

**Headers**: `Authorization: Bearer <access_token>`

**Request**:

```json
{
  "email": "myemail@qq.com"
}
```

**Response** `200`:

```json
{
  "bind_ticket": "be_abc123def456...",
  "expires_in": 300
}
```

**说明**: Bind-Ticket 存储在 Redis，有效期 5 分钟，一次性使用，内部携带待绑定邮箱地址。绑定目标不接受 `@njupt.edu.cn` 校园邮箱域（返回 `40000`）——校园邮箱是登录身份不是个人邮箱，`other_mail` 是第三方找回通道；域外任意可收信地址均可，仍需通过发往该地址的验证码确认可控。

---

### 4.5 确认绑定其他邮箱

```
POST /user/identities/email/verify
```

**Headers**: `Authorization: Bearer <access_token>`

**Request**:

```json
{
  "bind_ticket": "be_abc123def456...",
  "code": "123456"
}
```

**Response** `200`:

```json
{
  "message": "邮箱绑定成功",
  "identity": {
    "id": 3,
    "provider": "other_mail",
    "provider_id": "myemail@qq.com",
    "identity_data": null,
    "token_expires_at": null,
    "created_at": "2026-05-28T12:00:00Z",
    "updated_at": "2026-05-28T12:00:00Z"
  }
}
```

**约束**: 每个用户最多绑定 2 个第三方邮箱。

---

### 4.6 解绑第三方账号

```
DELETE /user/identities/:id
```

**Headers**: `Authorization: Bearer <access_token>`

**Request**:

```json
{
  "password": "current_password"
}
```

**Response** `200`:

```json
{
  "message": "解绑成功"
}
```

**约束**:

- 必须输入当前密码进行二次确认——仅凭 Access Token 不足以摘除账号的登录方式
- 主邮箱（`user.login_email`）不在 identities 中，不可通过此接口解绑
- 不能解绑唯一登录方式（解绑后无其他登录手段则拒绝）
- 单个用户 60s 内最多解绑 3 次，超出返回 `42900` 并带 `Retry-After`；限流在密码校验之前生效，密码错误的请求同样消耗配额
- 并发解绑同一条记录由数据库串行化，只有一个能删到行，另一个返回 `40400`

**错误码**: `40000`（`password` 缺失、未知字段或 Content-Type 非 JSON）、`40105`（密码错误）、`40400`（绑定记录不存在或不属于当前用户）、`42200`（不能解绑唯一的登录方式）、`42900`（解绑过于频繁，带 `Retry-After`）、`40301`（账号已注销）、`50300`（密码派生被中断，依赖暂不可用）、`50000`（服务器内部错误）

不属于当前用户的绑定 ID 与不存在的 ID 均返回 `40400`，不区分两者，避免探测他人绑定记录是否存在。

---

## 5. OAuth 2.1 授权服务端

### 5.1 授权端点

```
GET /oauth/authorize
```

**Query Parameters**:

| 参数 | 必填 | 说明 |
| ------ | ------ | ------ |
| `response_type` | 是 | 固定 `code` |
| `client_id` | 是 | 客户端标识 |
| `redirect_uri` | 是 | 回调地址 |
| `scope` | 是 | 授权范围，空格分隔，取值：`openid`（必选）/ `profile` / `email` / `admin:read` / `admin:write` / `user:read` / `user:write`；线协议字段为 OAuth 标准单数 `scope`，数据库列仍为 `scopes` |
| `state` | 是 | CSRF 防护，客户端生成随机字符串，回调时原样返回。最长 512 字符 |
| `code_challenge` | 是 | PKCE challenge，固定 43 字符 base64url（`BASE64URL(SHA256(verifier))` 的长度）；其他长度返回 `invalid_request` |
| `code_challenge_method` | 是 | 固定 `S256`；不接受 `plain` |
| `nonce` | 否 | OIDC nonce，最长 255 字符 |
| `prompt` | 否 | OIDC prompt，空格分隔。本服务只识别 `login` 与 `consent` 两个值，二者**否决静默发码**、强制回到授权页；其余取值（含 `none`）一律忽略，`prompt=none` 不受支持 |

`code_challenge` 与 `nonce` 的长度上限对应 `oauth_authorizations` 表中这两列的 `VARCHAR(255)` 宽度。校验放在第一段而非第二段，是因为超长值若拖到写库时才失败，用户会拿到一个不可重试的 `500`——此时一次性暂存已被消费，只能从头再来；在第一段拒绝则是客户端可以直接修正的可重定向 `invalid_request`。

**行为**: 本端点**不需要认证**——从第三方跳转来的浏览器不会携带 `Authorization` header。校验并暂存请求后，它按浏览器携带的凭证分三种出口。

```
第三方 app
  └─> GET /oauth/authorize?client_id=..&redirect_uri=..&code_challenge=..
        校验参数 → 暂存请求（20min，`OAUTH_AUTHORIZE_REQUEST_TTL`）→ 302
        │
        ├─ (A) 静默发码：浏览器带 link session（`Authorization` header 或
        │      httpOnly `sl_session` cookie），且该用户对该 client 的既有
        │      grant 覆盖本次请求的 scope，且未出现 prompt=login/consent
        │      → 302 直接回 redirect_uri（携带 code 与 state），不渲染授权页
        │      已授权过 + scope 未扩张的再次授权走这条路
        │
        ├─ (B) 授权页：无可用 session，或没有 grant / scope 超出既有 grant /
        │      prompt 要求重新确认
        │      → {OAUTH_CONSENT_URL}?request_id=ar_xxx&client_name=..&scope=..&expires_in=1200
        │      前端展示授权页，读取本地 access_token
        │      expires_in 为暂存剩余秒数，供页面显示截止时间并在超时后
        │      阻止提交（否则用户会提交进一个没有预告的 400）
        │      └─> POST /oauth/authorize/consent   （见 §5.2）
        │            Authorization: Bearer <access_token>
        │            → 200 { redirect_uri }
        │      └─> 前端 navigate 至 redirect_uri（携带 code 与 state）
        │
        └─ (C) 错误形态：静默尝试已经消费了暂存、随后失败（客户端被停用、
               回调被摘除、scope 被收窄、账号注销、写库失败）
               → 302 至 {OAUTH_CONSENT_URL}，携带 error / error_description，
                 **不带 request_id**——那份请求已经不存在，授权页也加载不了它

  说明：走 (B) 时若用户此前**没有** grant，那正是首次授权；静默路径只在
        既有 grant 覆盖请求范围时才介入，因此授权页始终是首次授权的必经之路。
```

**(A) 静默发码**是 SSO 路径：浏览器已经登录过 link，客户端把浏览器弹到本端点即可拿到授权码，用户看不到任何页面。它不读取任何请求方提供的身份——会话来自 `Authorization` header（且必须由内网 client 签发，第三方 token 不能替浏览器作证）或 httpOnly `sl_session` cookie，两者都只做**只读校验**，不轮换、不发 access token、不写审计行。

这里确实是本服务唯一读取 cookie 的对外端点，与 PRD §7.1「JWT 不存 cookie」的边界需要说清：cookie 里存的是 refresh token 而非 JWT，`sl_session` 是 `SameSite=Lax` 且 httpOnly，跨站子资源请求不会携带它；能被跨站触发的只有顶层导航，而它最多让浏览器拿一个**签给会话主体本人**的授权码，redirect_uri 精确匹配 + PKCE 双重约束下攻击者既截不到码也无法兑换。所以该路径既不扩大凭据暴露面，也不构成写入面——识别失败一律静默回落到 (B)。保留标准的 `GET /oauth/authorize` 入口 URL，则是为了让第三方 OAuth 库无需特殊适配。

授权码始终由本端点的 (A) 或 `/oauth/authorize/consent`（§5.2）签发，两处共用同一套消费后复核（活注册的 `redirect_uri` 与 scope、用户可授权性），差别仅在写库方式：静默路径只更新既有 grant、绝不创建 grant，因此用户在控制台点「撤销」与一次在途静默发码相撞时，撤销先提交则发码失败回滚，不会被反过来复活。

**错误重定向规则**：错误分两条路径，取决于 `redirect_uri` 是否已通过校验。

| 阶段 | 错误 | 去向 |
|------|------|------|
| `client_id` / `redirect_uri` 校验通过**之前** | `invalid_request`、`invalid_client`、`temporarily_unavailable`（限流或 Redis 暂存写入失败）、`server_error`（查库失败） | 302 至 `OAUTH_CONSENT_URL`，携带 `error` / `error_description`，**不带 `state`** |
| 校验通过**之后** | `unsupported_response_type`、`invalid_scope`、`unauthorized_client`、`invalid_request` | 302 至客户端 `redirect_uri`，携带 `error` / `error_description` / `state` |

RFC 6749 §4.1.2.1 禁止把错误重定向到未经校验的 `redirect_uri`——否则任何人填入任意地址即可让本服务把浏览器重定向到那里，端点退化为 open redirector。`redirect_uri` 必须与 `oauth_clients.redirect_uris` 之一**精确字符串相等**，前缀匹配不成立（`https://app.example.com/cb/../evil` 会被拒绝）。

**scope 限制**：任何客户端（含 `first_party`）只能请求注册时声明的子集，超出返回 `invalid_scope`。`admin:read` / `admin:write` 仅 `third_party`（机密）客户端可持有；`user:read` / `user:write` 无客户端类型约束，任何客户端皆可持有——`/user/*` 每个端点只操作 token 主体本人的记录，持有 user scope 的应用不会是查他人凭据。

`admin:read` / `admin:write` 在注册值约束之上再加一条限制：**仅 `third_party` 客户端可持有**，`first_party` 客户端请求任一 admin scope 返回 `invalid_scope`，即使其注册值中含有。原因是凭证能力——`first_party` 是公开客户端，token 端点仅凭 PKCE 认证它，因此从授权码被签出到管理 token 存在之间只有 `redirect_uri` 精确匹配一道屏障，而机密客户端有两道独立屏障。委派管理只应落在屏障更厚的机密客户端上。

`user:read` / `user:write` 无客户端类型约束，任何客户端（含 `first_party` 与 `third_party`）皆可持有。它们 gate `/user/*` 自助面——token 以当前用户本人身份操作其账号（读/改资料、绑/解绑身份、改密码、登出设备），每个端点都只操作 token 主体本人的记录，因此持有 user scope 的应用永远不会成为「查任意人」凭据，主体由 token 钉死，与签发客户端无关。

**限流**：按调用方 IP 固定窗口限流（默认 300 次/60s，`RATE_LIMIT_AUTHORIZE_RPM`）。本端点无认证且每次调用写一个 Redis 暂存键，若不限流可被灌满键空间。限流器故障时 fail-open（PRD §6.0）。

**PKCE 说明**：协议层与当前 V002 数据库约束均为 S256-only，不接受 `plain`；V001 曾允许 `plain` 仅作为早期 schema 历史。

---

### 5.2 授权确认端点

```
POST /oauth/authorize/consent
```

授权流程的第二段。这是 SAST Link 自有端点而非 RFC 定义端点，因此**使用标准响应信封**。

**Headers**: `Authorization: Bearer <access_token>`
**Content-Type**: `application/json`

**Request**:

```json
{
  "request_id": "ar_3f2a1b...",
  "approve": true
}
```

| 参数 | 必填 | 说明 |
|------|------|------|
| `request_id` | 是 | `GET /oauth/authorize` 重定向携带的暂存标识 |
| `approve` | 是 | 用户决定。字段缺失返回 `40000`，不默认为拒绝 |

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "redirect_uri": "https://app.example.com/callback?code=ac_abc123&state=xyz"
  }
}
```

前端拿到 `redirect_uri` 后自行 navigate。此处返回 JSON 而非 302，是因为调用方是授权页自身的 fetch——302 会被 fetch 跟随，浏览器不会跳转。

**说明**：

- 用户身份取自校验过的 access token，**不从请求体读取**
- 授权码的 client / scope / PKCE challenge / nonce 全部取自暂存内容，不采信请求体回传值。否则调用方可以确认一个请求而为另一个客户端或另一组 scope 签发授权码
- 暂存内容以 GetDel 原子消费，一个 `request_id` 最多产出一个授权码；并发重复提交只有一个成功，其余返回 `40000`
- `approve: false` 同样返回 `200` 与一个 `redirect_uri`，其中携带 `error=access_denied` 与原始 `state`（RFC 6749 §4.1.2.1 要求把拒绝告知客户端，而非静默丢弃）
- 授权码有效期 5min，一次性使用，`family_id` 在此刻生成并由授权码传递给后续 token pair
- 客户端状态、`redirect_uri` 与 `scopes` 在本段**重新校验**：两段之间客户端被停用返回 `40402`，暂存的 `redirect_uri` 或 `scopes` 已不在客户端当前注册值中则返回 `40000`。管理员摘掉一个被攻陷的回调地址、或收回一个客户端的 admin scope 之后，不应该还有授权码继续按旧注册签发
- 按**用户**限流（`RATE_LIMIT_CONSENT_RPM`，默认 60/min），且只对 approve 路径计费——`approve: false` 的拒绝不铸码、不消耗配额；被限流的 approve 在消费暂存**之前**即返回 `42900`，窗口恢复后可用同一 `request_id` 重试，无需重新发起授权

**错误码**: `40000`（`request_id` / `approve` 缺失、未知字段、Content-Type 非 JSON、暂存已过期或已消费、`redirect_uri` 已不在客户端注册值中、暂存的 `scopes` 已超出客户端当前注册范围）、`40100`/`40101`/`40102`（未登录、token 已过期或 token 无效）、`40402`（两段之间客户端被停用，HTTP 状态为 `404`）、`40301`（账号已注销——本端点在 JWT 中间件之后，注销账号在中间件即被拦下，返回 `40301` 而非 service 层的 `40300`）、`42900`（请求过于频繁，按用户限流，仅 approve 路径计费，带 Retry-After）、`50300`（Redis 暂存不可读，fail-closed）、`50000`（服务器内部错误）

> `40402` 在本端点对应 HTTP `404` 而非 `401`。调用方是已登录的用户，其自身凭证没有问题，出问题的是第三方客户端；返回 `401` 会让授权页把用户推去重新登录，而重新登录无法解决客户端被停用。这也让业务码与 `{HTTP 状态}{序号}` 的编号规则保持一致。

**同路径 GET：同意页元数据**

```
GET /oauth/authorize/consent?request_id=ar_3f2a1b...
```

**Headers**: `Authorization: Bearer <access_token>`

同意页在渲染前调用本端点，读取**服务端校验过**的客户端元数据，而不是信任 consent URL 上可被伪造的 `client_name` / `scope` 参数——攻击者可以构造一条指向同意页的链接：带自己发起的合法 `request_id`，却伪造一个可信应用名，受害者看到的是 SAST、点「同意」实际授权给恶意应用。展示值必须来自本端点。

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "client_name": "Evento",
    "scopes": ["openid", "profile"],
    "expires_in": 600
  }
}
```

| 字段 | 说明 |
|------|------|
| `client_name` | 应用名，取自暂存（authorize 时从已验证客户端记录写入），URL 无法覆盖 |
| `scopes` | 该授权请求申请的 scope，同样来自暂存 |
| `expires_in` | 暂存剩余秒数，供页面显示截止时间并阻止超时后提交 |

**说明**：

- **peek 不消费**：读取暂存但不用 GetDel，查看页面不烧掉请求，用户随后仍可正常提交 `POST /oauth/authorize/consent`
- `request_id` 为 128-bit 随机值，不可枚举
- 本端点按**用户**限流（`RATE_LIMIT_CONSENT_INFO_RPM`，默认 60/min），而非 IP——校园 egress 共享一个 NAT IP，按 IP 限流会被单个学生耗尽全校配额；认证用户随机打 `request_id` 刷 Redis GET 有上限
- 暂存不存在或已过期返回 `40000`；Redis 暂存不可读返回 `50300`（fail-closed，同 POST）

**错误码**: `40000`（`request_id` 缺失 / 无效或已过期）、`40100`/`40101`/`40102`、`40301`（账号已注销）、`42900`（请求过于频繁，按用户限流）、`50300`、`50000`

---

### 5.3 Token 端点

```
POST /oauth/token
```

支持 `authorization_code` 和 `refresh_token` 两种 grant_type。公开客户端（first_party）仅凭 PKCE、无需 `client_secret`；机密客户端（third_party）须提供 `client_secret`。scope 包含 `openid` 时响应额外返回 `id_token`（EdDSA / Ed25519 签名 JWT）。此端点不遵循标准响应信封，请求体使用 `application/x-www-form-urlencoded`，成功和错误均使用 RFC 6749 格式。

**Request**（公开客户端 / PKCE，`application/x-www-form-urlencoded`）:

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=auth_code_abc123...&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5&code_verifier=pkce_verifier_raw_string...
```

**Request**（机密客户端 / client_secret，`application/x-www-form-urlencoded`）:

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=auth_code_abc123...&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5&client_secret=3K7mDzX434GbFm9YAePJ9FXQNjT6MF0U&code_verifier=pkce_verifier_raw_string...
```

**Response** `200`:

```json
{
  "access_token": "eyJhbGciOiJFZERTQSIs...",
  "refresh_token": "rt_abc123...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "id_token": "eyJhbGciOiJFZERTQSIs...",
  "scope": "openid profile"
}
```

**说明**：响应体固定额外返回 `id_token`（EdDSA / Ed25519 签名 JWT），详见 [8.4 ID Token](#84-id-token)。本服务要求所有 scope 都必须包含 `openid`（授权端点与客户端注册时均强制校验），因此不存在不返回 `id_token` 的情形；不含 `openid` 的授权请求会以 `invalid_scope` 被拒绝，纯 OAuth2（非 OIDC）模式不受支持。

**Access Token 的适用范围**：此处签发的 `access_token` 用于 `/userinfo` 及其他以本服务为 resource server 的 OAuth 受保护资源。token 的 `azp` claim 记录签发对象：内部会话端点（`/auth/logout` 等）只接受内置 first-party 客户端签发的 token，第三方 token 会得到 `403`（业务码 `40300`）。这不是限流或临时限制，而是权限边界：第三方获得用户授权意味着可以读取被授权的 claims，不意味着可以代替用户修改账号。要访问 `/user/*` 自助面需 `user:*` scope（任何客户端可申请，只操作本人记录，见 §5.1、§6.7）；要访问 `/admin/*` 管理面需 `admin:*`（仅 `third_party` 可持有，且用户须为管理员，见 §6.7）。

**Refresh Token 模式**（公开客户端，`application/x-www-form-urlencoded`）:

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=rt_abc123...&client_id=9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5
```

**Refresh Token 模式**（机密客户端，`application/x-www-form-urlencoded`）:

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=rt_abc123...&client_id=9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5&client_secret=3K7mDzX434GbFm9YAePJ9FXQNjT6MF0U
```

**响应头**：成功响应固定携带 `Cache-Control: no-store` 与 `Pragma: no-cache`（RFC 6749 §5.1）。若被共享缓存缓存，一个客户端的 token 可能被投递给另一个客户端。

**错误响应**（RFC 6749 §5.2，不使用标准信封）:

```json
{
  "error": "invalid_grant",
  "error_description": "授权码无效"
}
```

| HTTP | `error` | 触发条件 |
| ------ | --------- | ---------- |
| `400` | `invalid_request` | 缺少必填参数、Content-Type 非 `application/x-www-form-urlencoded`、重复参数 |
| `400` | `invalid_grant` | 授权码无效/已过期/已使用、PKCE 校验失败、`redirect_uri` 不一致、授权码或 refresh token 不属于该客户端、refresh token 已撤销或过期、账号已注销 |
| `400` | `unsupported_grant_type` | `grant_type` 非 `authorization_code` / `refresh_token` |
| `400` | `unauthorized_client` | 客户端未注册该 grant type |
| `400` | `invalid_scope` | 授权码携带的 scope 已不在客户端当前注册范围内（签发后被管理员收回）。该授权码仍被消耗，不可重放 |
| `401` | `invalid_client` | 客户端认证失败（RFC 6749 §5.2 单独规定此项为 401，其余皆为 400）。**不附带 `WWW-Authenticate`**：本服务只从表单体读取 `client_secret`，discovery 仅通告 `none` 与 `client_secret_post`，通告未实现的 Basic 方案会让客户端反复重试并始终失败 |
| `429` | `temporarily_unavailable` | 按调用方 IP 限流（`RATE_LIMIT_TOKEN_RPM`，默认 300 次/60s），附带 `Retry-After`。`/oauth/revoke` 与本端点共用同一限流器 |
| `500` | `server_error` | 服务器内部错误 |

**客户端认证**：

- 公开客户端（`oauth_clients.client_secret` 为 NULL）仅凭 PKCE 认证，**不得携带 `client_secret`**。携带则返回 `invalid_client`——这说明客户端搞错了自己的类型，静默接受会掩盖配置错误
- **所有客户端认证失败共用同一条 `error_description`（`客户端认证失败`）**，不区分「客户端不存在」「公开客户端多带了 secret」「机密客户端少带了 secret」「secret 不匹配」。文案若不同，调用方拿一个已知 `client_id` 各发一次带/不带 secret 的请求，就能判定该客户端是否存在、以及它是公开还是机密——`client_id` 本身按设计公开（出现在授权 URL 与前端代码里），需要保护的是客户端的配置，而「目标是公开客户端」对攻击者有价值。`/oauth/authorize` 出于同样理由对「停用」与「不存在」也回答一致，两个端点不应互相矛盾。具体失败原因保留在服务端日志与审计记录中
- 机密客户端必须提供 `client_secret`，以 SHA-256 + 常量时间比较校验
- 请求参数只从**请求体**读取，query string 被忽略。授权码与 refresh token 若出现在 URL 中会进入访问日志与浏览器历史
- 重复参数（如两个 `grant_type`）直接拒绝（RFC 6749 §3.2）。若择一采用，本服务与链路上的代理/网关可能对生效值产生分歧，即典型的参数走私缺口

**授权码模式行为**：

- 授权码单次使用。**PKCE 校验失败同样消耗授权码**——否则窃得授权码的攻击者可对着一个始终有效的 code 无限枚举 `code_verifier`
- 授权码重放（第二次兑换）触发 `family_id` 全链级联撤销：首次兑换签发的 access / refresh token 一并作废并失效其 auth-state 缓存（PRD §4.10）
- 授权码过期不触发级联撤销：过期的 code 从未被兑换，没有需要惩罚的 family

**Refresh Token 模式行为**：

- 轮换式：旧 refresh token 立即撤销，`sequence + 1`
- 重放已轮换的 refresh token 触发整条 family 级联撤销。轮换后 30s 内（`refreshGracePeriod`）的并发刷新视为良性，不触发级联撤销；超出窗口的重放才撤销整条 family
- **不支持 scope 收窄**。RFC 6749 §6 允许 refresh 时请求更小的 scope，但当前仓储层要求轮换后的 token pair 携带与当前完全一致的 scope，因此轮换后 scope 原样继承。客户端如需更小的 scope，须重新走一次授权流程。这是已知偏差
- **能力 family 生命周期封顶**：携带 `admin:*` / `user:*` 能力 scope 的 refresh family 受 `JWT_REFRESH_CAPABILITY_MAX_LIFETIME`（默认 `168h`，`0` 关闭）约束——从 family 首次授权起算，首个 refresh token 与每次轮换都按 `origin+cap` 夹紧到期时间，family 到点即撤销并返回 `invalid_grant`（审计 `refresh_family_expired`），客户端必须重新走授权。普通 OIDC family 与内部会话 family 不受此约束

---

### 5.4 Token 撤销

```
POST /oauth/revoke
```

**Request**（`application/x-www-form-urlencoded`）:

```http
POST /oauth/revoke
Content-Type: application/x-www-form-urlencoded

token=rt_abc123...&token_type_hint=refresh_token&client_id=9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5
```

| 参数 | 必填 | 说明 |
| ------ | ------ | ------ |
| `token` | 是 | 待撤销的 refresh token 或 access token |
| `token_type_hint` | 否 | `refresh_token` / `access_token`，仅调整查找顺序 |
| `client_id` | 是 | 客户端标识 |
| `client_secret` | 条件 | 机密客户端必填 |

**Response** `200`：空响应体。

**说明**:

- 撤销整条 token family。客户端要求撤销 family 中任一 token，意味着结束该会话；若只撤销单个 token，同族 access token 在其 TTL 内仍然可用，与调用方意图相悖
- 未知、已撤销的 token **一律返回 `200`**（RFC 7009 §2.2）。客户端的诉求是「该 token 不再可用」，这已经成立；反之则会把本端点变成探测 token 是否存在的 oracle
- `token_type_hint` 猜错只影响查找顺序，token 仍会被撤销（RFC 7009 §2.1）
- 撤销 access token 时**验证签名**后取其 `jti`，而非仅解码 JWT。未验签的 claim 是攻击者可控的，若信任其中的 `jti`，任何人伪造一个即可撤销任意 family
- **提交已过期的 access token 同样会撤销整条 family**，而不是当作「查不到」直接回 `200`。本端点的语义是 family 级：提交的那个 access token 自己失效，不代表它所属的 family 失效——同族 refresh token 可能还有数十天寿命（默认 `JWT_REFRESH_TOKEN_EXPIRY=720h`），而客户端闲置后登出时，手上的 access token 恰恰通常已经过期。此时只放宽 `exp` 一项校验：签名、`kid`、`iss`、`aud`、`nbf` 全部照验，归属仍以数据库行的 `client_id` 判定，因此伪造 `jti` 换不到别人的 family
- 不属于该客户端的 token 视为「未找到」，同样返回 `200`，因此一个客户端无法结束另一个客户端的会话
- 客户端认证失败返回 `401 invalid_client`，`token` 缺失返回 `400 invalid_request`，限流返回 `429 temporarily_unavailable`（与 `/oauth/token` 共用同一按 IP 限流器）
- **撤销事务失败返回 `500 server_error`，不返回 `200`**。RFC 7009 的成功语义是「该 token 不再可用」；数据库故障时谎报 `200` 会让客户端以为会话已终止而不再重试，实际 token 在其整个 TTL 内仍然有效

---

### 5.5 授权应用管理

用户在同意页授权过的应用在本节管理。两个端点都要求 Bearer 认证，使用标准信封。

```
GET /oauth/grants
```

**Headers**: `Authorization: Bearer <access_token>`

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "grants": [
      {
        "client_id": 3,
        "client_key": "9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5",
        "client_name": "Evento",
        "client_type": "third_party",
        "redirect_uris": ["https://evento.sast.fun/oauth"],
        "is_active": true,
        "scopes": ["openid", "profile"],
        "last_authorized_at": "2026-05-28T12:00:00Z"
      }
    ]
  }
}
```

**说明**：

- 返回该用户授权过的**不同应用**，每个客户端一行，取最近一次授权记录：`last_authorized_at` 是该用户对该客户端最近一次点击同意的时间，`scopes` 为那次授权的 scope
- 授权记录是**长效持久化**的（V009 起存于独立的 `oauth_grants` 表，与一次性授权码分离），不会随授权码过期或定时清理消失；同一个应用重复授权是**覆盖**记录而非累积
- 客户端被停用（`is_active: false`）仍会列出——用户需要看到「我授权过但已失效」的应用，而不是凭空消失；此时该客户端的 token 已被停用事务撤销
- `client_id` 是客户端**主键**（与客户端列表的 `id` 一致，即 `DELETE /oauth/grants/:client_id` 要用的值）；`client_key` 才是客户端对外标识（授权端点与 token 交换里的 `client_id`）

> **限流**：列表与撤销按**用户**分别计费（`RATE_LIMIT_GRANTS_RPM`，默认各 60/min），fail-open（PRD §6.0）。两者共用键值会把「读列表」的配额与「切掉可疑应用」的配额混在一起——一个轮询列表的页面会耗尽用户用于撤销的预算，而撤销恰是用户想赶在攻击窗口内完成的动作；故拆成独立预算。超限返回 `42900` 并带 `Retry-After`，与 consent 提交一致。

```
DELETE /oauth/grants/:client_id
```

**Headers**: `Authorization: Bearer <access_token>`

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "message": "已撤销该应用的授权"
  }
}
```

**说明**：

- `:client_id` 为客户端主键（`GET /oauth/grants` 返回的 `client_id`）
- 撤销语义是「断开该应用的访问」：先撤销该用户持有该客户端的全部活跃 Access / Refresh Token 并失效对应 auth-state 缓存，再在一个事务内删除该客户端的授权记录（`oauth_grants`）**和在途授权码**（`oauth_authorizations`）。应用随即从已授权列表消失，下次使用必须重新走同意页；在途授权码一并删除，撤销前几分钟签发的 code 也不会再兑换出新 token
- 两步各为独立事务，token 撤销在前：即使删除授权历史失败，该应用的访问已被切断（fail-closed），只是列表仍可能短暂显示它
- 撤销一个从未授权过的客户端返回 `200`（幂等）：用户的诉求「该应用不再有我的授权」已经成立
- 审计 action 为 `oauth_grant_revoke`（`resource = oauth`）。`resource_id` 是被撤销客户端的主键，`actor_client_id` 是调用方自己的 `azp`：这条 action 的行为主体与被操作对象不是同一个客户端

**错误码**：`40000`（`client_id` 非正整数）、`40100`/`40101`/`40102`（未登录、token 已过期或无效）、`40301`（账号已注销，JWT 中间件即拦下）、`50000`

---

## 6. 管理后台（Admin）

> **实现状态**：本章全部端点已注册。
>
> 以下七处对 OpenAPI 契约做了收紧，实现按本文档为准：
>
> 1. **`PUT /admin/users/:id` 不接受 `state: is_deleted`**，返回 `422`。注销必须走 `DELETE`，恢复必须走 `PUT .../restore` —— 只有这两条路径会在同一事务内撤销该用户的全部 Token。若允许 PUT 直接置为 `is_deleted`，会留下「账号已注销但 Refresh Token 仍可换新 Access Token」的窗口。对已注销用户执行 PUT 同样返回 `422`，需先恢复。
> 2. **`email_type` 只能与 `login_email` 一同提交，且必须与其域名一致**，否则返回 `400`。V001 触发器 `auto_set_email_type` 仅在 `login_email` 出现在 UPDATE 列中时才重算该字段，单独提交 `email_type` 会写入与邮箱域名矛盾的值。
> 3. **`PUT /admin/oauth-clients/:id` 与 `POST /admin/oauth-clients/:id/rotate-secret` 是乐观并发写**：请求读取的注册行若在写入前被其他请求改动，返回 `409`（`40900`，文案「OAuth 客户端配置已被其他操作修改，请刷新后重试」），不自动重试。该接口的保护规则（内置客户端不可改 `redirect_uris`、能力 scope 只能由控制台授予、收窄 scope 需撤销 Token）全部基于读取到的行做判定；判定与写入之间若允许行变动，一个委派 Token 就能在被授予 `admin:read` 的客户端的回调地址上做手脚，把授权码引向任意主机。返回码复用 `40900` 而非新开代码：客户端要处理的动作与「资源已存在」同属「重新读取后再决定」，文案已区分两者。
> 4. **`page_size` 上限统一为 100**（含 `/admin/audit-logs` 与 `/admin/alumni-requests`）。超出上限返回 `400`，不截断——静默截断会让调用方拿到的 `page_size` 与请求值对不上。`page` / `page_size` 传非正整数或非数字同样返回 `400`，不静默回落默认值。`page` 另有上限 2^30：偏移量由 `page × page_size` 算出，`page` 过大时该乘积会整数溢出，`4611686018427387905` 会绕回 0，结果回显了请求的页码却返回第一页；溢出按 `400` 拒绝，而不是截断。
> 5. **`keyword` 长度上限 255**（所匹配列的最宽列宽）。超长返回 `400`：该参数会展开为多个无法走索引的 `ILIKE` 加一次全表 `COUNT(*)`，且本组端点未接入限流。
> 6. **批量接口单次上限**：`GET /admin/users/batch` 的 `ids` 最多 100 个、`PUT /admin/users` 的 `ids` 最多 500 个，超出返回 `400`（不截断——静默截断会让调用方拿到的结果无法与其输入对齐）。
> 7. **审批建号工单时学号必须可解析出入学年份**：`POST /admin/alumni-requests/:id/approve` 遇到无法解析的 `student_id` 返回 `400`（`40000`，文案「学号无法解析入学年份，请驳回该申请」），并记一条 `slog` 错误。提交侧只校验该字段非空与长度，因此审核人是第一个看到此类值的人；`400` 而非 `500`：问题出在工单数据上，审核人有一个明确动作（驳回），而 `500` 会把一张数据有问题的工单报成服务故障。控制台建号路径（`POST /admin/users`）对同一条件本就返回 `400`，两条路径现在一致。
>
> 另有三条契约未写明的管理员自我保护规则，均返回 `403`：不可修改自己的 `role`；不可注销自己的账号；不可将系统中最后一名活跃管理员降权或注销（「活跃」指 `role = admin` 且 `state <> is_deleted`）。三者都会让自己失去撤销该操作的权限，因此无法自行恢复。前两条对 manager 同样适用（manager 亦不可改自己的 `role`、注销自己的账号）。
>
> manager（部长）角色的边界也在此层：可写除 admin 角色账号之外的一切用户（升降 lecturer / manager / member / freshman，含自我复制——把他人升为 manager），但**不可写 admin 角色账号**（编辑 / 升降 / 注销 / 恢复均 403）且**不可授予 admin 角色**（建号 / 编辑 / 批量，403 或逐项失败）——管理分层的下级不能触碰上级、不能制造上级。OAuth 客户端、审计日志与校友工单对 manager 一律 403（技术信息面）。
>
> `department` 筛选跨表关联 `profile`，采用 `LEFT JOIN`，因此无 `profile` 行的用户在**不带** `department` 筛选时正常出现在列表中（`department` 为 `null`）；带该筛选时自然被排除。

**鉴权：两道互不蕴含的门**

本章每个端点同时经过角色门与 scope 门，缺任一均返回 `403 40300`：

- **角色门**回答「这个用户是否被允许」。角色取自数据库行而非 token claim，因此降权在下一个请求即生效。
- **scope 门**回答「这个凭证是否被授权」，只约束委派调用。内置控制台 token（`azp` 等于 `INTERNAL_OAUTH_CLIENT_ID` 或无 `azp`）豁免此门，其上限即角色门。

**委派调用**：任何 `third_party` 客户端，只要其注册的 `scopes` 含 admin scope，即可代管理员调用本章端点 —— 读端点接受 `admin:read` 或 `admin:write`，写端点要求 `admin:write`。不持有 admin scope 的第三方 token 一律被拒，无论其用户角色为何。

判定依据只有注册表的 `scopes` 一列，不存在被硬编码的客户端名单：任何客户端的可请求 scope 都被钉死在其注册值内，而 `first_party` 无论注册值如何都拿不到 admin scope（见 §5.1），因此「token 携带 admin scope」本身就证明了「该注册被授予过它」。授予由 `POST` / `PUT /admin/oauth-clients` 把守，条件见 §6.7。

委派 token 的 `sub` 仍是那位管理员本人，权限上限始终是该用户的角色——普通成员持 admin scope 被角色门拒绝，admin 角色用户才能让 admin scope 生效，降权下一请求即失效。admin scope 允许 `refresh_token`：`/admin` 的角色门从数据库行读取主体角色，刷新一个 admin-scoped token 不会拓宽谁能用它；但携带能力 scope 的 refresh family 受 `JWT_REFRESH_CAPABILITY_MAX_LIFETIME`（默认 `168h`）**生命周期封顶**，从首次授权起算、到点即撤销并需重新授权（§5.4）。停用方式是把该客户端置为 `is_active = false`，同一操作会撤销它的全部存活 token。

**一个接入方用一个客户端即可**：一个 `third_party` 机密客户端可同时持有 `admin:*`（管理）与 `user:*`（自助），refresh 允许（受同一生命周期封顶约束）。普通用户经它自助读/改自己的资料，admin 角色用户经它查人/改角色/封禁——能力由 `/admin` 的角色门按 token 主体区分，无需拆客户端。接入应用读当前登录用户只能经 `/userinfo`（§8.3）。

**`/user/*` 自助面**：token 必须携带 `user:read` / `user:write` 才能访问，`user` scope 对任何客户端类型开放（§5.1、§6.7）——`/user/*` 每个端点都只操作 token 主体本人的记录，所以应用持有 `user:*` 只是代表用户本人自助，不是查他人。被授予对应 user scope 的客户端（经控制台 `POST` / `PUT /admin/oauth-clients`），其 token 即可访问相应 `/user/*` 端点——读端点接受 `user:read` 或 `user:write`，写端点要求 `user:write`，内置控制台 token 豁免 scope 门。没有 user scope 的 token 一律 `403 40300`。要读当前登录用户的 OIDC 视图，用 `GET /userinfo`（见 §8.3）——它是全服务唯一不要求能力 scope 就服务第三方 token 的端点。字段对应关系：`login_email` → `email`，`nickname` → `preferred_username`（无昵称时回落为真名），`avatar` → `picture`，用户 ID 为字符串形式的 `sub`，角色为 `role`（`profile` scope，取自签发时的数据库行）。`/userinfo` **不返回** `state`、`student_id`、`college`、`major`、`phone_number`、`qq_number`；需要这些字段时，内置控制台直接读 `/user/profile`（返回全部报名字段），接入应用则需 admin token 走 `GET /admin/users/:id`。

客户端可以共用同一组 `redirect_uris`：`redirect_uri` 只需存在于**该 client 自己**的注册列表中，不要求全局唯一，因此一个应用用一个回调端点承载两条腿即可，按 `state` 区分。

### 6.1 用户列表

```
GET /admin/users
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin / manager / lecturer 角色），委派调用需 `admin:read` 或 `admin:write` scope

**Query Parameters**:

| 参数 | 说明 |
| ------ | ------ |
| `page` | 页码，默认 1，最小 1，最大 2^30（超出范围或溢出返回 `40000`） |
| `page_size` | 每页条数，默认 20，最大 100 |
| `role` | 筛选角色：freshman / member / manager / lecturer / admin |
| `state` | 筛选状态：on_sast / retired_sast / njupter / is_deleted |
| `department` | 筛选部门：software / media / electronics / office / liaison / publicity / competition（附录 A，目录见 `GET /departments`） |
| `student_id` | 筛选学号 |
| `keyword` | 搜索关键词（账号 ID/姓名/学号/邮箱/QQ/昵称/博客/仓库链接模糊匹配，大小写不敏感；另匹配姓名拼音首字母，如 `lhq` 命中 `刘华强`（多音字取默认读音，姓氏异读请改用汉字搜）；手机号仅 admin 角色参与匹配；`%`、`_`、`\` 按字面量处理，不作通配符） |
| `needs_completion` | 筛选资料待补全账号（§3.0）：`true` 只列出待补全的，`false` 只列出已完整的，不传则不筛选 |

**说明**：

- 角色视图：`phone_number` 仅 **admin / manager** 视角返回；lecturer 视角该字段**不存在**（既不 null 也不空串——"未披露"不能读成"未填写"）。`qq_number` 与其余字段所有角色一致。`keyword` 匹配遵循同一规则：`phone_number` 列仅在 admin / manager 调用时参与匹配，lecturer 的关键词不会命中手机号——搜索谓词与响应裁剪同边界，避免通过搜索对不可见字段做存在性探测。
- 不带 `state` 筛选时列表包含已注销用户（`state = is_deleted`），否则无法找到并恢复它们。

`needs_completion` 只接受 `true` / `false` 字面量，其他值返回 `40000` 而非按 `false` 处理——`needs_completion=ture` 若被静默当作 `false`，会列出与调用者意图完全相反的结果且看不出错。该筛选用于清理旧库迁移遗留数据，配合响应里的 `incomplete_fields` 可直接看出每个账号缺哪些字段。

**错误码**：`40000`（分页参数非法 / `role`、`state`、`department`、`needs_completion` 取值非法）、`40100`、`40300`。

**Response** `200`（admin / manager 视角；lecturer 视角无 `phone_number`）:

```json
{
  "users": [
    {
      "id": 1,
      "name": "张三",
      "student_id": "B2404****",
      "college": "计算机学院、软件学院、网络空间安全学院",
      "major": "软件工程",
      "login_email": "b2404****@njupt.edu.cn",
      "role": "freshman",
      "state": "njupter",
      "email_type": "njupt_email",
      "phone_number": "13800138000",
      "qq_number": "1234567890",
      "department": "software",
      "profile_needs_completion": false,
      "incomplete_fields": [],
      "state_manual": false,
      "deleted_at": null,
      "created_at": "2026-05-28T12:00:00Z",
      "updated_at": "2026-05-28T12:00:00Z"
    }
  ],
  "total": 500,
  "page": 1,
  "page_size": 20
}
```

---

### 6.2 用户详情

```
GET /admin/users/:id
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin / manager / lecturer 角色），委派调用需 `admin:read` 或 `admin:write` scope

**说明**：`id` 非数字或非正整数一律返回 `404`（与用户不存在同一响应），不区分两者。

- 完整档案（含联系方式与第三方绑定）；`phone_number` 仅 **admin / manager** 视角返回，lecturer 视角该字段**不存在**（既不 null 也不空串）。其余字段（`qq_number` / 第三方绑定 / `profile.email` 等）所有角色可见。
- `identities` 不含第三方 `access_token` / `refresh_token`，也不含 `identity_data`——该字段存的是第三方返回的完整用户对象（飞书含 `mobile`、`email`、`enterprise_email`、`employee_no`），列出绑定不等于交出绑定背后的联系方式。
- `state_manual` 说明 `state` 的来源：`true` = 管理员手写钉住（该账号跳过自动推导与清算批次，值是人做的判断），`false` = 由状态机按 role + 学号入学年份 + 当前学年推导。`GET /admin/users`、`GET /admin/users/:id` 与 `GET /admin/users/batch` 同带此字段，admin / manager / lecturer 视角一致——能看见 `state` 就必须能看见它是事实还是裁决，否则「要不要发 `state_auto` 解除钉住」这个判断无从做出。`deleted_at`（V023）在已注销账号上非空，是物理清除时钟的读数：控制台据此展示剩余宽限（超过 `RETENTION_DELETED_USER_AGE` 后行被硬删，restore 返回 `404`）；活跃账号恒为 `null`。

**错误码**：`40100`、`40300`、`40401`。

**Response** `200`:

```json
{
  "id": 1,
  "name": "张三",
  "student_id": "B2404****",
  "college": "计算机学院、软件学院、网络空间安全学院",
  "major": "软件工程",
  "login_email": "b2404****@njupt.edu.cn",
  "role": "freshman",
  "state": "njupter",
  "email_type": "njupt_email",
  "phone_number": "13800138000",
  "qq_number": "1234567890",
  "profile_needs_completion": false,
  "incomplete_fields": [],
  "state_manual": false,
  "profile": { ... },
  "identities": [ ... ],
  "created_at": "2026-05-28T12:00:00Z",
  "updated_at": "2026-05-28T12:00:00Z"
}
```

---

### 6.2.1 创建用户（管理员建号）

```
POST /admin/users
```

为无法自助注册的人员建号，例如已毕业成员：他们没有 sast.fun 邮箱，学生邮箱也已不可用，注册白名单（§1.6/1.7）会阻止其自助注册。管理员在此建号，`login_email` 填其学生邮箱；可选 `personal_email` 在同一事务内直绑为 `other_mail` 登录身份。

**Headers**: `Authorization: Bearer <access_token>`（需 admin / manager 角色），委派调用需 `admin:write` scope

**Request**:

```json
{
  "name": "张三",
  "student_id": "B24040525",
  "phone_number": "13800138000",
  "qq_number": "12345",
  "login_email": "b24040525@njupt.edu.cn",
  "major": "软件工程",
  "college": "计算机学院、软件学院、网络空间安全学院",
  "personal_email": "zhangsan@qq.com",
  "role": "member",
  "state": "retired_sast"
}
```

| 字段 | 必填 | 说明 |
| ------ | ---- | ------ |
| `name` | ✓ | 姓名（≤255 字，仅汉字与间隔号 `·` 及其常见变体） |
| `student_id` | ✓ | 学号（≤50 字，全库唯一，占用判定不区分大小写与首尾空白：`b24040525` 与 `B24040525` 视为同一学号） |
| `phone_number` | ✓ | 手机号（≤20 字） |
| `qq_number` | ✓ | QQ 号（≤20 字） |
| `login_email` | ✓ | 主登录邮箱，仅接受注册白名单域名（`@njupt.edu.cn` / `sast.fun`），全库唯一；`@njupt.edu.cn` 地址的前缀须为学号样式（1 位字母 + 8 位数字，或纯 8 位数字）；`email_type` 由服务端按域名派生，无需也不可自行指定。前缀不等于提交学号时查表校验：若前缀是其他账号的学号返回 `40902`「login_email 前缀与其他账号学号冲突」（大小写不敏感） |
| `major` | – | 专业（≤50 字），缺省空串 |
| `college` | – | 学院（college_enum 枚举），缺省「其他」 |
| `personal_email` | – | 个人邮箱；提供时在同一事务内直绑为 `other_mail` 登录身份（管理员背书、免邮箱验证），绑定后可用于登录和密码重置（§1.8/1.9）。不可与 `login_email` 相同，不得已被其他账号占用（作为主登录邮箱或已绑身份），**不接受 `@njupt.edu.cn` 域**（校园邮箱是登录身份不是个人邮箱），且**仅 admin 角色可提交**（直绑是免验证的身份断言，manager 提交返回 `403`（`40300`）） |
| `role` | – | freshman / member / manager / lecturer / admin，缺省 member；manager 调用时不可为 admin（403） |
| `state` | – | njupter / on_sast / retired_sast；不接受 `is_deleted`（新建即注销无意义，返回 `42200`）。**缺省由自动状态机推导**（role + 学号入学年份 + 当前学年；毕业生学号旧 → retired_sast，在校 lecturer/admin → on_sast，在校 freshman/member/manager → njupter）；显式传 `state` 则作为钉住值写入，该账号从此跳过自动推导与清算批次 |

**Response** `200`:

```json
{
  "id": 2001,
  "login_email": "b24040525@njupt.edu.cn",
  "initial_password": "<system-generated-initial-password>"
}
```

`initial_password` 是系统生成的随机初始密码，仅在本次响应中返回，不落库也不入审计。管理员需线下转达给成员；成员首次可凭 `login_email`（或绑定后的 `personal_email`）+ 初始密码登录，随后经「修改密码」或「忘记密码」更换。

**说明**:
- 全程走 `admin_user_create` 审计。成功时 detail 记录 `login_email` / `role` / `state`，绑定个人邮箱再记 `bound_email`；失败时 detail 记录 `login_email`，若提交了 `personal_email` 则另记 `attempted_personal_email`，并带 `success = false` 与对应 `err_code`。
- 严格新建：同一 `login_email` / `student_id` 重复建号因唯一约束返回 `409`，服务端不静默复用旧账号；存量账号的补充绑定不归本接口管。
- 本接口只建账号与绑定，不签发 token；初始会话由成员首次登录时建立。

**错误码**: `40000`（必填缺失 / 格式 / 域白名单 / 枚举非法、`personal_email` 与 `login_email` 相同、`personal_email` 为校园邮箱域）、`40022`（`login_email` 前缀非学号样式）、`40901`（主邮箱或绑定邮箱已被占用）、`40902`（学号已被占用（大小写不敏感）、或 `login_email` 前缀与其他账号学号冲突）、`42200`（`state` 为 `is_deleted`）、`40100`、`40300`（manager 提交 `personal_email`、授予 admin 角色等越权）。

---

### 6.3 更新用户

```
PUT /admin/users/:id
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin / manager 角色），委派调用需 `admin:write` scope

**Request**（所有字段可选，仅传需要修改的字段）:

```json
{
  "name": "张三",
  "phone_number": "13800138000",
  "qq_number": "1234567890",
  "student_id": "B2404****",
  "college": "计算机学院、软件学院、网络空间安全学院",
  "major": "软件工程",
  "login_email": "b2404****@njupt.edu.cn",
  "role": "member",
  "state": "on_sast",
  "email_type": "njupt_email",
  "personal_email": "zhangsan@qq.com",
  "department": "electronics"
}
```

**说明**：

- 至少传一个字段，否则返回 `400`。未知字段（含 `password`、`token_version`、`id`、`profile`）一律返回 `400`，不静默忽略。
- `name` / `phone_number` / `qq_number` / `student_id` 不可传空串（列为 `NOT NULL`）；`major` 可置空。长度按 V001 列宽校验，中文按字符数而非字节数计。
- `login_email` 域名限 `@njupt.edu.cn` / `@sast.fun`，会被规范化为小写；修改后触发器重算 `email_type`。`@njupt.edu.cn` 地址的前缀须为学号样式（1 位字母 + 8 位数字，或纯 8 位数字），否则返回 `40022`。**仅 admin 角色可修改**：改写主登录邮箱是免验证的身份断言，且忘记密码验证码发往该地址（`@sast.fun` 前缀无格式约束），manager 提交返回 `403`（`40300`）；`email_type` 只能随 `login_email` 提交，连带同样受限。建号（§6.2.1）不受影响——manager 建号本就持有初始密码。改写时若前缀（大小写不敏感）不等于该账号生效学号（本次提交或行内现值），查库校验：前缀是其他账号的学号则返回 `40902`「login_email 前缀与其他账号学号冲突」；仅改 `student_id` 不触发此查库
- `role` 实际发生变化时，同一事务内递增 `token_version` 并撤销该用户全部 Token，响应 `message` 变为 `"用户信息更新成功，已撤销该用户的全部 Token"`。仅提交与当前值相同的 `role` 不算变化，不触发撤销。
- `state` 可在 `njupter` / `on_sast` / `retired_sast` 之间任意修改（供管理员纠错），但不接受 `is_deleted`。**手写的 state 是钉住（pin）**：该账号从此由管理员接管，自动推导与定时清算批次一律跳过它。
- `state_auto`（布尔，可选）：恢复该账号的自动状态机——按 role + 学号入学年份 + 当前学年重新推导 `state` 并解除钉住，同一事务内完成。与 `state` 互斥，同时提交返回 `400`。用于误钉后的恢复；留级 / 延毕等例外账号不传此字段、保持手写钉住即可。
- `student_id` 修改时占用判定**不区分大小写与首尾空白**（`lower(btrim())`）：`b24040525` 与 `B24040525` 视为同一学号，避免在既有账号旁开立变体重复号；本账号自身的学号（含仅大小写归一）不算冲突。
- `personal_email` 提供时，在**同一事务**内将地址直绑为 `other_mail` 登录身份（管理员背书、免邮箱验证），绑定后可用于登录和密码重置（与建号时的绑定同一语义，是已有账号的救援通道，§1.8/1.9）。不可与 `login_email` 相同（含本次修改后的值），不得已被其他账号占用，且每账号 `other_mail` 绑定总数不超过 2 个；不可对已注销用户绑定；**不接受 `@njupt.edu.cn` 域**（校园邮箱是登录身份不是个人邮箱），且**仅 admin 角色可提交**（manager 提交返回 `403`（`40300`））。
- `department` 写入 `profile` 行，语义与 `PUT /user/profile` 的同名字段完全一致：传值即设置，传空字符串清空为 `null`，缺省不修改；取值见附录 A（目录见 `GET /departments`）。与其它字段同一事务提交，不触动 `token_version` 也不撤销会话——部门不是授权输入。这是管理员归置存量账号部门的通道，自助修改之外的另一条路；审计 `detail` 记录字段名 `department`，不记录其值。
- 其余 `profile` 表展示字段（`nickname`、`intro` 等）不在本接口：它们只应归属用户自己的 `PUT /user/profile`，传入会被严格解码器拒绝（40000）。

**错误码**：`40000`（字段校验失败 / 未知字段 / 无可更新字段 / `personal_email` 与 `login_email` 相同、`personal_email` 为校园邮箱域 / `department` 取值非法）、`40100`、`40300`（改自己的 role / 降权最后一名管理员 / manager 绑定 `personal_email` / manager 修改 `login_email`）、`40401`、`40901`（邮箱已被占用）、`40902`（学号已被占用（大小写不敏感）、或 `login_email` 前缀与其他账号学号冲突）、`40905`（`other_mail` 绑定数量已达上限）、`42200`（`state` 为 `is_deleted` 或目标已注销）。

**Response** `200`:

```json
{
  "message": "用户信息更新成功"
}
```

---

### 6.4 注销用户（软删除）

```
DELETE /admin/users/:id
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin / manager 角色），委派调用需 `admin:write` scope

**Response** `200`:

```json
{
  "message": "用户已注销"
}
```

**说明**: 将 `user.state` 设为 `is_deleted`，保留数据；同一事务内递增 `token_version` 并撤销该用户全部 Access / Refresh Token（应用层逐个撤销，非 DB 级联删除），撤销的 JTI 写入 outbox，worker 失效其 auth-state 缓存。V023 起注销事务同时盖 `deleted_at` 章：这是后续物理清除的时钟。

**实质删除（V023）**：retention worker 每小时扫描 `state = 'is_deleted'` 且 `deleted_at` 早于 `RETENTION_DELETED_USER_AGE`（默认 30 天，`0` 禁用，低于 24h 拒绝启动）的行并**物理删除**：级联清除 profile / identities / token 元数据 / grants / badge，`audit_logs` 与校友工单的引用置 NULL（历史存活），`login_email` / `student_id` 唯一约束释放（同邮箱可重新注册），每账号同一事务写一条 `user_purge` 审计行（无 PII），COS 头像对象在事务外删除（失败仅记日志留孤儿）。宽限期内（默认 30 天）可正常 restore；超期后行已不存在，restore 返回 `404`。用户列表/详情的 `deleted_at` 字段供控制台展示剩余宽限。

不可注销自己的账号，也不可注销系统中最后一名活跃管理员，均返回 `403`。重复注销返回 `422`。

**错误码**：`40100`、`40300`、`40401`、`42200`（用户已注销）。

---

### 6.5 恢复已注销用户

```
PUT /admin/users/:id/restore
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin / manager 角色），委派调用需 `admin:write` scope

**Response** `200`:

```json
{
  "message": "用户已恢复"
}
```

**说明**: 将 `user.state` 从 `is_deleted` 恢复，并按自动状态机重新推导（role + 学号入学年份 + 当前学年），同时解除钉住并清空 `deleted_at`——注销时的 `is_deleted` 覆盖了此前的手写值，钉住无从保留，恢复即回到自动推导；需要重新钉住的管理员在恢复后再提交一次 `state` 即可。已撤销的 token 不恢复，需用户重新登录。仅在宽限期内可用：超期后行已被物理删除，返回 `404`（见 §6.4 实质删除）。

对未注销的用户调用返回 `422`。

**错误码**：`40100`、`40300`、`40401`、`42200`（用户未被注销）。

---

### 6.5.1 批量查询用户（按 ID）

```
GET /admin/users/batch?ids=1,2,3
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin / manager / lecturer 角色），委派调用需 `admin:read` 或 `admin:write` scope

**Query Parameters**:

| 参数 | 说明 |
| ------ | ------ |
| `ids` | 逗号分隔的用户 ID 列表，单次最多 **100** 个，超过需分页调用 |

**说明**：

- 返回的 `users` 数组**按请求顺序**排列（People 的邮件批次目标 / 阅卷列表需要与输入对齐），重复 ID 只返回一次（按首次出现位置）。
- **不存在的 ID 直接缺席**（不报错，调用方自行 diff 重试）；已注销用户照常返回（与 `GET /admin/users/:id` 一致）。
- 每条记录字段与 `GET /admin/users/:id` 完全一致（含 `profile` / `identities`），People 可直接复用现有转换逻辑。`phone_number` 同样按视角返回：仅 **admin / manager** 可见，lecturer 视角该字段**不存在**（既不 null 也不空串），与 `:id` 一致。
- `ids` 缺失、含非数字/非正整数段（如 `1,abc,2`、`1,,2`）、超过 100 个，均返回 `400`——静默丢弃非法段会返回一个无法与输入对齐的列表。

**错误码**：`40000`（ids 缺失 / 非法 / 超上限）、`40100`、`40300`。

**Response** `200`:

```json
{
  "users": [
    {
      "id": 1,
      "name": "张三",
      "student_id": "B2404****",
      "college": "计算机学院、软件学院、网络空间安全学院",
      "major": "软件工程",
      "login_email": "b2404****@njupt.edu.cn",
      "role": "freshman",
      "state": "njupter",
      "email_type": "njupt_email",
      "phone_number": "13800138000",
      "qq_number": "1234567890",
      "profile_needs_completion": false,
      "incomplete_fields": [],
      "state_manual": false,
      "profile": { ... },
      "identities": [ ... ],
      "created_at": "2026-05-28T12:00:00Z",
      "updated_at": "2026-05-28T12:00:00Z"
    }
  ]
}
```

---

### 6.5.2 批量修改用户（角色 / 部门）

```
PUT /admin/users
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin / manager 角色），委派调用需 `admin:write` scope

**Request**:

```json
{
  "ids": [1, 2, 3],
  "role": "member",
  "department": "office"
}
```

**说明**：

- `ids` 单次最多 **500** 个（招新录取批量升级一次可覆盖），重复 ID 去重后只执行一次；`role` 枚举与单条接口一致：freshman / member / manager / lecturer / admin。manager 调用时逐项拒绝 admin 目标账号与 `role=admin`（`无权操作管理员账号` / `不可授予 admin 角色`）；升 / 降 lecturer、manager（自我复制）与其余组合允许。
- `role` 与 `department` 至少传一项，两者都不传返回 `400`（`没有需要更新的字段`）；也可以两项同传，每个 ID 一次事务同时落地。
- `department` 语义与 `PUT /admin/users/:id` / `PUT /user/profile` 完全一致：传值即设置、传空字符串清空为 `null`、缺省不修改；取值见附录 A（目录见 `GET /departments`）。部门不是授权输入，不触动 `token_version` 也不撤销会话。这是下游系统（如 SAST People）按批次同步成员部门的通道（issue #99）。
- **逐条独立执行（非原子）**：每个 ID 走与 `PUT /admin/users/:id` 完全相同的守卫与事务——不可修改自己的角色（403 语义，改部门不受限）、系统至少保留一名管理员、已注销用户拒绝（需先恢复）；角色实际变化时同一事务递增 `token_version` 并撤销该用户全部 Token。**freshman→member 批量录取后，被录取者需重新登录一次**（与单条行为一致）。
- 请求本身合法即返回 `200`，**失败是逐条数据而非传输错误**：`results` 与去重后的 ids 一一对应，调用方对失败项重试或告警。成功项回显实际应用的变更（`role` / `department`，清空时 `department` 为 `""`），失败项只带 `reason`，不回显未落地的值。
- 未知字段 / 尾部多余内容返回 `400`（strict 解码）。
- 审计：每个 ID 各记一条 `admin_user_update`，detail 含 `"batch": true` 标记与变更字段名列表，便于控制台区分批量操作与单条编辑。

**错误码**：`40000`（ids 为空 / 超过 500 / 含非正整数 / role 取值非法 / department 取值非法 / 两项均缺省 / 未知字段）、`40100`、`40300`。

**Response** `200`:

```json
{
  "results": [
    { "id": 1, "success": true, "role": "member", "department": "office" },
    { "id": 2, "success": false, "reason": "用户不存在" },
    { "id": 3, "success": false, "reason": "用户已注销，请先恢复后再编辑" }
  ]
}
```

仅改部门时不带 `role` 键（`department`-only 请求的成功项只有 `department` 回显）；`reason` 取值：`用户不存在` / `用户已注销，请先恢复后再编辑` / `不可修改自己的角色` / `系统中至少需要保留一名管理员` / `服务器内部错误`。

---

### 6.6 OAuth 客户端列表

```
GET /admin/oauth-clients
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin 角色），委派调用需 `admin:read` 或 `admin:write` scope

**Response** `200`:

```json
{
  "clients": [
    {
      "id": 1,
      "client_id": "9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5",
      "client_name": "Evento",
      "client_type": "first_party",
      "redirect_uris": ["https://evento.sast.fun/oauth"],
      "grant_types": ["authorization_code", "refresh_token"],
      "scopes": ["openid", "profile"],
      "is_active": true,
      "owner_user_id": 12,
      "created_at": "2026-05-28T12:00:00Z",
      "updated_at": "2026-05-28T12:00:00Z"
    }
  ]
}
```

**字段**：`owner_user_id` 为客户端所有者（讲师及以上在职账号）；内置客户端与 V025 之前的存量为 `null`（"未认领"），管理员可通过 §6.8 认领。

---

### 6.7 注册 OAuth 客户端

```
POST /admin/oauth-clients
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin 角色），委派调用需 `admin:write` scope

**Request**:

```json
{
  "client_name": "新应用",
  "client_type": "third_party",
  "redirect_uris": ["https://app.example.com/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scopes": ["openid", "profile"],
  "owner_user_id": 12
}
```

**Response** `201`:

```json
{
  "id": 3,
  "client_id": "9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5",
  "client_secret": "3K7mDzX434GbFm9YAePJ9FXQNjT6MF0U",
  "client_name": "新应用",
  "client_type": "third_party",
  "redirect_uris": ["https://app.example.com/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scopes": ["openid", "profile"],
  "is_active": true,
  "owner_user_id": 12,
  "created_at": "2026-05-28T12:00:00Z",
  "updated_at": "2026-05-28T12:00:00Z"
}
```

**说明**:

- `owner_user_id`（可选）：客户端所有者，必须是讲师及以上的在职账号——用户不存在返回 `404`，角色不符或已注销返回 `400`。省略时默认为当前操作的管理员。所有者可在「我的应用」（§3.8）自行管理该客户端；内置客户端不可设置所有者。不接受 `null`（视同省略）。
- `first_party` 不返回 `client_secret`：它是公开客户端，仅靠 PKCE。PKCE 对 `third_party` 同样强制，两者的差别只是后者还需再带 `client_secret`。
- `scopes` 对两类客户端一律生效：注册 `["openid"]` 的客户端请求 `profile` 会被 `/oauth/authorize` 拒绝，需要新增 scope 就得改注册（留下 `update_oauth_client` 审计行）。
  - 其他边界：`client_id` 由服务端随机生成，无法冒充内置客户端；`first_party` token 的 `azp` 不等于 `INTERNAL_OAUTH_CLIENT_ID`，因此**打不到内部接口**（`/user/*`、`/auth/*`）；同意页展示的是服务端暂存的 scope，不是同意 URL 里的值。
- `client_secret` 只在本次响应中出现一次，服务端仅存哈希，事后无法再取回。丢失只能重新注册客户端。
- `client_id` 由服务端生成，请求中不接受该字段。传入 `client_id`、`client_secret` 或 `id` 会返回 `400`，而非被忽略。
- `redirect_uris` 校验规则（注册阶段拒绝，返回 `400`）：
  - 仅允许 `https`；`http` 只允许 loopback 主机（`localhost`、`127.0.0.1`、`[::1]`），供本地开发使用。`localhost` 按 ASCII 大小写折叠（`LOCALHOST` 可以），但不接受 Unicode 折叠等价写法（如 `localhoſt`）——那是 DNS 视角下的另一个主机名
  - 不得包含 fragment（`#...`）、userinfo（`user:pass@`）
  - 必须是绝对 URI，不允许相对路径或 `//host/path` 形式
  - 不得有首尾空白：`/oauth/authorize` 按字节精确匹配，带空白的注册值永远匹配不上
  - 最多 10 条，单条最长 2048 字符，不允许重复
- `grant_types` 只允许 `authorization_code` 与 `refresh_token`，且必须包含 `authorization_code`。
- `scopes` 必须包含 `openid`，且仅含受支持的值，与 `/oauth/authorize` 使用同一套校验。
- **`scopes` 可包含 `admin:read` / `admin:write`，即「委派管理」**：持有 admin scope 的注册，其 token 可代授权管理员访问 `/admin/*`。委派身份**只由注册表的 scopes 决定**，不存在被硬编码的客户端名单——因此接入一个新的运维工具是一次控制台操作，不需要改代码或写迁移。授予须同时满足以下四条，任一不满足即拒：
  - 目标必须是 `third_party`（`400`）。`first_party` 是公开客户端，token 端点仅凭 PKCE 认证它，从授权码被签出到管理 token 存在之间只剩 `redirect_uri` 精确匹配一道屏障；机密客户端有两道。`/oauth/authorize` 同样拒绝公开客户端的 admin scope，所以这里挡住的是一条永远无法行使的授予
  - `grant_types` 两种取值（`authorization_code`、`refresh_token`）均允许，即使客户端持有 admin scope——`/admin` 的角色门从数据库行读取主体角色，刷新一个 admin-scoped token 不会拓宽谁能用它；携带能力 scope 的 refresh family 受 `JWT_REFRESH_CAPABILITY_MAX_LIFETIME`（默认 `168h`）生命周期封顶，到点需重新授权（§5.4）。`authorization_code` 必须包含。
  - 发起该请求的凭证必须是内置控制台客户端（`403`）。委派 token 不能授予或维护委派——否则委派客户端可互相注册、互相复活，管理能力的集合将脱离运维人员的批准而自行增长
  - 授予 admin scope 与改写 `redirect_uris` 不可在同一请求内完成（`400`；仅适用于更新——注册时回调列表就是注册体本身）。这两件事各自都值得单独审计
- 注意 `/oauth/authorize` 的校验器同样接受 admin scope（它是共享的「scope 集是否合法」判定），因此上述能力规则由本接口把守，而非由授权端点把守。
- scope 可事后修改（见 §6.8），收窄与授予都会连带撤销该客户端的存量 token。

---

### 6.8 更新 OAuth 客户端

```
PUT /admin/oauth-clients/:id
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin 角色），委派调用需 `admin:write` scope

**Request**:

```json
{
  "client_name": "已更名应用",
  "client_type": "third_party",
  "redirect_uris": ["https://new-app.example.com/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scopes": ["openid", "profile"],
  "is_active": false,
  "owner_user_id": 12
}
```

**Response** `200`:

```json
{
  "message": "客户端信息更新成功"
}
```

停用（`is_active` 由 `true` 改为 `false`）时，会在同一事务内撤销该客户端已签发的全部 Access / Refresh Token，此时 message 为：

```json
{
  "message": "客户端信息更新成功，已撤销该客户端的全部 Token"
}
```

**说明**:

- 六个字段可改，均为可选；未出现的字段保持不变：`client_name`、`redirect_uris`、`grant_types`、`scopes`、`is_active`、`owner_user_id`。
- `owner_user_id` 改所有者（控制台专属，所有者面 §3.8 不能提交该字段）：目标必须是讲师及以上的在职账号（用户不存在 `404`/`40401`，角色不符或已注销 `400`）；内置客户端不可设所有者（`403`）。只能指定新所有者，不能置空——`null` 视同省略（所有者不变）；「未认领」只来自内置客户端、V025 之前的存量与所有者账号被物理清除（§3.8）。审计 detail 以 `owner_user_id` 记录新值。所有者被降级不触发任何自动动作——所有者面被角色门挡住，客户端照常运行，由管理员决定是否改所有者。
- `client_id`、`client_secret`、`client_type`、`id` **不可修改**，请求中出现这些字段返回 `400`（strict decoder 拒未知字段，而非静默忽略）——标识符只能由服务端生成，管理员不能把自己的客户端注册成既有标识符。`client_type` 同样不可就地翻转：它决定客户端的凭据模型（有无 `client_secret`）与 scope 授予规则，翻转而不重发 secret 会产生无凭据的第三方客户端；换类型请重新注册一个客户端。
- `scopes` 中出现 `admin:read` / `admin:write` 即授予委派管理，前置条件与注册接口完全一致（见 §6.7）。判定基于**合并后的状态**而非本次提交的字段：给已持有 admin scope 的客户端单独追加 `refresh_token` 是允许的——`/admin` 角色门从数据库行读取主体角色，刷新不拓宽谁能用它（携带能力 scope 的 refresh family 受 `JWT_REFRESH_CAPABILITY_MAX_LIFETIME` 生命周期封顶，见 §5.4）；但向已持有 `admin:*` 的客户端改写 `redirect_uris`（`403`）无论如何拆包都被拒，在**新增** admin / user scope（按 scope 而非按家族，`user:read → user:write` 的升格也算）的同一次请求里改写 `redirect_uris`（`400`）也被拒——两件事须分两次请求，各记一条审计；已持有 `user:*` 的客户端改写回调不在此列，那不是授予。
- **已持有 `admin:*` 的客户端受额外保护**（均返回 `403`）：不可改写 `redirect_uris`（管理级授权码被投递到运维人员自选的主机，等于把整个授权交出去）；只能由控制台维护，委派 token 对其任何字段的修改都会被拒。停用它仍然允许，那是委派管理的 kill switch。`user:*` 客户端不受此保护：那些 scope 只作用于授权用户本人的记录。
- **能力变化会连带撤销 token**，这是与其他字段的关键区别：
  - **收窄 `scopes`**（旧集合中有值不在新集合里）：在同一事务内撤销该客户端全部存量 Access / Refresh Token。access token 携带的是签发时的 scope，若不撤销，注册表已收窄而凭证仍在断言被收回的能力
  - **新授予能力 scope（admin 或 user）**：同样撤销该客户端存量 token。签发 token pair 时总会一并铸出 refresh 半边，被提升的客户端因此在库中已有休眠的 refresh family；撤销它们才能强制在新 scope 集下重新授权
  - **扩大 `scopes`** 不撤销：存量 token 不会因此获得新 scope，撤销只会为一次不增加其权限的变更而把用户登出
  - 改 `grant_types` 本身不撤销，只约束后续授权流程
- 收回 admin scope 是**即时生效**的，三个时间窗口全部关闭：存量 token 当场撤销；已暂存但未提交同意的授权请求在 `/oauth/authorize/consent` 处被重新校验并拒绝；已签发但未兑换的授权码在 `/oauth/token` 处被重新校验并拒绝（该 code 仍会被消耗，不能重放）。
- `redirect_uris` 的校验规则与注册时一致。
- 停用是安全动作，语义是「立即断开」：已签发的 Access Token 立刻失效（失效 auth-state 缓存 + DB 撤销），Refresh Token 无法再续期，该客户端也无法再发起新的授权请求。
- 重复对已停用的客户端提交 `is_active: false` 不会重复撤销。
- `:id` 为客户端主键（列表接口返回的 `id`，非 `client_id`）。非数字或非正整数返回 `404`。
- **内置客户端受保护**：`INTERNAL_OAUTH_CLIENT_ID`（默认 `sast-link-web`）不可停用，不可改写 `redirect_uris`，也不可修改 `scopes` 与 `grant_types`，四者均返回 `403`；改名允许。修改它的 `scopes` 是一次延迟自毁：服务启动时会断言该客户端的 scope 为规范值，进程当下照常运行，下次重启却直接拒绝引导，只能直连数据库恢复；若是收窄，还会立刻触发上述撤销逻辑，一次性切断全体用户的内部会话。修改它的 `grant_types` 同样是自毁：V003 种子值为 `authorization_code` + `refresh_token`，控制台自身的 OAuth 会话经该客户端的 refresh grant 续期（token 端点对 refresh 活查 `grant_types`），收窄会立即切断续期；且 V003 的 drift 检测把该行钉死在种子值上，改动会中止下一次 `migrate up`。内部会话流程通过 `is_active = TRUE` 解析该客户端，停用它会立刻中断全站登录、刷新与注册，并撤销所有内部会话 token——包括执行该操作的管理员自己的，此后无人能登录回来把开关拨正，只能直连数据库恢复。改写它的 `redirect_uris` 则会把它签发的授权码投递到他处。
- 被拒的更新同样写入审计日志；客户端不存在（`404`）也会留下审计记录，避免有人靠遍历主键探测哪些 id 存在而不留痕迹。

---

### 6.9 轮换 OAuth 客户端密钥

```
POST /admin/oauth-clients/:id/rotate-secret
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin 角色），委派调用需 `admin:write` scope

**Response** `200`:

```json
{
  "id": 3,
  "client_secret": "3K7mDzX434GbFm9YAePJ9FXQNjT6MF0U"
}
```

**说明**:

- 为机密（`third_party`）客户端生成新的 `client_secret`，仅其 hash 入库；新明文在本次响应中返回**一次**，之后不可再取回（响应带 `Cache-Control: no-store`），未及时保存只能再次轮换。公开（`first_party`）客户端没有 `client_secret` 可轮换，返回 `400`。
- 发起请求的凭证必须是内置控制台客户端（`403`，委派 token 不能轮换 secret）。
- 存量 Access / Refresh Token **不受影响**：它们从不依赖 client_secret，轮换切断泄露的 secret 而无需把用户登出；token 端点自下次请求起用新 secret 认证。若泄露的是 refresh token 而非 secret，须通过收窄 scope / 停用客户端来切断。
- `:id` 为客户端主键（列表接口返回的 `id`，非 `client_id`）。非数字或非正整数返回 `404`。被拒的轮换同样写入审计日志（`admin_oauth_client_rotate_secret`）。

---

### 6.10 删除 OAuth 客户端

```
DELETE /admin/oauth-clients/:id
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin 角色），委派调用需 `admin:write` scope

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "message": "客户端已删除，已撤销该客户端的全部 Token"
  }
}
```

**说明**:

- **物理删除，不可恢复**：删除 `oauth_clients` 行，其全部授权码 / Access / Refresh Token 元数据经 `ON DELETE CASCADE` 级联清除；删前在同一事务内撤销活跃 token 并失效 auth-state 缓存，故已签发的 token **即刻全部失效**（不再能通过 `/userinfo` 或任何受保护端点）。`data.message` 在删除触发 token 撤销时提示已撤销该客户端的全部 Token；未撤销任何 token 时消息为「客户端已删除」。撤销计数（审计 `revoked_tokens`）含活跃 Access Token 与未撤销的 Refresh Token（每家族一条）——客户端 Access 已全部过期、仅剩活跃 Refresh 会话时同样计入。
- 内置客户端（`INTERNAL_OAUTH_CLIENT_ID`，默认 `sast-link-web`）**不可删除**（`403`）：内部会话流程按 client_id 解析它，删除会使全站登录 / 刷新 / 注册立即中断，且控制台没有路径恢复（只能直连数据库）。
- 带能力 scope（`admin:*` / `user:*`）的客户端**无额外限制**：删除移除了凭据与其携带的 scope，控制台或委派管理员均可执行——与授予时「仅控制台」（防委派蔓延）不同，删减委派不需要那道收紧。
- `:id` 为客户端主键（列表接口返回的 `id`，非 `client_id`）。非数字或非正整数返回 `404`。被拒的删除（内置客户端、未知 id）同样写入审计日志（`admin_oauth_client_delete`，success=false）。

---

### 6.11 查询审计日志

```
GET /admin/audit-logs
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin 角色），委派调用需 `admin:read` 或 `admin:write` scope

**Query Parameters**:

| 参数 | 说明 |
| ------ | ------ |
| `page` | 页码，默认 1，最小 1，最大 2^30（超出范围或溢出返回 `40000`） |
| `page_size` | 每页条数，默认 50，最大 100 |
| `user_id` | 按用户筛选（正整数） |
| `action` | 按操作类型筛选（精确匹配） |
| `resource` | 按资源类型筛选（精确匹配） |
| `success` | 是否成功：仅接受 `true` / `false`，`1` / `yes` / `TRUE` 返回 `400` |
| `actor_client_id` | 按执行操作的 OAuth 客户端筛选（精确匹配），回答「这个客户端做过什么」 |
| `start_time` | 开始时间（RFC 3339，含时区偏移），**含**该时刻 |
| `end_time` | 结束时间（RFC 3339，含时区偏移），**不含**该时刻 |

**说明**：时间参数必须带时区偏移（如 `2026-07-01T00:00:00Z`），不带偏移返回 `400` —— `created_at` 是 `timestamptz`，擅自按 UTC 解释会使窗口偏移数小时。`end_time` 早于 `start_time` 返回 `400`。排序为 `created_at DESC, id DESC`（`id` 用于同一时刻内的稳定分页）。

管理端写操作在审计日志中的 `action` 为 `admin_user_create` / `admin_user_update` / `admin_user_delete` / `admin_user_restore`（`resource = user`）、`user_purge`（retention worker 物理清除已过宽限期的注销账号，`user_id` / `actor_client_id` 均为 NULL，`detail` 无 PII，台账用途）与 `admin_oauth_client_create` / `admin_oauth_client_update` / `admin_oauth_client_rotate_secret` / `admin_oauth_client_delete`（`resource = oauth_client`；所有者面「我的应用」的同类操作记为无前缀的 `oauth_client_update` / `oauth_client_rotate_secret` / `oauth_client_delete`，改所有者时 `detail.owner_user_id` 记新值，注册时记最终生效的所有者）。OAuth 侧的 `action` 包括 `oauth_grant_revoke`（用户在授权应用列表撤销某个客户端，`resource = oauth`）。失败的操作同样记录，`success = false` 且 `err_code` 为对应业务码。`detail.changed_fields` 只记字段名，不记提交值——`redirect_uris` 列表冗长，事后要问的是「管理员改了哪些属性、是否切断了现有会话」。委派管理能力的变化是唯一的例外，会额外记录取值：`admin_scope_granted`（本次授予的 admin scope 列表）、`admin_scope_revoked`（布尔）与 `scopes_removed`（被移除的 scope 列表）。复盘管理事件时，首先需要知道「这个客户端不再持有哪些 scope」，而字段名加事后快照推不出这一点。

`user_name` 是展示字段：随查询取回对应用户显示名，best-effort。软删除（`state = is_deleted`）的行仍在表里，名字照常返回；仅当用户行被物理删除、或显示名回查失败时为 `null`，此时前端应回退显示 `user_id`。

`actor_client_id` 记录**执行**该操作的 OAuth 客户端（行为主体，而非被操作对象——后者在 `resource_id`）。控制台操作记录内置客户端 id，委派调用记录该第三方客户端的 `client_id`，两者据此可区分「管理员亲自操作」与「工具代其操作」。

目前写入该字段的是管理端六个 action、OAuth 协议端点的 `oauth_authorize` / `oauth_token` / `oauth_revoke`、`/oauth/exchange-code` 的 `oauth_login_exchange`，以及 `/user` 自助面的 `logout` / `change_password` / `update_profile` / `upload_avatar` / `oauth_bind` / `oauth_unbind` / `bind_email_send_code` / `logout_device`（`user:*` 第三方 token 执行时记其 `azp`，控制台会话显式记内置客户端 id）。其余情形为 `null`，且 `null` 是有意义的取值：**没有任何 OAuth 凭证授权该操作** —— 未认证流程（登录、注册、重置密码、**第三方 OAuth callback**）、后台任务，以及 V007 迁移之前写入的历史行。历史行的这层歧义会随 90 天保留期自行消失。

`oauth_login` 的 callback 是公开未认证入口，因此它的 **成功与失败行 `actor_client_id` 均为 `null`**：没有 OAuth 凭证授权了那次跳转，记内置客户端会把扫描流量伪装成控制台操作。签发内部会话的 `oauth_login_exchange` 及其淘汰超限旧设备的副作用 `evict_device` 才记内置客户端 id。此外，`oauth_login` 失败行在失败步骤已解析出账号时（如绑定对应的用户已注销 / 用户行不存在）会写 `user_id`，未知主体则为 `null`。

`oauth_login` 失败行还会带 `detail.failure_stage` 与 `detail.failure_reason`（固定枚举，如 `request_validation`/`missing_code`、`state`/`state_cookie_mismatch`、`provider`/`provider_invalid_grant`）。多个失败原因共用同一个业务码（缺 `code` 与 state 失效都是 `40000`），这两个字段是审计侧区分它们、并把扫描流量与真实回调故障分开的唯一依据；成功行不写这两个字段。

**错误码**：`40000`（参数格式非法 / 时间窗口倒置）、`40100`、`40300`。

**Response** `200`:

```json
{
  "logs": [
    {
      "id": 1,
      "user_id": 1,
      "user_name": "张三",
      "action": "login",
      "resource": "user",
      "resource_id": "1",
      "detail": { "method": "password" },
      "client_ip": "10.0.0.1",
      "user_agent": "Mozilla/5.0...",
      "success": true,
      "err_code": null,
      "actor_client_id": null,
      "created_at": "2026-05-28T12:00:00Z"
    }
  ],
  "total": 1500,
  "page": 1,
  "page_size": 50
}
```

---

### 6.12 统计概览

```
GET /admin/stats
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin / manager 角色），委派调用需 `admin:read` 或 `admin:write` scope

控制台概览页的一次性数据源，聚合账户、客户端与最近审计三条视图。manager 调用时响应仅含 `users` 一路——`clients` 与 `audit` 两键整体缺席（不返回 null/空值），与 phone 字段「未披露而非未填写」的裁剪口径一致：OAuth 注册计数与审计行（含 `client_ip` / `actor_client_id`）属于技术信息面。

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "users": {
      "total": 1450,
      "by_role": { "freshman": 300, "member": 900, "manager": 40, "lecturer": 250, "admin": 50 },
      "by_state": { "njupter": 400, "on_sast": 900, "retired_sast": 150, "is_deleted": 50 },
      "by_department": { "software": 400, "media": 300, "electronics": 150, "office": 50, "liaison": 60, "publicity": 40, "competition": 100 },
      "no_department": 800,
      "incomplete_by_role": { "freshman": 120, "member": 30 },
      "incomplete_by_state": { "njupter": 110 }
    },
    "clients": {
      "total": 10,
      "active": 8
    },
    "audit": {
      "recent": []
    }
  }
}
```

**说明**：

- `users` 为账户聚合，枚举见附录 A。软删除是状态位 `state = 'is_deleted'` 加 V023 的 `deleted_at` 清除时钟（读路径仍一律按 `state` 过滤，不读本列），因此口径为：**`total` / `by_role` / `by_department` / `no_department` 均只统计未注销账户**（`state ≠ is_deleted`），避免「账户总数」被已注销账户虚增；`by_state` 保留全部状态，`is_deleted` 作为独立 bucket 可见注销数。
  - `by_role` / `by_state` 按 `user` 表分组统计（`by_state` 含 `is_deleted`，其余两个维度不含）
  - `by_department` 按 `profile` 表 `LEFT JOIN` 分组统计，键为 `department_enum` 全量枚举值（按写入数据动态分桶，非固定七桶）；`no_department` 是没有 `profile` 行或部门未设（新生、尚未招新的 `njupter`）的用户数
  - `incomplete_by_role` / `incomplete_by_state` 是资料未补全（`profile_needs_completion = true`，见 V010 生成列）账户的分组计数，供控制台概览把迁移残留账户单独归为「未补全」扇区：
    - `incomplete_by_role`：未补全**且**角色 ∉ {`lecturer`, `admin`} 的未注销账户，按角色分组（讲师 / 管理员视为组织内成员，不列为待跟进对象；`manager` 是学生角色账号，**计入**该桶——部长与所辖成员一样是资料补全跟进对象，其状态也推导为 `njupter`）
    - `incomplete_by_state`：未补全**且**状态 = `njupter` 的未注销账户，按状态分组（`on_sast` / `retired_sast` 同理不列入）
    - 两个桶的排除口径**刻意对称**：`incomplete_by_role` 按角色排除讲师 / 管理员，`incomplete_by_state` 按状态排除 `on_sast` / `retired_sast`，两侧都是「组织内成员与已退休者不作为待跟进对象」这同一条判断，因此不可只放宽其中一维——否则同一概览页会出现两个不相等的「未补全」数。注意两维度的集合并不相同（一个未补全的 `retired_sast` 普通成员计入角色维度但不计入状态维度），各自只对自己的真实桶做减法
    - 自动状态机带来一处需运维留意的口径后果：入学满 4 学年会在 9/1 把账号从 `njupter` 推走，**留级 / 延毕者若无人把其 state 钉在 `njupter`，就会从 `incomplete_by_state` 消失**（仍在 `by_state` 与角色桶里，只是不再单独标为待跟进）
    - 两者都是 `by_role` / `by_state` 的子集，而非独立桶。前端渲染时从对应真实桶里减去后合并成一个扇区，分母 `total` 不变。
- `clients` 含全部注册（停用的也在内）：`total` 为注册总数，`active` 为 `is_active = true` 的数量
- `audit.recent` 为最近 5 条审计日志（与 §6.11 同一排序 `created_at DESC`），条目结构同 §6.11；该路读取失败时记 WARN 日志并返回空列表（best-effort），不影响其余两路
- `users` 或 `clients` 聚合失败返回 `500`，不复用缓存——概览数据即时性优先

**错误码**：`40100`、`40300`、`50000`。

---

### 6.13 校友建号申请

已毕业成员没有 `@sast.fun` 邮箱、学生邮箱也已停用，注册白名单（§1.6/1.7）会阻止其自助注册；§6.2.1 的管理员建号能解决，但校友侧没有入口去「请求建号」。这组端点补上那个入口：校友提交结构化工单，管理员在控制台一键通过，同一事务内建号并写入审批结果。

**身份核验始终是人工的。** 工单化自动的是转录劳动，不是核验责任——学号加姓名在毕业生群体里不是秘密，且 SMTP 发件人可伪造，任何「收到邮件即自动通过」的设计等于给任意人开号能力。

工单有两种意图（`intent`）：

- `provision`（缺省）——为新学号开一个新账号；
- `recover` ——**恢复已有账号的访问方式**：审批通过不给该学号再开新号，而是把申请中的个人邮箱直绑到该学号现有账号上（同一事务内），绑定后即可走重置密码流程重新登录。提交时要求 `login_email` 与该学号现有账号登记的登录邮箱一致；审批时在同一事务内再次核对。

`recover` 的审批是比开新号更敏感的动作：它把一个能收重置验证码的邮箱绑到现役账号上。控制台必须以高危操作呈现（展示目标账号现有资料与绑定，确认后放行）；已有的第三方绑定一概不动（解绑永远需要密码），每账号绑定上限与 §6.2.1 相同。

审批通过与驳回都会自动发邮件通知校友（驳回可带 `silent` 静默跳过，见 §6.13.5）。通知发往**申请中填写的第三方邮箱**，不是 `login_email`——后者正是那个已停用的学生邮箱，发过去等于不发。这是申请人侧的结果通知；另有管理员侧的新工单提醒——工单落库后会通知已订阅新工单邮件的管理员（订阅见 §3.10），入队失败不影响提交响应。

#### 6.13.1 提交建号申请（免登录）

```
POST /alumni-requests
```

本服务**唯一的未认证写端点**，由 Cloudflare Turnstile 人机校验 + 双维度限流（按 IP、按学号）把守。

**Headers**: `Content-Type: application/json`（不需要 `Authorization`）

**Request**:

```json
{
  "name": "张三",
  "student_id": "B20040525",
  "login_email": "b20040525@njupt.edu.cn",
  "personal_email": "zhangsan@qq.com",
  "phone_number": "13800138000",
  "qq_number": "12345",
  "college": "计算机学院、软件学院、网络空间安全学院",
  "major": "软件工程",
  "join_year": "2020",
  "department_note": "技术部",
  "note": "希望恢复账号访问",
  "captcha_token": "0.abc123..."
}
```

| 字段 | 必填 | 说明 |
|------|------|------|
| `name` | 是 | **不能与 `student_id` 相同**（大小写与空白归一后比较），见下 |
| `student_id` | 是 | 同一学号同时只允许一条待审申请（无论 intent） |
| `intent` | 否 | `provision`（缺省，开新号）或 `recover`（给该学号现有账号绑定 personal_email 恢复访问）。其余取值返回 400 |
| `login_email` | 是 | 原学号邮箱，仍限 `@njupt.edu.cn` / `@sast.fun`；provision 时成为新账号登录身份，`@njupt.edu.cn` 前缀须为学号样式；recover 时必须与该学号现有账号登记的登录邮箱一致，允许存量非学号样式前缀 |
| `personal_email` | 是 | 可正常收信的第三方邮箱，审批通过后直绑为 `other_mail` 登录身份，也是通知与自助改密的收件地址；不能与 `login_email` 相同，**不接受 `@njupt.edu.cn` 域**（校园邮箱是登录身份不是个人邮箱） |
| `phone_number` | 是 | |
| `qq_number` | 是 | |
| `major` | 是 | **比 §6.2.1 更严**：管理员建号允许 `major` 为空，本端点必须填，理由见下 |
| `college` | 否 | 缺省 `其他` |
| `join_year` | 是 | 入部年份，≤ 32 字符 |
| `department_note` | 否 | 所属部门备注，≤ 255 字符 |
| `note` | 否 | 补充说明，≤ 1000 字符 |
| `captcha_token` | 是 | Turnstile 组件产出的 token |

> **为何 `major` 必填、`name` 不能等于 `student_id`**：这两项正是 V010 生成列 `profile_needs_completion` 判定「资料残缺」的两种形态（§4.1 `profile_needs_completion`）。若放宽，审批建出的新号一登录就会被前端赶去资料补全页——为了校友从未被要求填写的字段。所以工单侧一次收齐。

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": { "id": 12 }
}
```

只回工单 id。提交者未经认证，响应不透露除下列冲突码之外的任何账号存在性信息。

**校验顺序**（与直觉相反，是刻意的）：字段校验 → 人机校验 → 限流 → 占用预检 → 落库。

> Turnstile token **一次性**且仅 300 秒有效。若先校验 token 再校字段，校友每改一个错字都要重新完成一次人机验证。字段规则本就公开在前端，前置不新增信息泄露面；真正的泄露面是「该邮箱/学号是否已有账号」这类占用查询，它们留在人机校验之后，未通过验证者探不到。

**错误码**:

| 业务码 | HTTP | 场景 |
|--------|------|------|
| `40000` | 400 | 字段缺失/超长/含控制字符、未知字段、Content-Type 非 JSON、`name` 与 `student_id` 相同、`personal_email` 与 `login_email` 相同、`intent` 取值非法 |
| `40020` | 400 | `login_email` 域名不在白名单 |
| `40022` | 400 | provision 申请的 `login_email` 前缀非学号样式（`@njupt.edu.cn`：1 位字母 + 8 位数字，或纯 8 位数字）；recover 不应用此规则 |
| `40021` | 400 | 人机校验未通过——**重新完成验证后可重试** |
| `40901` | 409 | `login_email` 或 `personal_email` 已被占用（复用登录邮箱已注册码，客户端处理方式相同） |
| `40902` | 409 | 学号已有账号（响应文案引导切换为「恢复已有账号访问」，即 `intent=recover` 重提交，或联系 support） |
| `40906` | 409 | 该邮箱已有待审申请（任何 intent 下同一邮箱只能排一张单）；或该学号已有待审申请；已驳回的申请不占名额，可修正后重新提交 |
| `42900` | 429 | 提交过于频繁（按 IP 或按学号） |
| `50301` | 503 | 申请通道不可用——**重做验证无意义，应隐藏入口** |

> 审批侧错误（`40901` 工单邮箱前缀与现有账号学号冲突——审批前查表，邮箱前缀指向已注册学生时拒绝并提示驳回、`40902` 学号已被占用——典型即申请人已自行注册，文案引导静默驳回、`40905` 绑定上限、`42200` 目标已注销 / `login_email` 漂移、`42204` 重复审批）见 §6.13.4。

#### 6.13.2 申请列表

```
GET /admin/alumni-requests?status=&notified=&keyword=&page=&page_size=
```

**Headers**: `Authorization: Bearer <access_token>`（admin 角色），委派调用需 `admin:read` 或 `admin:write` scope

**说明**：整个队列 admin-only——ticket 携带申请人联系方式（phone / qq / personal_email），lecturer 无此端点权限。

| 参数 | 说明 |
|------|------|
| `status` | `pending` / `approved` / `rejected`；其他取值返回 `40000`，不静默忽略 |
| `notified` | `true` / `false`，按通知投递状态筛选；其他取值返回 `40000` |
| `keyword` | 匹配姓名、学号、两个邮箱，≤ 255 字符 |
| `page` / `page_size` | `page` 最小 1，最大 2^30；`page_size` 上限 100，缺省 20；超上限或非法页码返回 `40000` |

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "requests": [
      {
        "id": 12,
        "name": "张三",
        "student_id": "B20040525",
        "login_email": "b20040525@njupt.edu.cn",
        "personal_email": "zhangsan@qq.com",
        "phone_number": "13800138000",
        "qq_number": "12345",
        "college": "计算机学院、软件学院、网络空间安全学院",
        "major": "软件工程",
        "join_year": "2020",
        "department_note": "技术部",
        "note": "希望恢复账号访问",
        "status": "pending",
        "intent": "provision",
        "reject_reason": "",
        "created_user_id": null,
        "reviewed_by": null,
        "reviewed_at": null,
        "notified_at": null,
        "notify_attempts": 0,
        "created_at": "2026-08-25T12:00:00Z",
        "updated_at": "2026-08-25T12:00:00Z"
      }
    ],
    "total": 1,
    "page": 1,
    "page_size": 20
  }
}
```

- `requests` 恒为数组，空队列是 `[]` 而非 `null`
- `intent` 是该工单要的动作：`provision` 开新号、`recover` 恢复已有账号访问。**recover 卡片必须以高危操作呈现**：审批前展示目标账号的现有资料与绑定，审批触达的是现役账号而非新建
- **不返回提交者 IP**：它留在库里用于滥用追溯与限流取证，审批工单用不到它，把一个可关联到具体个人的网络标识复制到读接口上只是扩大暴露面
- `notified_at` 为 `null` 表示结果邮件尚未确认送达，配合 `notified=false` 就是「已处理但未通知」的积压视图
- `notify_attempts` 在每次投递**之前**递增：进程在发信中途被杀时，它已增而 `notified_at` 仍为 `null`，读作「试过但未确认」——这正是真实状态

**错误码**：`40000`、`40100`、`40300`、`50000`。

#### 6.13.3 申请详情

```
GET /admin/alumni-requests/:id
```

**Headers**: 同 §6.13.2

字段结构同列表项。`:id` 非正整数或不存在均返回 `40403`。

**错误码**：`40100`、`40300`、`40403`、`50000`。

#### 6.13.4 通过申请（建号）

```
POST /admin/alumni-requests/:id/approve
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin 角色），委派调用需 `admin:write` scope

**Request**: 空 body 或 `{}`（角色固定 `member`，状态由自动状态机按工单学号的入学年份推导——毕业生学号旧 → `retired_sast`；工单无法请求角色或状态）。body 带字段、有 trailing JSON，或 Content-Type 不是 `application/json`，返回 `40000`。

**Response** `200`:

```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "user_id": 42,
    "login_email": "b20040525@njupt.edu.cn",
    "notify_enqueued": true
  }
}
```

**不返回初始密码。** 系统生成的密码在审批时哈希后即丢弃，校友通过 `/reset` 自助设置——填写邮箱时用其**第三方邮箱**（`POST /auth/forgot-password/send-code` 不校验域名白名单，且会 JOIN `identities` 查 `other_mail`，见 §2.7）。通知邮件里也不含密码。

`notify_enqueued` 回答的是「通知是否进入队列」，与 `notified_at` 回答的「是否送达」是两件事。队列满时它为 `false`，此时应调用 §6.13.6 手动补发——审批本身已提交，不会因为一封邮件没排上队而失败。

**原子性**：锁工单行（`SELECT ... FOR UPDATE`）→ 建号（或绑邮箱，见下）→ 回写审批结果，三者同一事务。任一步失败整体回滚，工单留 `pending`，管理员可改字段重试。控制台按钮被双击时，第二个请求读到已是 `approved`，返回 `42204` 而不会重复建号。

**recover 工单的审批**：不建号、不生成密码。同一事务内按 `lower(btrim(student_id))` 定位并锁定现有账号 → 核对 `login_email` 一致 → 把工单个人邮箱直绑为该账号的 `other_mail` 身份 → 回写审批结果（`created_user_id` 记录的是现有账号）。响应形状不变（`user_id` 即恢复访问的账号）。目标账号已注销返回 `42200`；绑定数量已达上限返回 `40905`；锁定后核对发现 `login_email` 不一致也返回 `42200`（提交预检之后的漂移）。审计只记一行审批结果（detail 带 `recovered/target_user_id/bound_email`），不写开户行——没有账号被创建。

**错误码**：`40100`、`40300`、`40403`（申请不存在）、`40901`/`40902`（提交后到审批之间被他人抢注，属竞态）、`40905`（目标账号绑定数量已达上限）、`42200`（recover 目标已注销或 `login_email` 漂移）、`42204`（申请已被处理）、`50000`。

#### 6.13.5 驳回申请

```
POST /admin/alumni-requests/:id/reject
```

**Headers**: 同 §6.13.4

**Request**:

```json
{ "reject_reason": "学号与姓名不匹配，请核对后重新提交" }
```

`reject_reason` **必填**（≤ 500 字符）：它会进入驳回通知邮件，是校友唯一的修正依据。

可选 `silent`（默认 `false`）：**静默驳回**——落库 verdict 但不发结果邮件，适用于误操作工单（典型：新生误发起建号申请后已自行完成注册，此时一封驳回邮件只会造成困惑）。静默时 `reject_reason` 仍必填：它是工单与审计自身的解释，不只是邮件正文。

```json
{ "reject_reason": "学号已自行注册，无需建号", "silent": true }
```

**Response** `200`: `{ "code": 0, "message": "ok", "data": { "notify_enqueued": true } }`

（静默驳回的 `notify_enqueued` 恒为 `false`。）

驳回后该学号不再占用待审名额，校友可修正后重新提交；静默驳回同样释放名额。工单行携带 `silently_rejected` 标记，队列与详情响应均返回该字段，控制台据此渲染「静默驳回（未通知申请人）」；审计 detail 另记 `silent: true`，解释该 verdict 为何没有后续邮件。

**错误码**：`40000`（`reject_reason` 缺失或超长）、`40100`、`40300`、`40403`、`42204`、`50000`。

#### 6.13.6 重发结果通知

```
POST /admin/alumni-requests/:id/resend-notification
```

**Headers**: 同 §6.13.4

**Request**: 空 body 或 `{}`。body 带字段、有 trailing JSON，或 Content-Type 不是 `application/json`，返回 `40000`。

**Response** `200`: `{ "code": 0, "message": "ok", "data": { "notify_enqueued": true } }`

投递链路是有界队列 + SMTP，两者都可能在审批已提交之后失败。通过邮件是校友唯一的「去设置密码」指引，丢了等于建号白做，所以提供手动补发。

`notified_at` 已非空时**也允许重发**：管理员提出补发说明他掌握系统不知道的信息（通常是校友根本没收到）。工单仍为 `pending` 时返回 `42200`——没有结果可通知。**静默驳回的工单拒绝补发**（同样 `42200`，文案「该申请已静默驳回，不发送结果通知」）——沉默是审核人的决定，补发端点不能悄悄把它撤掉。

**错误码**：`40100`、`40300`、`40403`、`42200`（申请尚未处理 / 已静默驳回）、`50000`。

---

### 6.14 应用申请审批（OAuth 客户端注册工单）

```
GET  /admin/oauth-client-requests?status=&notified=&page=&page_size=
GET  /admin/oauth-client-requests/:id
POST /admin/oauth-client-requests/:id/approve
POST /admin/oauth-client-requests/:id/reject
POST /admin/oauth-client-requests/:id/resend-notification
```

**Headers**: `Authorization: Bearer <access_token>`（需 admin 角色），委派调用需 `admin:read` / `admin:write` scope

**说明**：

- 队列即工单中心里的「应用申请」页签（校友建号申请是另一种工单，§6.13）。列表项与 §3.9 的形状相同，另有 `requester_user_id`；申请人姓名 / 角色 / 部门请用 `GET /admin/users/batch?ids=` 解析，不复述。分页 `page` / `page_size` 默认 1 / 20，`page_size` 上限 100。`notified` 查询参数三态：缺省不过滤；`true` / `false` 按结果邮件投递状态筛选，`false` 即 `notified_at IS NULL` 的积压（含 pending——工单尚未审批时自然没有送达时间）；无法识别的取值返回 `40000`，不当作无筛选。
- **批准**：先按当时规则复核快照（不合法 → `400`，工单保持待处理），再进入事务：锁工单行 → 共享锁重读申请人角色与状态（已降级或注销 → `422`/`42200`，保持待处理）→ 注册客户端（`owner_user_id` = 申请人）→ 写审批结果。third_party 客户端创建为未激活、无密钥，等申请人领取（§3.9）；first_party 直接激活。批准响应是工单（`201`），**不含 `client_secret`**。
- 双击批准：第二个请求等锁后读到已处理，返回 `422`/`42204`，不会重复注册。
- 含 `user:*` 的申请只能由控制台会话批准（委派 admin token 返回 `403`）——与「能力 scope 只能由控制台授予」同一条规则。
- 驳回 `reason` 必填（≤500 字），是申请人唯一能看到的说明。
- 工单落库（§3.9 提交成功）后会通知已订阅新工单邮件的管理员（见 §3.10）；通知是提交之后的尽力而为动作，不影响提交响应。
- **审批结果邮件**：批准 / 驳回提交后，后台 worker 向申请人的**登录邮箱**投递结果：批准带 `client_id`；机密客户端（third_party）未领取密钥时指引到「OAuth 客户端」面板「生成密钥」（明文仅一次，§3.9 领取）；公开客户端（first_party）指引按申请时的回调地址接入；驳回带必填理由与支持邮箱（`ALUMNI_SUPPORT_EMAIL`）。邮件不含 `client_secret`。投递是尽力而为：`notify_enqueued` 只回答「是否进入队列」，与 `notified_at` 的「是否送达」是两件事，`false` 时用 §6.14.1 补发——审批本身已提交，不会因为一封邮件没排上队而失败。
- 审计：`admin_oauth_client_request_approve` / `admin_oauth_client_request_reject`（`resource = oauth_client_request`，detail 含 `requester_user_id`、`scopes`、驳回 `reason`），批准另写一条 `admin_oauth_client_create`（detail `via: "request"`、`request_id`、`owner_user_id`）。

**Response** `200`（列表）:

```json
{ "requests": [ { "...同 §3.9 的形状..." : "" } ], "total": 3, "page": 1, "page_size": 20 }
```

**POST .../approve Response** `201` / **POST .../reject Response** `200`（工单字段在顶层，另加 `notify_enqueued`）：

```json
{ "...同 §3.9 的形状...": "", "notify_enqueued": true }
```

`notify_enqueued` 回答「结果邮件是否进入队列」，与 `notified_at` 的「是否送达」是两件事；队列满时为 `false`，此时应调用 §6.14.1 手动补发——审批本身已提交，不会因为一封邮件没排上队而失败。申请人账号已不可查、或已批准的客户端已被删除时也为 `false`，且重发同样为 `false`——前者的补救是管理员手动联系，后者已无可告知之物。

**POST .../reject Request**:

```json
{ "reject_reason": "回调地址需使用 https" }
```

**错误码**：`40000`（`status` / `notified` 取值非法、驳回缺 `reason`、快照复核失败）、`40100`、`40300`、`40404`（申请不存在）、`42200`（申请人已不具备资格）、`42204`（申请已被处理）。

#### 6.14.1 重发审批结果邮件

```
POST /admin/oauth-client-requests/:id/resend-notification
```

**Headers**: 同 §6.14（需 admin 角色），委派调用需 `admin:write` scope

**Request**: 无请求体（端点不读取 body）。

**Response** `200`: `{ "code": 0, "message": "ok", "data": { "notify_enqueued": true } }`

投递链路是有界队列 + SMTP，两者都可能在审批已提交之后失败；结果邮件是申请人「查看 `client_id` / 生成密钥 / 按回调地址接入」的指引，丢了等于审批白做，所以提供手动补发。`notified_at` 已非空时**也允许重发**：管理员提出补发说明他掌握系统不知道的信息（通常是申请人根本没收到）。工单仍为 `pending` 时返回 `42200`——没有结果可通知。本工单没有静默驳回：申请人在自己的 `/user` 列表里看得到 verdict，不存在需要沉默的场景。

积压语义：列表 `notified=false` 筛出 `notified_at IS NULL` 的工单（含 pending）；配合 `notify_attempts` 可区分「从未尝试」（`notify_attempts = 0`，进程重启时由补发扫描自动重排）与「试过但未确认」（只进控制台积压，等这里的补发，避免进程死在发送中途变成重复邮件）。

审计：`oauth_client_request_resend_notification`（`resource = oauth_client_request`，detail 含 `notify_enqueued`、`requester_user_id`、`client_name`）。

**错误码**：`40100`、`40300`、`40404`（申请不存在）、`42200`（申请尚未审批，无可发之物）、`50000`。

---

## 7. 健康检查

### 7.1 健康检查

```
GET /health
```

**Response** `200`:

```json
{
  "status": "ok",
  "db": "ok",
  "redis": "ok"
}
```

只有 PostgreSQL 是必需依赖。Redis 不可用时服务仍可依赖 PostgreSQL 提供认证能力，因此返回 `200` 且标记为降级：

```json
{
  "status": "ok",
  "db": "ok",
  "redis": "degraded"
}
```

`db` 检查失败时返回 `500`，`status` 与 `db` 均为 `error`。

| 字段 | 取值 | 说明 |
| ------ | ------ | ------ |
| `status` | `ok` / `error` | 仅由必需依赖决定；`error` 时 HTTP 500 |
| `db` | `ok` / `error` | PostgreSQL，必需依赖 |
| `redis` | `ok` / `degraded` | Redis，可选依赖，故障不影响 `status` |

---

## 8. OIDC Provider

SAST Link v2 作为 OpenID Connect Provider，在 OAuth 2.1 授权服务之上提供标准化的身份认证层。OIDC 协议栈：

- 授权码流（Authorization Code Flow + PKCE）— 推荐，opaque redirect-based
- EdDSA（Ed25519）签名 ID Token + JWKS 公钥分发
- Discovery 元数据（`.well-known/openid-configuration`）

**触发条件**：授权请求的 `scope` 包含 `openid` 时，Token 端点响应额外返回 `id_token`。

### 8.1 Discovery

```
GET /.well-known/openid-configuration
```

**Response** `200`:

```json
{
  "issuer": "https://link.sast.fun/v2",
  "authorization_endpoint": "https://link.sast.fun/v2/oauth/authorize",
  "token_endpoint": "https://link.sast.fun/v2/oauth/token",
  "userinfo_endpoint": "https://link.sast.fun/v2/userinfo",
  "jwks_uri": "https://link.sast.fun/v2/.well-known/jwks.json",
  "revocation_endpoint": "https://link.sast.fun/v2/oauth/revoke",
  "scopes_supported": ["openid", "profile", "email", "admin:read", "admin:write", "user:read", "user:write"],
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["EdDSA"],
  "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
  "claims_supported": [
    "sub", "iss", "aud", "exp", "iat", "nonce",
    "name", "picture", "preferred_username", "role",
    "email", "email_verified", "updated_at"
  ],
  "code_challenge_methods_supported": ["S256"],
  "response_modes_supported": ["query"],
  "claim_types_supported": ["normal"],
  "request_parameter_supported": false,
  "request_uri_parameter_supported": false,
  "claims_parameter_supported": false
}
```

**说明**：

- 各端点 URL 由 `JWT_ISSUER` 派生而非独立配置。OIDC 要求本文档的 `issuer` 与每个 ID Token 的 `iss` claim 完全一致，两者同源可确保不漂移
- 本文档不使用标准信封——通用 OIDC 客户端库不解析本项目的信封格式
- `token_endpoint_auth_methods_supported` 中的 `none` 指公开客户端仅凭 PKCE 认证；不支持 HTTP Basic
- 声明的能力与实现严格一致：信任本文档却被拒绝的 relying party 没有申诉渠道

---

### 8.2 JWKS 公钥集

```
GET /.well-known/jwks.json
```

**Response** `200`:

```json
{
  "keys": [
    {
      "kty": "OKP",
      "use": "sig",
      "kid": "link-v2-active",
      "crv": "Ed25519",
      "alg": "EdDSA",
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    }
  ]
}
```

**说明**：公钥用于验证 ID Token 和 Access Token 的 EdDSA（Ed25519）签名，格式为 RFC 8037 OKP。`kid` 与 JWT Header 中的 `kid` 对应，支持密钥轮换。

---

### 8.3 UserInfo

```
GET /userinfo
POST /userinfo
```

**Headers**: `Authorization: Bearer <access_token>`

**Response** `200`（根据 scope 返回不同 claims）：

`openid` scope 时至少返回 `sub`：

```json
{
  "sub": "1"
}
```

`openid profile email` scope 时返回完整信息：

```json
{
  "sub": "1",
  "name": "张三",
  "picture": "https://cos.example.com/avatar/1.jpg",
  "preferred_username": "张三",
  "role": "on_sast",
  "email": "b2404****@njupt.edu.cn",
  "email_verified": true,
  "updated_at": 1717396400
}
```

**错误响应**：

```json
{
  "error": "invalid_token",
  "error_description": "Access Token 无效或已过期"
}
```

**说明**：

- `sub` 为用户唯一标识（`user.id` 字符串），始终返回
- `email` 为注册邮箱（非对外展示邮箱）。`email_verified` 固定为 `true`（SAST Link 注册时已校验邮箱）
- `updated_at` 为 Unix timestamp
- `role` 是 SAST Link 自有 claim（非 OIDC 标准），随 `profile` scope 返回，取值见附录 A 的 `user_role`。它取自**签发那一刻的数据库行**，而非请求方 token 里的 `role` claim——后者是签发时快照，用户降权后仍带原角色。客户端应把它当展示提示用：它与所在 token 同样会过期，不应作为授权判断依据（本服务自己的鉴权也不读 token 的 role claim，见 §7.1）
- 本端点按设计服务第三方 token（`AuthenticateAnyClient`，不要求能力 scope）。读取当前登录用户的 OIDC 视图经由此处；`/user/*` 需 `user:*` scope（任何客户端可申请，只操作本人记录，见 §5.1、§6.7），`/admin/*` 需 `admin:*`（仅 `third_party` 可持有，见 §6.7）
- `admin:read` / `admin:write` 不贡献任何 claim：只持有 admin scope 的 token 在此处只得到 `sub`
- 响应体为裸 claim 集合，**不使用标准信封**——通用 OIDC 客户端库不解析本项目的信封格式
- 授权范围之外的 claim **完全不出现**，而非返回空值。relying party 无法区分 `"name": ""` 与「该用户没有名字」
- `preferred_username` 取 `profile.nickname`，未设置或为空白时回退到 `user.name`，保证 relying party 总有可展示的值
- 仅当 scope 含 `profile` 时才查询 profile 表；限定为 `openid` 或 `email` 的 token 完全不触碰该表
- 响应携带 `Cache-Control: no-store`
- 同时支持 `GET` 与 `POST`。`GET` 使 token 留在 header 中，`POST` 供偏好该方式的客户端使用
- 本端点自行完成认证而不挂在 JWT 中间件之后，目的是按 RFC 6750 格式应答；token 校验逻辑复用中间件的 `AuthenticateAnyClient`，两条路径不会漂移。注意是 `AuthenticateAnyClient` 而非内部接口用的 `Authenticate`：后者带 `azp` 内置客户端闸门，会拒绝第三方 token，而接受第三方 token 恰是本端点存在的意义

**错误响应**（RFC 6750 §3）：token 被拒时返回 `401`，并携带 `WWW-Authenticate` 挑战头：

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="sast-link", error="invalid_token"
Content-Type: application/json

{
  "error": "invalid_token",
  "error_description": "Access Token 无效或已过期"
}
```

挑战头是 RFC 6750 与 RFC 6749 错误格式的关键差异：符合规范的 OIDC 客户端读取此 header 来判断是否需要刷新 token。签名无效、已过期、已撤销、`token_version` 不匹配、账号已注销等情形统一归为 `invalid_token`——RFC 6750 对「token 被拒」只有这一个错误码。

注意 header 中**不含 `error_description`**：RFC 6750 §3 规定挑战头的引号值只能使用可打印 US-ASCII（`%x20-21` / `%x23-5B` / `%x5D-7E`），而本服务的描述文案为中文。按规范校验的客户端遇到非 ASCII 字节可能整条丢弃该 header，连 `error` 码一起丢掉，反而拿不到「需要刷新」这个信号。完整中文描述始终通过 JSON body 返回。

---

### 8.4 ID Token

当 scope 包含 `openid` 时，Token 端点（`POST /oauth/token`）的响应额外包含 `id_token` 字段：

```json
{
  "access_token": "eyJhbGciOiJFZERTQSIs...",
  "refresh_token": "rt_abc123...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "id_token": "eyJhbGciOiJFZERTQSIsImtpZCI6ImxpbmstdjItYWN0aXZlIiwidHlwIjoiSldUIn0...",
  "scope": "openid profile email"
}
```

**ID Token Payload 示例**（解码后）：

```json
{
  "iss": "https://link.sast.fun/v2",
  "sub": "1",
  "aud": "9f3a1c7d2e5b40a8c6d1f4b7a2e9c3d5",
  "exp": 1717400000,
  "iat": 1717396400,
  "nonce": "n-0S6_WzA2Mj",
  "name": "张三",
  "picture": "https://cos.example.com/avatar/1.jpg",
  "preferred_username": "张三",
  "role": "on_sast",
  "email": "b2404****@njupt.edu.cn",
  "email_verified": true,
  "updated_at": 1717396400
}
```

**ID Token Claims 说明**：

| Claim | Scope 要求 | 说明 |
| ------- | ----------- | ------ |
| `iss` | — | Issuer，固定为 `https://link.sast.fun/v2` |
| `sub` | `openid` | 用户唯一标识（`user.id` 字符串） |
| `aud` | — | 客户端 `client_id` |
| `exp` | — | 过期时间（Unix timestamp） |
| `iat` | — | 签发时间（Unix timestamp） |
| `nonce` | — | 防重放值，与授权请求参数一致（可选） |
| `name` | `profile` | 真实姓名 |
| `picture` | `profile` | 头像 URL |
| `preferred_username` | `profile` | 昵称 |
| `role` | `profile` | 用户当前角色（SAST Link 自有 claim，非 OIDC 标准）。取自签发时的数据库行；与所在 token 同样会过期，仅作展示提示，不应用于授权判断 |
| `email` | `email` | 注册邮箱 |
| `email_verified` | `email` | 邮箱已验证，固定 `true` |
| `updated_at` | `profile` | 用户信息最后修改时间 |

> **`auth_time` 已移除**：服务端未持久化真实认证时刻，之前的近似值（授权确认时刻）会高报认证新鲜度，误导按 OIDC 语义消费该 claim 的 RP。因此 ID Token **不再签发** `auth_time`，也未列入 `claims_supported`；`max_age` 未实现；`prompt=login/consent` 仅回退授权页，不强制重新登录。待将来持久化真实认证时刻后再加回。

**OIDC 授权码流完整交互**：

```
RP (Relying Party)          浏览器 / 前端授权页          SAST Link v2 (OIDC Provider)
      |                            |                              |
      | 302 至 /oauth/authorize    |                              |
      |--------------------------->|                              |
      |                            | GET /oauth/authorize?        |
      |                            |   response_type=code         |
      |                            |   client_id=xxx              |
      |                            |   redirect_uri=https://rp.example/cb
      |                            |   scope=openid+profile+email |
      |                            |   state=random_state         |
      |                            |   code_challenge=S256(verifier)
      |                            |   code_challenge_method=S256 |
      |                            |   nonce=random_nonce         |
      |                            |   （无 Authorization header）|
      |                            |----------------------------->|
      |                            |                              | 校验参数 → Redis 暂存
      |                            | 302 {OAUTH_CONSENT_URL}?     |
      |                            |   request_id=ar_xxx          |
      |                            |   &client_name=..&scope=..   |
      |                            |<-----------------------------|
      |                            |                              |
      |                            | 展示授权页，用户点击「同意」 |
      |                            | POST /oauth/authorize/consent|
      |                            |   Authorization: Bearer <at> |
      |                            |   { request_id, approve }    |
      |                            |----------------------------->|
      |                            |                              | GetDel 消费暂存
      |                            |                              | → 建授权码（新 family）
      |                            | 200 { redirect_uri }         |
      |                            |<-----------------------------|
      |                            |                              |
      | 前端 navigate 至 redirect_uri（?code=..&state=..）        |
      |<---------------------------|                              |
      |                            |                              |
      | POST /oauth/token（RP 后端直连，不经浏览器）              |
      |   grant_type=authorization_code                           |
      |   code=auth_code                                          |
      |   redirect_uri=https://rp.example/cb                      |
      |   client_id=xxx                                           |
      |   code_verifier=verifier                                  |
      |---------------------------------------------------------->|
      |                            |            校验 client / code / redirect_uri / PKCE
      | { access_token, refresh_token, id_token, expires_in, scope }
      |<----------------------------------------------------------|
      |                            |                              |
      | 验证 id_token 签名（/.well-known/jwks.json）              |
      | 对比 nonce / iss / aud                                    |
      |                            |                              |
      | GET /userinfo                                             |
      |   Authorization: Bearer <access_token>                    |
      |---------------------------------------------------------->|
      | { sub, name, email, ... }                                 |
      |<----------------------------------------------------------|
```

时序图中 `code_verifier` 与 `code_challenge` 的关系：`code_challenge = BASE64URL(SHA256(code_verifier))`，RP 在发起授权时发送 challenge，兑换时发送原始 verifier。`nonce` 由服务端写入 ID Token 的 claim，RP 需自行比对——本服务不校验 nonce，它的用途正是让 RP 检测 ID Token 重放。

---

## 9. 个人徽标（Badge）

用户自主开启的公开身份徽标：一枚可嵌入任意网页（GitHub README、友链列表等）的紧凑 SVG 卡片，展示头像、昵称与「签名」，卡片可点击跳转成员个人页（`?target=` 指定 blog/github：请求的目标优先、另一个兜底，默认 blog）。查看无需任何认证——**URL 本身就是凭证**（capability URL）：`badge_key` 为 256-bit 随机 base64url，不可枚举（这正是被移除的 `GET /card/:id` 的教训，见 §3.4）。开关只改变可见性、不轮换 key：关闭时该 key 渲染「已关闭」卡片，重新开启后原链接恢复可用；key 仅在首次开启时生成。

### 9.1 查询徽标状态

```
GET /user/badge
```

**Headers**: `Authorization: Bearer <access_token>`（需 `user:read` scope）

**Response** `200`（已开启）:
```json
{
  "enabled": true,
  "key": "Ab3xK...9mQ",
  "enabled_at": "2026-09-24T12:00:00Z"
}
```

**Response** `200`（未开启）:
```json
{
  "enabled": false
}
```

未开启时 `key` 与 `enabled_at` 字段省略。

### 9.2 开启徽标

```
POST /user/badge
```

**Headers**: `Authorization: Bearer <access_token>`（需 `user:write` scope）

**Response** `201`:
```json
{
  "enabled": true,
  "key": "Ab3xK...9mQ",
  "enabled_at": "2026-09-24T12:00:00Z"
}
```

**说明**:
- 昵称是徽标的身份锚点，未设置昵称时拒绝开启（422 / `42205`）
- 已开启时返回 409 / `40907`，客户端应展示现有徽标而非重试
- 每用户限流 5 次/小时（`RATE_LIMIT_BADGE_TOGGLE_*`），超限 429 / `42900` + `Retry-After`
- key 明文仅在响应中返回；客户端自行拼接 `GET {API_BASE}/badge/{key}.svg` 得到分享 URL

### 9.3 关闭徽标

```
DELETE /user/badge
```

**Headers**: `Authorization: Bearer <access_token>`（需 `user:write` scope）

**Response** `200`:
```json
{
  "message": "徽标已关闭"
}
```

幂等：未开启时同样返回 200。关闭为软暂停：徽标行与 key 保留，仅停止公开展示——关闭后所有已嵌入的链接立即失效（渲染 404 错误卡片），重新开启后原链接恢复可用。

### 9.4 渲染徽标（公开）

```
GET /badge/:key
```

无需认证。`key` 为 9.2 返回的 capability key，URL 末尾可带 `.svg` 后缀（会被剥离）。

**Query Parameters**:

| 参数 | 取值 | 默认 | 说明 |
| ------ | ------ | ------ | ------ |
| `size` | `sm`（当前唯一支持的档位） | `sm` | 紧凑画布 320×72：左侧头像，右侧昵称 + 「签名」。传任何值均按紧凑渲染；`md`/`lg` 为后续预留档位 |
| `theme` | `auto` / `light` / `dark` | `auto` | auto 内嵌 `prefers-color-scheme` 双调色板；light/dark 固定单一调色板 |
| `target` | `blog` / `github` | `blog` | 卡片锚点跳转的成员页面：请求的目标优先，未设置的另一个兜底；未知值归一化为 `blog` |

**Response** `200` `image/svg+xml`:
- `Cache-Control: public, no-cache` + 强 `ETag`；`If-None-Match` 命中返回 304
- 头像从 COS 拉取并缩至 128px 后以 base64 data URI 内嵌（GitHub camo 代理会剥离外部资源引用）；拉取失败降级为昵称首字标记
- 文本按槽位截断（CJK 计 1 宽、拉丁计 0.55 宽）

**Response** `404` `image/svg+xml`：key 未知 / 已关闭 / 用户已注销时返回「徽标不存在或已关闭」错误卡片（保证 `<img>` 嵌入不裂图）。

**Response** `429`：每 IP 限流（`RATE_LIMIT_BADGE_PUBLIC_*`，默认 120 次/分钟）。

**审计**: `badge_enable` / `badge_disable`（resource: `badge`）。

---

## 附录

### A. 枚举值参考

| 枚举类型 | 值 |
| ---------- | ----- |
| `user_role` | `freshman` / `member` / `manager` / `lecturer` / `admin` |
| `state` | `njupter` / `on_sast` / `retired_sast` / `is_deleted` |
| `department` | `software` / `media` / `electronics` / `office` / `liaison` / `publicity` / `competition` |
| `email_type` | `njupt_email` / `sast_email` |
| `login_method` | `github` / `lark` / `other_mail` |
| `client_type` | `first_party` / `third_party` |
| `college` | 贝尔英才学院 / 通信与信息工程学院 / 电光柔学院 / 集成电路科学与工程学院（产教融合学院）/ 计算机学院、软件学院、网络空间安全学院 / 自动化学院 / 人工智能学院 / 材料科学与工程学院 / 化学与生命科学学院 / 物联网学院 / 理学院 / 现代邮政学院、智慧交通学院 / 数字媒体与设计艺术学院 / 管理学院 / 经济学院 / 社会与人口学院、社会工作学院 / 外国语学院 / 教育科学与技术学院 / 波特兰学院 / 欧洲塞浦路斯学院 / 其他 |

### B. HTTP 状态码与业务码对应

| HTTP 状态码 | 说明 | 对应业务码段 |
| ------------- | ------ | ------------- |
| 200 | 成功 | `0` |
| 201 | 创建成功 | `0` |
| 204 | 无内容（删除成功） | `0` |
| 302 | 重定向（OAuth 流程） | — |
| 400 | 请求参数错误 | `400xx` |
| 401 | 未认证 | `401xx` |
| 403 | 无权限 | `403xx` |
| 404 | 资源不存在 | `404xx` |
| 409 | 资源冲突（如重复绑定） | `409xx` |
| 422 | 业务校验失败 | `422xx` |
| 429 | 请求频率限制 | `429xx` |
| 500 | 服务器内部错误 | `500xx` |
| 503 | 服务暂不可用，请稍后重试 | `503xx` |

### C. Token 生命周期

| Token 类型 | 有效期 |
| ------------ | -------- |
| Access Token (JWT) | 1 小时 |
| Refresh Token | 30 天 |
| Register-Ticket（Redis） | 5 分钟 |
| login_code（Redis） | 60 秒 |
| oauth_state（Redis） | 10 分钟 |
| Bind-Ticket（Redis） | 5 分钟 |
| 授权码（Authorization Code） | 5 分钟 |
| 验证码（Redis） | 5 分钟 |
| 密码重置验证码（Redis） | 5 分钟 |
