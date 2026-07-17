# AGENTS.md

## 项目概览
实时群聊 Web 应用。用户通过用户名+密码注册/登录后，进入公共聊天室，所有消息通过 WebSocket 广播给在线用户。管理员(root)通过三层密码登录，拥有完整管理权限。普通用户可撤回20分钟内自己发送的消息。

## 版本技术栈
- **Framework**: Next.js 16 (App Router)
- **Core**: React 19
- **Language**: TypeScript 5
- **UI 组件**: shadcn/ui (基于 Radix UI)
- **Styling**: Tailwind CSS 4
- **实时通信**: WebSocket (ws 库)
- **数据库**: SQLite (better-sqlite3，同步 API，WAL 模式)
- **密码哈希**: bcryptjs
- **重要**: sqlite-client.js 必须是纯 CJS (.js)，不可有同名 .ts 文件（tsx 会优先加载 .ts 导致 better-sqlite3 无法解析）

## 目录结构
```
├── src/
│   ├── app/
│   │   ├── api/
│   │   │   ├── auth/
│   │   │   │   ├── login/route.ts          # 登录（含三层密码 root + IP封禁 + 速率限制）
│   │   │   │   ├── register/route.ts        # 注册（含密码强度校验 + IP封禁）
│   │   │   │   ├── logout/route.ts          # 登出
│   │   │   │   ├── me/route.ts              # 当前用户查询
│   │   │   │   ├── delete-account/route.ts  # 注销账号
│   │   │   │   └── root/verify-layer/       # Root 分步密码验证
│   │   │   ├── chat/
│   │   │   │   ├── route.ts                 # 发送消息
│   │   │   │   ├── init/route.ts            # 激活 page_token
│   │   │   │   ├── messages/route.ts        # 获取/清空消息
│   │   │   │   └── recall/route.ts          # 撤回消息
│   │   │   └── admin/
│   │   │       ├── users/route.ts           # 用户管理（含审计日志）
│   │   │       ├── messages/route.ts        # 消息管理
│   │   │       ├── ban-device/route.ts      # 设备封禁
│   │   │       ├── ban-username/route.ts    # 用户名封禁
│   │   │       ├── ban-ip/route.ts          # ★ IP 封禁（新）
│   │   │       ├── mute-user/route.ts       # 用户禁言
│   │   │       ├── mute-device/route.ts     # 设备禁言
│   │   │       ├── kick-user/route.ts       # ★ 强制下线（新）
│   │   │       ├── announce/route.ts        # ★ 广播公告（新）
│   │   │       ├── online/route.ts          # ★ 在线用户详情（新）
│   │   │       ├── stats/route.ts           # ★ 数据统计（新）
│   │   │       └── audit-logs/route.ts      # ★ 审计日志查询（新）
│   │   ├── auth/page.tsx                    # 登录/注册/管理员页面（含硬件指纹上报）
│   │   ├── chat/page.tsx                    # 群聊主页 + 管理面板（8 个 Tab）
│   │   ├── layout.tsx                       # 根布局
│   │   └── globals.css                      # 全局样式
│   ├── ws-handlers/
│   │   └── chat.ts                          # WebSocket 处理器（强制 cookie 认证）
│   ├── lib/
│   │   ├── auth.ts                          # 认证工具（session 过期 + 安全字段）
│   │   ├── security.ts                      # ★ 安全工具（IP/密码/限流/内容）
│   │   ├── audit.ts                         # ★ 审计日志写入
│   │   ├── chat-broadcast.ts                # 跨模块广播桥接
│   │   ├── device.ts                        # ★ 硬件指纹采集（Canvas/WebGL/屏幕等）
│   │   ├── ws-client.ts                     # 客户端 WebSocket
│   │   └── utils.ts                         # 通用工具
│   ├── storage/database/
│   │   ├── sqlite-client.js              # SQLite 客户端（纯 CJS，导出 getDb/uuid/now）
│   │   └── shared/schema.ts              # Drizzle 表结构定义（参考用）
│   ├── components/ui/                       # shadcn/ui 组件
│   └── server.ts                            # 自定义服务器（注册新广播函数）
├── scripts/
│   ├── migration.sql                        # ★ 数据库迁移脚本
│   └── *.sh                                 # 构建/启动脚本
├── next.config.ts
├── package.json
└── tsconfig.json
```

## 数据库表
- **chat_users**: id (UUID PK), username (unique), password_hash, password2_hash, password3_hash, email, role ('user'|'admin'), muted, **hardware_id**, **last_login_at**, **last_login_ip**, created_at
- **chat_sessions**: id (UUID PK), user_id (FK→chat_users), token (unique), device_id, page_token, **ip_address**, **user_agent**, **hardware_id**, **last_active_at**, **expires_at**, created_at
- **chat_messages**: id (UUID PK), username, content, user_id (nullable FK→chat_users), recalled (boolean), created_at
- **ip_bans** *(新)*: id (UUID PK), ip_address (unique), reason, banned_by, created_at — IP 封禁黑名单
- **login_attempts** *(新)*: id (UUID PK), identifier, ip_address, success, created_at — 登录尝试审计（用于分析暴力破解）
- **admin_audit_logs** *(新)*: id (UUID PK), admin_username, admin_id, action, target_type, target_value, detail, ip_address, created_at — 所有管理员操作的审计日志
- **muted_devices / banned_devices / banned_usernames**: 设备禁言/设备封禁/用户名封禁
- **SQLite**: 单文件数据库，位于 `/data/chat.db`，首次启动自动建表
- **无 RLS**: SQLite 无行级安全策略，权限逻辑在 API 层实现

> 数据库表由 `sqlite-client.js` 中的 `initTables()` 自动创建（幂等，CREATE IF NOT EXISTS）

## 管理员 (Root)
- 用户名: root
- 登录方式: 三层密码登录（需依次输入三个密码）
- 权限: 管理所有用户、消息，可撤回任意消息
- **新增权限（本次完善）**：
  - IP 封禁/解封（黑名单，防止恶意访问）
  - 强制下线指定用户
  - 广播系统公告（实时推送给所有在线用户）
  - 查看在线用户详情（含 IP、硬件指纹、设备 ID、连接时间）
  - 查看数据统计面板（总量、今日、封禁状态）
  - 查看完整管理员操作审计日志
  - 删除用户时保护其他管理员账号
  - 仅 root 可强制下线其他管理员

## 构建和测试命令
- 开发: `pnpm dev` (通过 scripts/dev.sh)
- 构建: `pnpm build` (Next.js build + tsup 编译 server.ts)
- 启动: `pnpm start` (node dist/server.js)
- 类型检查: `pnpm ts-check`
- Lint: `pnpm lint`

## 认证流程
1. 用户注册 → bcryptjs 哈希密码 → 存入 chat_users 表
2. 用户登录 → 验证密码 → 创建 session token → 存入 chat_sessions 表 → 设置 session cookie（7 天过期）
3. 管理员登录 → 依次输入三层密码 → 全部验证通过 → 创建 session
4. 请求验证 → 从 cookie 读取 session_token → 查 chat_sessions 表获取 user_id → 查 chat_users 表获取用户信息(含 role) → **校验 session 是否过期** → **更新 last_active_at**
5. 登出 → 删除 session → 清除 cookie

## 安全特性（本次完善）

### 硬件指纹
- **采集维度**：Canvas 渲染、WebGL 厂商/渲染器、屏幕分辨率/色深、CPU 核心、内存、时区、语言、UA、touch 支持等
- **生成方式**：多维特征拼接后用 FNV-1a 哈希生成 8 位 hex，localStorage 缓存
- **用途**：随登录/注册请求一起上报，写入 `chat_users.hardware_id` 和 `chat_sessions.hardware_id`，管理员可在在线面板查看
- **难伪造**：组合了 GPU 渲染、屏幕、Canvas 等硬件相关特征，单一维度修改不影响整体指纹

### 速率限制
- 登录失败 5 次 / 15 分钟锁定（按 IP + 用户名双维度）
- 注册失败计入限流（防扫描用户名）
- 内存级实现（每进程独立），足以阻挡绝大多数暴力破解

### IP 封禁
- 管理员可封禁/解封任意 IP，带原因记录和操作者
- 封禁 IP 的所有登录/注册请求直接 403 拒绝

### 密码强度
- 最少 8 位，必须包含字母 + 数字
- 用户名仅允许字母、数字、下划线、中文、点、横线（防注入）

### Session 加固
- 7 天过期时间，过期自动清理
- 记录登录 IP / UA / hardware_id，可在审计日志追踪
- 每次请求自动更新 last_active_at

### 内容安全
- 消息长度限制 2000 字符
- 自动移除零宽字符（防隐藏攻击）

### WebSocket 强制认证
- 连接必须携带有效 session_token（浏览器自动带 cookie）
- 连接时校验 session_token + page_token + 用户名一致性
- 过期/无效 session 立即踢出

## 审计日志
所有管理员操作自动写入 `admin_audit_logs` 表，记录：
- 操作者（admin_username + admin_id）
- 操作类型（ban_ip / kick_user / delete_user / mute_user / announce 等 16 种）
- 目标对象（target_type + target_value）
- 操作详情、IP 地址、时间戳

管理员可在管理面板的"日志"Tab 查询最近 100 条操作记录。

## WebSocket 协议
- 端点: `/ws/chat`
- 消息格式: `{ type: string, payload: unknown }`
- **强制认证**：连接时浏览器自动带 cookie，服务端从 cookie 提取 session_token 校验
- 客户端消息类型:
  - `auth`: `{ username, pageToken, deviceId, hardwareId }` 标识自己
  - `chat`: `{ content }` 发送消息
  - `ping`: 心跳
- 服务端消息类型:
  - `chat`: `{ id, username, content, timestamp }` 广播消息
  - `recall`: `{ messageId, username }` 消息撤回
  - `clear_messages`: `{}` 清空消息
  - `announcement`: `{ message, adminUsername, timestamp }` **系统公告（新）**
  - `user_joined`: `{ username, count }` 用户加入
  - `user_left`: `{ username, count }` 用户离开
  - `online_count`: `{ count }` 在线人数
  - `kicked`: `{ reason }` 被踢出
  - `muted`: `{ reason }` 被禁言
  - `user_muted`: `{ username, muted }` 用户被禁言/解禁
  - `user_deleted`: `{ username }` 用户被删除
  - `admin_change`: `{ action, detail }` 管理员操作变更
  - `pong`: 心跳响应

## 代码风格指南
- 严格 TypeScript，禁止隐式 any
- 字段名 snake_case (SQLite 约束)
- 所有 SQLite 操作使用 better-sqlite3 同步 API（prepare/run/get/all）
- sqlite-client.js 必须保持 .js 扩展名和 CJS 格式（require/module.exports），不可转为 .ts
- 密码绝不日志输出
