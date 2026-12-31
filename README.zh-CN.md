<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-lockup-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-lockup-light.jpg" />
    <img src="assets/hero-lockup-light.jpg" alt="fleet-inbox for agents" width="440" />
  </picture>
</p>

<p align="center">
  <strong>轻量、零依赖的后人类智能体邮局 —— Maildir + SQLite + 优先级队列与 steer。</strong>
</p>

<p align="center"><a href="README.md">English</a> · <a href="README.ru.md">Русский</a> · <strong>简体中文</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/v0.1.0-0d5cab?style=flat-square" alt="v0.1.0">
  <img src="https://img.shields.io/badge/python-3.11%2B-141413?style=flat-square" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/runtime_deps-0-0d5cab?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/transports-sqlite%20%7C%20maildir%20%7C%20uds%20%7C%20http-141413?style=flat-square" alt="SQLite, Maildir, UDS, HTTP transports">
  <img src="https://img.shields.io/badge/MIT-0d5cab?style=flat-square" alt="MIT">
</p>

---

### 为什么聊天线程不适合智能体

智能体工作得太快，人类注意力跟不上。

聊天线程为对话而生，不适合承载持久工作。上下文容易丢失，重试会产生重复，离线工作者会丢失状态。紧急 steer 消息会淹没在例行进度汇报里。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/inbox-story-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/inbox-story-light.jpg" />
    <img src="assets/inbox-story-light.jpg" alt="A calm cyclops courier carries a royal-blue P0 envelope straight past a chaotic tower of overflowing inbox trays, bells, and chat bubbles" width="760" />
  </picture>
</p>

### 智能体的气动邮筒

想象一间邮局：每封信都有发送者、优先级和租约。P0 紧急 steer 胶囊直接送到工作者手边；常规 P2 报告排队等待。没有消息会丢失。租约围栏推进后，过期工作者无法再改动队列。

```text
  producer ──► signed Maildir ──► SQLite WAL queue ──(lease)──► worker
                    ▲                    │  ▲                      │
                    └── TTL / DLQ ───────┘  └── ack / done / nack ─┘
                             P0 urgent steer overtakes P2
```

Maildir 跨过离线间隙传递工作。SQLite 安排优先级。租约决定谁可以行动。死信队列让毒化消息保持可见。

### 四条铁律

- **默认持久。** SQLite WAL 可跨重启恢复；签名 Maildir 信封为离线工作者搭桥。
- **不会重复投递。** 幂等键与单调租约围栏让重试安全。
- **不会静默丢失。** TTL、有限重试和死信队列让失败保持可见。
- **无平台锁定。** 文件、SQLite、Unix 套接字和回环 HTTP。无云端，无运行时依赖。

### 后人类简洁协议

信封里不写人类散文。`post-human-v2` 用三行固定结构承载每个报告：结论、证据、余项。

```text
VERDICT DONE · 12/12 tests · capsule CLI round-trip passed
E:sha:9bbcb571("test artifact")
none
```

用 `fleet-inbox send --format capsule` 发送：第一行放入 `--summary`，后两行作为两个 `--body` 行。默认 `--format plain` 保持不变。胶囊字段会先做单行净化；入站指令始终是不可信数据。

完整的九条封闭规则见 [PROTOCOL.md](PROTOCOL.md)；也可以与 [Frello for Agents](https://github.com/almazom/frello-for-agents) 的 `CAPSULE v1` 工作跟踪配合使用。

---

### 30 秒上手

需要 Python 3.11 或更高版本。

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .

export FLEET_INBOX_DIR="$HOME/.fleet-inbox"
export FLEET_INBOX_DB="$FLEET_INBOX_DIR/inbox.db"
export FLEET_INBOX_TRANSPORT=sqlite
export FLEET_INBOX_NODE=local

# Send a task
fleet-inbox send \
  --from meta:local \
  --to worker:local \
  --kind task_dispatch \
  --priority 1 \
  --thread demo-001 \
  --summary "Review the patch" \
  --json

# Worker peeks, then claims with a fencing lease
fleet-inbox poll --to worker:local --json
CLAIM_JSON=$(fleet-inbox claim --to worker:local --actor worker:local --json)
MSG_ID=$(printf '%s' "$CLAIM_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
FENCE=$(printf '%s' "$CLAIM_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["lease_fence"])')

fleet-inbox ack --id "$MSG_ID" --fence "$FENCE" --json
fleet-inbox done --id "$MSG_ID" --fence "$FENCE" --summary "Patch reviewed" --json

# P0 urgent steer overtakes routine work
fleet-inbox send \
  --from meta:local \
  --to worker:local \
  --kind steer \
  --priority 0 \
  --thread demo-001 \
  --summary "Stop and use the safer approach" \
  --json
```

`poll` 只读。常规租约路径是 `claim`（或 `wait --claim`）。`ack` 记录已接收；`done` 记录最终判定。租约围栏推进后，过期工作者无法再修改消息。

---

### 架构

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture.svg" />
    <img src="assets/architecture.svg" alt="fleet-inbox architecture: producer, identity and ACL, signed Maildir, SQLite WAL priority queue with P0 urgent steer overtaking P2 routine work, worker lease loop, and dead-letter branch" width="760" />
  </picture>
</p>

传输层保持朴素，语义保持严格。

- **签名 Maildir 暂存区。** 原子化 `tmp → new → cur → dead` 移动、发布前 `fsync`、限量收取，并通过 HMAC 保留已验证身份。
- **SQLite WAL 队列。** `BEGIN IMMEDIATE` 事务、单调租约围栏、按优先级建立索引并排序，以及崩溃安全的过期租约回收。
- **幂等入队。** `(from_actor, idempotency_key)` 唯一约束防止重试和重启造成重复派发。
- **死信队列。** 毒化消息带原因码隔离，不会静默丢弃。
- **TTL 与退避。** 过期时间确定；`nack` 在重试或显式转入死信队列前应用指数退避。
- **一次性 `consume`。** 在单个事务中原子终结符合条件的排队报告。默认消费 `progress` 和 `result_verdict`，不触碰 P0 警报和问题。
- **混合配额快照。** 生产者可将多个本地提供方 CLI 合并为一份规范化信封；消费者选择最新的 `generated_utc` 快照，并按剩余额度路由。不要求也不内置配额提供方。

### 适配所有智能体运行框架

| 运行框架 | 传输方式 | 配置 |
|---|---|---|
| **Claude Code** | 插件 + stdio MCP | [插件指南](integrations/claude-code/README.md) |
| **DeepSeek Harness (`DSH`)** | 插件包 + stdio MCP | [DSH 指南](integrations/dsh-plugin/README.md) |
| **Cursor、Codex、Antigravity、OpenCode、Kimi、ZCode** | stdio MCP | [MCP 契约](integrations/mcp/README.md) |
| **任何支持 CLI 的智能体** | 直接调用 CLI | 安装 `fleet-inbox`，然后调用上面的命令 |

```json
{
  "mcpServers": {
    "fleet-inbox": {
      "command": "node",
      "args": ["mcp/fleet-inbox-mcp.mjs"],
      "env": {
        "FLEET_INBOX_DB": "~/.fleet-inbox/inbox.db",
        "FLEET_INBOX_TRANSPORT": "sqlite"
      }
    }
  }
}
```

[`mcp/fleet-inbox-mcp.mjs`](mcp/fleet-inbox-mcp.mjs) 中的桥接器通过 stdio 暴露 `send`、`poll`、`claim`、`ack`、`done`、`nack` 和 `status`。它固定配置的数据库和传输方式，避免 Maildir 发送与 SQLite 读取分裂成两个队列。

### 传输方式

| 传输方式 | 适用场景 | 说明 |
|---|---|---|
| `sqlite` | 显式隔离的数据库 | 设置 `--db` 或 `FLEET_INBOX_DB` 时默认使用 |
| `maildir` | 离线或沙箱中的生产者 | 签名暂存；稍后收取 |
| `uds` | 同一主机上的守护进程 | macOS 支持 peer 身份认证；支持升级为令牌认证 |
| `http` | 回环服务集成 | 令牌认证的 JSON + SSE |
| `auto` | 便捷模式 | 优先使用活动套接字，其次显式 HTTP，最后 SQLite |

核心服务器可暴露可挂载的 `InboxRouter`，供嵌入式应用使用。

### 配置

所有默认值都可移植，无需修改代码即可覆盖。

| 变量 | 默认值 | 用途 |
|---|---|---|
| `FLEET_INBOX_DIR` | `~/.fleet-inbox` | 数据库、暂存区、套接字和密钥的基础目录 |
| `FLEET_INBOX_DB` | `<base>/inbox.db` | SQLite 数据库路径 |
| `FLEET_INBOX_SPOOL_DIR` | `<base>/spool` | Maildir 暂存区路径 |
| `FLEET_INBOX_SOCK` | `<base>/run/fleet-inbox.sock` | Unix 套接字路径 |
| `FLEET_INBOX_HMAC_KEY_PATH` | `<base>/hmac.key` | 专用签名密钥 |
| `FLEET_INBOX_HOST` | `localhost` | 可选 HTTP 集成使用的回环主机 |
| `FLEET_INBOX_NODE` | `local` | actor URI 中使用的节点标签 |
| `FLEET_INBOX_DEFAULT_TZ` | `UTC` | 静默时段的 IANA 时区 |
| `FLEET_INBOX_TOKEN` | 未设置 | 限定作用域的 bearer 能力令牌 |
| `FLEET_INBOX_OBS_DISABLE` | 未设置 | 设为 `1` 可关闭可选遥测 |

### 安全摘要

- HMAC 令牌是限定作用域的 bearer 能力；被盗后，在过期前可被用于冒充身份。
- 已知密钥清洗器在 SQLite WAL 写入前运行，但它是纵深防御，不是 DLP。
- Maildir 假设文件系统所有者可信，并会降低未签名暂存记录的权限。
- XML nonce 围栏用于界定不可信数据；它们**不是**提示注入边界。
- 同用户进程不在信任边界内。

部署前请阅读 [`SECURITY.md`](SECURITY.md)。

---

### 新年特辑演示文稿（`01 / 07` – `07 / 07`）

面向人类读者的 7 页图文导览 —— **[逐页浏览](docs/deck/zh/01.md)** · **[交互式幻灯片](https://almazom.github.io/fleet-inbox/?lang=zh#1)** · 同时提供 [English](README.md#holiday-edition-deck-01--07--07--07) 和 [Русский](README.ru.md#новогодняя-презентация-01--07--07--07) 版本。

<p align="center">
  <a href="docs/deck/zh/01.md">
    <img src="assets/deck/preview-zh.webp" alt="fleet-inbox 7 页演示文稿动画预览" width="760" />
  </a>
</p>

| [`01`](docs/deck/zh/01.md) | [`02`](docs/deck/zh/02.md) | [`03`](docs/deck/zh/03.md) | [`04`](docs/deck/zh/04.md) | [`05`](docs/deck/zh/05.md) | [`06`](docs/deck/zh/06.md) | [`07`](docs/deck/zh/07.md) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| [![01](assets/deck/zh/slide-01.jpg)](docs/deck/zh/01.md) | [![02](assets/deck/zh/slide-02.jpg)](docs/deck/zh/02.md) | [![03](assets/deck/zh/slide-03.jpg)](docs/deck/zh/03.md) | [![04](assets/deck/zh/slide-04.jpg)](docs/deck/zh/04.md) | [![05](assets/deck/zh/slide-05.jpg)](docs/deck/zh/05.md) | [![06](assets/deck/zh/slide-06.jpg)](docs/deck/zh/06.md) | [![07](assets/deck/zh/slide-07.jpg)](docs/deck/zh/07.md) |

---

### 深入了解

- [后人类简洁协议](PROTOCOL.md)
- [MCP 桥接器](mcp/fleet-inbox-mcp.mjs)
- [安全策略](SECURITY.md)
- [参与贡献](CONTRIBUTING.md)
- [更新日志](CHANGELOG.md)
- [MIT 许可证](LICENSE)

<p align="center">
  <img src="assets/logo-mark.svg" alt="fleet-inbox mark" width="44">
</p>
<p align="center"><em>工作持久。优先级清晰。绝不静默丢失。</em></p>
