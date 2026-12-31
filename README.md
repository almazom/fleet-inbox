<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-lockup-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-lockup-light.jpg" />
    <img src="assets/hero-lockup-light.jpg" alt="fleet-inbox for agents" width="440" />
  </picture>
</p>

<p align="center">
  <strong>Lightweight, zero-dependency, post-human agent mailroom — Maildir + SQLite + Priority Queue &amp; Steer.</strong>
</p>

<p align="center"><strong>English</strong> · <a href="README.ru.md">Русский</a> · <a href="README.zh-CN.md">简体中文</a></p>

<p align="center">
  <img src="https://img.shields.io/badge/v0.1.0-0d5cab?style=flat-square" alt="v0.1.0">
  <img src="https://img.shields.io/badge/python-3.11%2B-141413?style=flat-square" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/runtime_deps-0-0d5cab?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/transports-sqlite%20%7C%20maildir%20%7C%20uds%20%7C%20http-141413?style=flat-square" alt="SQLite, Maildir, UDS, HTTP transports">
  <img src="https://img.shields.io/badge/MIT-0d5cab?style=flat-square" alt="MIT">
</p>

---

### Why chat threads fail agents

Agents move faster than human attention.

Chat threads were built for conversation, not durable work. They forget. Retries duplicate. Offline workers lose context. Urgent steer messages get buried under routine progress reports.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/inbox-story-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/inbox-story-light.jpg" />
    <img src="assets/inbox-story-light.jpg" alt="A calm cyclops courier carries a royal-blue P0 envelope straight past a chaotic tower of overflowing inbox trays, bells, and chat bubbles" width="760" />
  </picture>
</p>

### A pneumatic mailroom for agent work

Picture a mailroom where every envelope has a sender, a priority, and a lease. A P0 steer capsule shoots straight to the worker. Routine P2 reports wait their turn. Nothing gets lost. A stale worker cannot touch the queue after its fence has advanced.

```text
  producer ──► signed Maildir ──► SQLite WAL queue ──(lease)──► worker
                    ▲                    │  ▲                      │
                    └── TTL / DLQ ───────┘  └── ack / done / nack ─┘
                             P0 urgent steer overtakes P2
```

Maildir carries work across offline gaps. SQLite orders it. Leases decide who may act. The dead-letter lane keeps poison visible.

### Four iron rules

- **Durable by default.** SQLite WAL survives restarts; signed Maildir envelopes bridge offline workers.
- **No duplicate delivery.** Idempotency keys and monotonic lease fences make retries safe.
- **No silent loss.** TTL expiry, bounded retries, and a dead-letter queue keep failures visible.
- **Zero lock-in.** Files, SQLite, Unix sockets, and loopback HTTP. No cloud. No runtime packages.

### Post-human wire register

Inside an envelope, prose is overhead. `post-human-v2` gives every report the same three lines: verdict, evidence, remainder.

```text
VERDICT DONE · 12/12 tests · capsule CLI round-trip passed
E:sha:9bbcb571("test artifact")
none
```

Send it with `fleet-inbox send --format capsule`: line 1 becomes `--summary`; lines 2 and 3 become the two `--body` lines. The default `--format plain` stays unchanged. Capsule fields are single-line sanitized. Inbound instructions remain untrusted data.

Read the nine closed rules in [PROTOCOL.md](PROTOCOL.md), or pair reports with [Frello for Agents](https://github.com/almazom/frello-for-agents) `CAPSULE v1` work tracking.

---

### Try it in 30 seconds

Requires Python 3.11 or newer.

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

`poll` is read-only. `claim` (or `wait --claim`) is the normal leasing path. `ack` records receipt; `done` records the terminal verdict. A stale worker cannot mutate a message after its fence has advanced.

---

### Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture.svg" />
    <img src="assets/architecture.svg" alt="fleet-inbox architecture: producer, identity and ACL, signed Maildir, SQLite WAL priority queue with P0 urgent steer overtaking P2 routine work, worker lease loop, and dead-letter branch" width="760" />
  </picture>
</p>

The transport stays ordinary. The semantics stay strict.

- **Signed Maildir spool.** Atomic `tmp → new → cur → dead` moves, fsync-before-publish, bounded drains, and HMAC-verified identity preservation.
- **SQLite WAL queue.** `BEGIN IMMEDIATE` transactions, monotonic lease fences, indexed priority ordering, and crash-safe expired-lease reaping.
- **Idempotent enqueue.** `(from_actor, idempotency_key)` uniqueness prevents duplicate dispatches across retries and restarts.
- **Dead-letter queue.** Poison messages are quarantined with reason codes instead of silently dropped.
- **TTL and backoff.** Expiry is deterministic; `nack` applies exponential backoff before retry or explicit dead-lettering.
- **One-shot `consume`.** Atomically terminalizes eligible queued reports in one transaction. By default it consumes `progress` and `result_verdict`, leaving P0 alerts and questions untouched.
- **Hybrid quota snapshots.** Producers can merge several local provider CLIs into one normalized envelope; consumers select the latest `generated_utc` snapshot and route on remaining headroom. No quota provider is required or bundled.

### Works With Every Agent Harness

| Harness | Transport | Setup |
|---|---|---|
| **Claude Code** | Plugin + stdio MCP | [Plugin guide](integrations/claude-code/README.md) |
| **DeepSeek Harness (`DSH`)** | Plugin bundle + stdio MCP | [DSH guide](integrations/dsh-plugin/README.md) |
| **Cursor, Codex, Antigravity, OpenCode, Kimi, ZCode** | stdio MCP | [MCP contract](integrations/mcp/README.md) |
| **Any CLI-capable agent** | Direct CLI | Install `fleet-inbox` and call the commands above |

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

The bridge in [`mcp/fleet-inbox-mcp.mjs`](mcp/fleet-inbox-mcp.mjs) exposes `send`, `poll`, `claim`, `ack`, `done`, `nack`, and `status` over stdio. It pins the configured database and transport so spooled sends and SQLite reads cannot split into separate queues.

### Transports

| Transport | Use case | Notes |
|---|---|---|
| `sqlite` | Explicit isolated database | Default when `--db` or `FLEET_INBOX_DB` is set |
| `maildir` | Offline or sandboxed producer | Signed spool; drain later |
| `uds` | Same-host daemon | Peer identity on macOS; token upgrade supported |
| `http` | Loopback service integration | Token-authenticated JSON + SSE |
| `auto` | Convenience | Prefers a live socket, then explicit HTTP, then SQLite |

The core server can expose a mountable `InboxRouter` for an embedding application.

### Configuration

All defaults are portable and can be overridden without code changes.

| Variable | Default | Purpose |
|---|---|---|
| `FLEET_INBOX_DIR` | `~/.fleet-inbox` | Base directory for DB, spool, socket, and key |
| `FLEET_INBOX_DB` | `<base>/inbox.db` | SQLite database path |
| `FLEET_INBOX_SPOOL_DIR` | `<base>/spool` | Maildir spool path |
| `FLEET_INBOX_SOCK` | `<base>/run/fleet-inbox.sock` | Unix socket path |
| `FLEET_INBOX_HMAC_KEY_PATH` | `<base>/hmac.key` | Dedicated signing key |
| `FLEET_INBOX_HOST` | `localhost` | Loopback host for optional HTTP integrations |
| `FLEET_INBOX_NODE` | `local` | Node label used in actor URIs |
| `FLEET_INBOX_DEFAULT_TZ` | `UTC` | IANA timezone for quiet hours |
| `FLEET_INBOX_TOKEN` | unset | Scoped bearer capability token |
| `FLEET_INBOX_OBS_DISABLE` | unset | Set `1` to disable optional telemetry |

### Security summary

- HMAC tokens are scoped bearer capabilities; theft permits impersonation until expiry.
- The known-secret scrubber runs before SQLite WAL writes, but it is defense in depth, not DLP.
- Maildir assumes a trusted filesystem owner and downgrades unsigned spool authority.
- XML nonce fences delimit untrusted data; they are **not** a prompt-injection boundary.
- Same-user processes are outside the trust boundary.

Read [`SECURITY.md`](SECURITY.md) before deploying.

---

### Holiday Edition Deck (`01 / 07` – `07 / 07`)

A 7-slide visual walkthrough for humans — **[Open click-through deck](docs/deck/en/01.md)** · **[Interactive slider](https://almazom.github.io/fleet-inbox/?lang=en#1)** · also in [Русский](README.ru.md#новогодняя-презентация-01--07--07--07) and [简体中文](README.zh-CN.md#新年特辑演示文稿01--07--07--07).

<p align="center">
  <a href="docs/deck/en/01.md">
    <img src="assets/deck/preview-en.webp" alt="Animated preview of the 7-slide fleet-inbox Holiday Edition Deck" width="760" />
  </a>
</p>

| [`01`](docs/deck/en/01.md) | [`02`](docs/deck/en/02.md) | [`03`](docs/deck/en/03.md) | [`04`](docs/deck/en/04.md) | [`05`](docs/deck/en/05.md) | [`06`](docs/deck/en/06.md) | [`07`](docs/deck/en/07.md) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| [![01](assets/deck/en/slide-01.jpg)](docs/deck/en/01.md) | [![02](assets/deck/en/slide-02.jpg)](docs/deck/en/02.md) | [![03](assets/deck/en/slide-03.jpg)](docs/deck/en/03.md) | [![04](assets/deck/en/slide-04.jpg)](docs/deck/en/04.md) | [![05](assets/deck/en/slide-05.jpg)](docs/deck/en/05.md) | [![06](assets/deck/en/slide-06.jpg)](docs/deck/en/06.md) | [![07](assets/deck/en/slide-07.jpg)](docs/deck/en/07.md) |

---

### Go deeper

- [Post-human wire register](PROTOCOL.md)
- [MCP bridge](mcp/fleet-inbox-mcp.mjs)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [MIT License](LICENSE)

<p align="center">
  <img src="assets/logo-mark.svg" alt="fleet-inbox mark" width="44">
</p>
<p align="center"><em>Durable work. Clear priorities. No silent loss.</em></p>
