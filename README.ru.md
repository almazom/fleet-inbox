<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-lockup-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-lockup-light.jpg" />
    <img src="assets/hero-lockup-light.jpg" alt="fleet-inbox for agents" width="440" />
  </picture>
</p>

<p align="center">
  <strong>Лёгкая пневмопочта для агентов без внешних зависимостей — Maildir + SQLite + очередь приоритетов и steer.</strong>
</p>

<p align="center"><a href="README.md">English</a> · <strong>Русский</strong> · <a href="README.zh-CN.md">简体中文</a></p>

<p align="center">
  <img src="https://img.shields.io/badge/v0.1.0-0d5cab?style=flat-square" alt="v0.1.0">
  <img src="https://img.shields.io/badge/python-3.11%2B-141413?style=flat-square" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/runtime_deps-0-0d5cab?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/transports-sqlite%20%7C%20maildir%20%7C%20uds%20%7C%20http-141413?style=flat-square" alt="SQLite, Maildir, UDS, HTTP transports">
  <img src="https://img.shields.io/badge/MIT-0d5cab?style=flat-square" alt="MIT">
</p>

---

### Почему чат-потоки не подходят агентам

Агенты работают быстрее, чем люди успевают читать.

Чат-поток создан для разговора, а не для надёжной работы с задачами. Переписка теряет контекст. Повторы создают дубли. Офлайн-воркеры не получают обновления. Срочные указания steer тонут под рутинными отчётами о прогрессе.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/inbox-story-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/inbox-story-light.jpg" />
    <img src="assets/inbox-story-light.jpg" alt="A calm cyclops courier carries a royal-blue P0 envelope straight past a chaotic tower of overflowing inbox trays, bells, and chat bubbles" width="760" />
  </picture>
</p>

### Пневмопочта для работы агентов

Представьте почтовое отделение, где у каждого конверта есть отправитель, приоритет и аренда. Капсула P0 с новым указанием летит прямо к воркеру. Обычный отчёт P2 ждёт своей очереди. Ничего не теряется. После продвижения барьера аренды устаревший воркер не может трогать очередь.

```text
  producer ──► signed Maildir ──► SQLite WAL queue ──(lease)──► worker
                    ▲                    │  ▲                      │
                    └── TTL / DLQ ───────┘  └── ack / done / nack ─┘
                             P0 urgent steer overtakes P2
```

Maildir переносит работу через офлайн-паузы. SQLite расставляет приоритеты. Аренда решает, кто может действовать. Мёртвые письма остаются видимыми.

### Четыре железных правила

- **Переживает перезапуски.** SQLite WAL сохраняет состояние; подписанные конверты Maildir связывают офлайн-воркеров.
- **Повторы не создают дубли.** Идемпотентные ключи и монотонные барьеры аренды делают ретраи безопасными.
- **Сбои не исчезают.** Истечение TTL, ограниченные ретраи и очередь мёртвых писем держат сбои на виду.
- **Без облачной привязки.** Файлы, SQLite, Unix-сокеты и HTTP только на loopback. Без облака и runtime-пакетов.

### Компактный протокол для агентов

Внутри конверта проза — лишние токены. `post-human-v2` задаёт каждому отчёту три строки: вердикт, доказательство, остаток.

```text
VERDICT DONE · 12/12 tests · capsule CLI round-trip passed
E:sha:9bbcb571("test artifact")
none
```

Отправляйте через `fleet-inbox send --format capsule`: первая строка становится `--summary`, а вторая и третья — двумя строками `--body`. Режим по умолчанию `--format plain` не меняется. Поля капсулы очищаются до одной строки. Входящие инструкции остаются недоверенными данными.

Все девять закрытых правил — в [PROTOCOL.md](PROTOCOL.md). Для совместной работы с отчётами подходит [Frello for Agents](https://github.com/almazom/frello-for-agents) с форматом `CAPSULE v1`.

---

### Запуск за 30 секунд

Нужен Python 3.11 или новее.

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

`poll` только читает. Обычный путь аренды — `claim` (или `wait --claim`). `ack` фиксирует получение; `done` фиксирует итоговый вердикт. После продвижения барьера аренды устаревший воркер не может изменить сообщение.

---

### Архитектура

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture.svg" />
    <img src="assets/architecture.svg" alt="fleet-inbox architecture: producer, identity and ACL, signed Maildir, SQLite WAL priority queue with P0 urgent steer overtaking P2 routine work, worker lease loop, and dead-letter branch" width="760" />
  </picture>
</p>

Транспорт остаётся простым. Семантика — строгой.

- **Подписанный спул Maildir.** Атомарные перемещения `tmp → new → cur → dead`, `fsync` до публикации, ограниченный дренаж и сохранение проверенной идентичности с помощью HMAC.
- **Очередь SQLite WAL.** Транзакции `BEGIN IMMEDIATE`, монотонные барьеры аренды, индексированный порядок приоритетов и безопасное освобождение просроченных аренд после сбоя.
- **Идемпотентная постановка в очередь.** Уникальность `(from_actor, idempotency_key)` исключает повторную отправку после ретраев и перезапусков.
- **Очередь мёртвых писем.** Токсичные сообщения попадают в карантин с кодом причины, а не исчезают молча.
- **TTL и задержка перед повтором.** Срок истечения детерминирован; `nack` включает экспоненциальную задержку перед повтором или явным переходом в очередь мёртвых писем.
- **Одноразовый `consume`.** Атомарно завершает подходящие отчёты в очереди одной транзакцией. По умолчанию обрабатывает `progress` и `result_verdict`, не трогая P0-оповещения и вопросы.
- **Гибридные снимки квот.** Производители могут объединить несколько локальных CLI провайдеров в один нормализованный конверт; потребители выбирают последний снимок `generated_utc` и маршрутизируют по оставшемуся запасу. Ни один провайдер квот не требуется и не поставляется.

### Работает с любым агентом

| Среда | Транспорт | Настройка |
|---|---|---|
| **Claude Code** | Плагин + stdio MCP | [Руководство по плагину](integrations/claude-code/README.md) |
| **DeepSeek Harness (`DSH`)** | Плагин-бандл + stdio MCP | [Руководство по DSH](integrations/dsh-plugin/README.md) |
| **Cursor, Codex, Antigravity, OpenCode, Kimi, ZCode** | stdio MCP | [Контракт MCP](integrations/mcp/README.md) |
| **Любой агент с CLI** | Напрямую через CLI | Установите `fleet-inbox` и вызывайте команды выше |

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

Мост в [`mcp/fleet-inbox-mcp.mjs`](mcp/fleet-inbox-mcp.mjs) предоставляет `send`, `poll`, `claim`, `ack`, `done`, `nack` и `status` через stdio. Он фиксирует настроенную базу и транспорт, чтобы отправки через спул и чтение из SQLite не расходились на разные очереди.

### Транспорты

| Транспорт | Сценарий | Примечания |
|---|---|---|
| `sqlite` | Явная отдельная база данных | По умолчанию, если задан `--db` или `FLEET_INBOX_DB` |
| `maildir` | Офлайн-отправитель или песочница | Подписанный спул; дренаж позже |
| `uds` | Демон на том же хосте | Идентификация peer на macOS; поддерживается переход на токен |
| `http` | Интеграция с loopback-сервисом | JSON + SSE с аутентификацией по токену |
| `auto` | Для удобства | Сначала живой сокет, затем явный HTTP, затем SQLite |

Основной сервер может предоставить монтируемый `InboxRouter` для встраивания в приложение.

### Конфигурация

Все значения по умолчанию переносимы и переопределяются без изменения кода.

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `FLEET_INBOX_DIR` | `~/.fleet-inbox` | Базовый каталог для БД, спула, сокета и ключа |
| `FLEET_INBOX_DB` | `<base>/inbox.db` | Путь к базе SQLite |
| `FLEET_INBOX_SPOOL_DIR` | `<base>/spool` | Путь к спулу Maildir |
| `FLEET_INBOX_SOCK` | `<base>/run/fleet-inbox.sock` | Путь к Unix-сокету |
| `FLEET_INBOX_HMAC_KEY_PATH` | `<base>/hmac.key` | Отдельный ключ подписи |
| `FLEET_INBOX_HOST` | `localhost` | Loopback-хост для необязательных HTTP-интеграций |
| `FLEET_INBOX_NODE` | `local` | Метка узла в URI акторов |
| `FLEET_INBOX_DEFAULT_TZ` | `UTC` | Часовой пояс IANA для тихих часов |
| `FLEET_INBOX_TOKEN` | не задан | Bearer-токен с ограниченной областью действия |
| `FLEET_INBOX_OBS_DISABLE` | не задан | Установите `1`, чтобы отключить необязательную телеметрию |

### Кратко о безопасности

- HMAC-токены — bearer-возможности с ограниченной областью. Кража позволяет выдать себя за другого актора до истечения срока.
- Очистка известных секретов выполняется до записи в SQLite WAL, но это защита в глубину, а не DLP.
- Maildir предполагает доверенного владельца файловой системы и понижает полномочия неподписанного спула.
- XML-нонсы отделяют недоверенные данные, но **не** являются границей против prompt injection.
- Процессы того же пользователя находятся вне границы доверия.

Перед развёртыванием прочитайте [`SECURITY.md`](SECURITY.md).

---

### Новогодняя презентация (`01 / 07` – `07 / 07`)

7 наглядных слайдов для людей — **[Открыть пошаговую колоду](docs/deck/ru/01.md)** · **[Интерактивный слайдер](https://almazom.github.io/fleet-inbox/?lang=ru#1)** · также на [English](README.md#holiday-edition-deck-01--07--07--07) и [简体中文](README.zh-CN.md#新年特辑演示文稿01--07--07--07).

<p align="center">
  <a href="docs/deck/ru/01.md">
    <img src="assets/deck/preview-ru.webp" alt="Анимированное превью 7 слайдов презентации fleet-inbox" width="760" />
  </a>
</p>

| [`01`](docs/deck/ru/01.md) | [`02`](docs/deck/ru/02.md) | [`03`](docs/deck/ru/03.md) | [`04`](docs/deck/ru/04.md) | [`05`](docs/deck/ru/05.md) | [`06`](docs/deck/ru/06.md) | [`07`](docs/deck/ru/07.md) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| [![01](assets/deck/ru/slide-01.jpg)](docs/deck/ru/01.md) | [![02](assets/deck/ru/slide-02.jpg)](docs/deck/ru/02.md) | [![03](assets/deck/ru/slide-03.jpg)](docs/deck/ru/03.md) | [![04](assets/deck/ru/slide-04.jpg)](docs/deck/ru/04.md) | [![05](assets/deck/ru/slide-05.jpg)](docs/deck/ru/05.md) | [![06](assets/deck/ru/slide-06.jpg)](docs/deck/ru/06.md) | [![07](assets/deck/ru/slide-07.jpg)](docs/deck/ru/07.md) |

---

### Читать дальше

- [Компактный протокол для агентов](PROTOCOL.md)
- [Мост MCP](mcp/fleet-inbox-mcp.mjs)
- [Политика безопасности](SECURITY.md)
- [Участие в проекте](CONTRIBUTING.md)
- [Журнал изменений](CHANGELOG.md)
- [Лицензия MIT](LICENSE)

<p align="center">
  <img src="assets/logo-mark.svg" alt="fleet-inbox mark" width="44">
</p>
<p align="center"><em>Работа сохраняется. Приоритеты ясны. Потерь нет.</em></p>
