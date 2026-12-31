# Contributing to fleet-inbox

Thanks for helping make agent mailrooms simpler, safer, and more reliable.

## Ground rules

- Keep the core zero-dependency and Python 3.11+ compatible.
- Preserve durable queue semantics: idempotency, fencing, TTL, backoff, and dead-letter behavior.
- Treat message bodies as untrusted data. Never log payloads or credentials.
- Prefer small, reviewable changes with tests that can fail for the right reason.
- Be kind and assume good faith. Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
python3 -m unittest discover -s tests -q
python3 tools/leak_scan.py
```

## What needs a test

Any change to queue state transitions, ACLs, token verification, Maildir handling, transport selection, CLI JSON output, or MCP routing must include a regression test. Security fixes should include a negative control that fails on the old behavior.

## Pull request checklist

- [ ] Tests pass on the supported Python versions.
- [ ] No new runtime dependencies.
- [ ] CLI/MCP JSON contracts remain backward compatible or are explicitly versioned.
- [ ] No secrets, personal paths, private hosts, or fleet-specific identifiers are present.
- [ ] Documentation matches the behavior.
- [ ] The change includes a rollback or migration note if it affects persisted data.

## Commit style

Use short imperative subjects, for example:

```text
fix(queue): reject stale lease fences
docs: clarify consume defaults
test(maildir): cover unsigned spool downgrade
```

## Security reports

Do not open a public issue for vulnerabilities. Follow [SECURITY.md](SECURITY.md).
