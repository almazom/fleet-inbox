# Changelog

## 0.1.0 — 2026-12-31

First community-ready export.

### What changed for users

- Added a portable installer and a 30-second CLI quickstart.
- Made host, node, storage, and timezone defaults configurable.
- Added clear security, contributing, and operational documentation.
- Kept the core and MCP bridge free of third-party runtime dependencies.

### Technical details

- Added `fleet_inbox.config` for portable defaults.
- Parameterized SQLite, Maildir, socket, HMAC key, HTTP, and telemetry targets.
- Made quiet hours timezone-aware and public-facing text English by default.
- Added light/dark SVG identity and architecture assets plus Cyclops P0 story art aligned with the Frello for Agents family voice.
- Polished public module docstrings and removed internal task/incident labels.
- Added Linux/macOS CI, packaging smoke tests, CLI smoke tests, and a leak scanner.
- Added a documented stdio MCP contract, a configuration-only DSH plugin bundle, and a Claude Code plugin manifest.
- Expanded the suite to 125 tests, including 26 MCP protocol tests and 21 integration-manifest tests.

### Verification

- Unit suite passes with `ResourceWarning` promoted to an error.
- Editable install and `fleet-inbox --help` smoke test pass.
- Public-tree leak scan reports zero credential-shaped or private-identifier hits.

### Known limitations

- Unix peer-PID identity is macOS-specific; other platforms should use tokens.
- The scrubber is not a DLP system.
- Remote HTTP exposure requires an explicit trust and authentication design.
