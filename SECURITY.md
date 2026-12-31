# Security policy

## Supported versions

Security fixes target the latest released version. The core has no third-party runtime dependencies. Packaging or optional-adapter vulnerabilities are in scope when they affect this repository.

## Trust boundary

`fleet-inbox` is a local-first queue, not a sandbox and not a trust boundary between hostile agents. Protect the host first. A process running as the same user can read databases, inspect spool files, or interfere with local sockets.

Relevant threats include forged actors, stolen tokens, replay, path traversal, symlink races, spool tampering, payload abuse, stale leases, transport spoofing, denial of service, and malicious message content.

## Controls and limits

- **Scoped bearer tokens.** HMAC tokens bind a tier, sender prefix, optional parent, and expiry. Theft permits impersonation until expiry; rotate the dedicated key and revoke transport access.
- **ACL tiers.** Only operator/meta-manager tiers may dispatch privileged control kinds such as `task_dispatch` and `steer`. Callers must never self-assert a verified tier.
- **Pre-WAL redaction.** `KnownSecretsScrubber` reduces accidental credential persistence before SQLite writes. It is defense in depth, not DLP: unknown, short, split, or encoded credentials can escape.
- **Maildir integrity.** Signed records preserve verified identity. Unsigned records are downgraded to `unverified_spool` and cannot assert privileged control kinds. Maildir requires a trusted filesystem owner.
- **Lease fencing.** Monotonic fences reject stale workers after claim, heartbeat, reap, or retry transitions.
- **Bounds.** Payload size, queue depth, hop count, retry count, SSE waiters, and spool drains are bounded. These controls reduce abuse but do not guarantee availability.
- **XML fences.** Random nonce tags delimit untrusted report data. They are **not** an LLM prompt-injection boundary and do not provide replay protection.

## Operational guidance

1. Store the HMAC key and tokens outside the repository with mode `0600`.
2. Bind HTTP servers to loopback unless a deliberate remote transport is configured.
3. Treat Unix socket access as same-trust-domain access.
4. Back up the SQLite database and spool; monitor disk growth and dead-letter volume.
5. Rotate tokens and the HMAC key on a regular schedule and immediately after suspected exposure.
6. Run the test suite and leak scanner before every release.

## Reporting a vulnerability

Do not include live secrets, personal message content, or production identifiers in a public issue. Use the repository's private vulnerability reporting channel when available, or contact the maintainer privately with:

- affected version and commit;
- impact and attack preconditions;
- minimal reproduction or proof of concept;
- whether the issue is already public.

Please allow a reasonable disclosure window. This project cannot guarantee a response time until a public maintainer roster and SLA are published.
