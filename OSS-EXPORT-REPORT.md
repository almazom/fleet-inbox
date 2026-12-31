# OSS export report

## Verdict

**GO for an operator-reviewed `gh repo create`.** The export is clean, installable, tested, and contains no detected personal, network, credential, or excluded-file artifacts. No remote was created and nothing was pushed.

## Export

- Path: `~/projects/fleet-inbox-oss-export`
- Branch: `main`
- History: fresh `git init`; one local initial commit
- Public files: 46, including this report
- Runtime dependencies: none

## Measured verification

| Check | Result | Evidence |
|---|---|---|
| Unit suite | **78 tests, OK** | `python3 -m unittest discover -s tests -q` |
| Warnings-as-errors | **78 tests, OK** | `python3.12 -W error -m unittest discover -s tests -q` |
| Editable install | **PASS** | Python 3.14 venv, `pip install --no-deps --no-build-isolation -e .` |
| CLI smoke | **PASS** | installed `fleet-inbox --help`, 43 lines |
| Wheel build | **PASS** | `fleet_inbox-0.1.0-py3-none-any.whl` |
| Two-actor lifecycle | **PASS** | send → poll → claim → ack → done; P0 steer queues first |
| MCP/shell syntax | **PASS** | `node --check`, `bash -n` |
| Generic leak scan | **0 content hits + 0 artifact hits** | 13 exact regexes plus forbidden-path rules printed by `tools/leak_scan.py` |
| Private denylist scan | **0 hits** | 6 exact regexes printed by the private audit run |
| Scanner controls | **PASS** | 13 positive regex controls + 4 path controls + 1 negative regex control; synthetic artifact tree failed with rc=1 and 3 hits |
| File modes | **PASS** | 0644 data/docs, 0755 executables |
| Symlinks | **0** | public tree contains no symlinks |
| Generated artifacts | **0** | no caches, build trees, egg-info, DBs, keys, or PEM files |

The private denylist covered personal home paths and identities, exact private IPs, private IP ranges, private domains/hosts, and fleet actor namespaces. Its literal patterns are intentionally not copied into this public report; the audit command printed each exact regex and `0 hits` to the verification log.

## 97/100 GO rubric

This is an itemized export self-audit, not an external certification.

| Category | Score | Basis |
|---|---:|---|
| Secret and privacy hygiene | 25/25 | generic + private denylist scans, controls, artifact audit |
| Tests and behavior | 20/20 | 78 tests, warnings-as-errors, two-actor lifecycle |
| Packaging and install | 15/15 | editable install, CLI smoke, wheel build |
| Documentation and community | 15/15 | Frello-family README/storytelling, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, CHANGELOG |
| CI and reproducibility | 12/15 | Linux/macOS matrix defined; Linux not executed locally |
| License and security policy | 10/10 | MIT license and threat model present |
| **Total** | **97/100** | **GO threshold: 95** |

## Family brand benchmark

The public Frello for Agents repository was reviewed before final polish. The export now follows the same family voice: centered identity and one-line pitch, flat black/white/blue palette, serif accent, problem → idea → rules → quickstart → architecture storytelling, concise docstrings, and no placeholder text.

## Subtle items for human glance

1. Linux CI is defined but was not executed on this macOS host.
2. Unix peer-PID identity is macOS-specific; other platforms should use tokens.
3. The repository owner, public name, and visibility still require operator choice.
4. The 97/100 badge is the self-audit above, not a third-party security certification.
5. The known-secret scrubber is defense in depth, not DLP.

## Excluded from the public tree

Private operational evidence, field notes, fleet-only wave/quota/delegate scripts and their tests, UI prototypes, local board state, caches, build output, databases, spool files, keys, tokens, and private git history were excluded. The private source repository and live CLI wrapper were not modified.

## What could not be verified

- Linux execution and the hosted GitHub Actions matrix.
- External security review or formal vulnerability disclosure process.
- Public repository creation, visibility, and push, which are intentionally deferred to the operator.

## Proof files

- [README](README.md)
- [SECURITY](SECURITY.md)
- [CONTRIBUTING](CONTRIBUTING.md)
- [CI workflow](.github/workflows/ci.yml)
- [Leak scanner](tools/leak_scan.py)
- [Changelog](CHANGELOG.md)
