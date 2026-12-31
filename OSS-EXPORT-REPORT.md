# OSS export report

## Verdict

**GO for export quality; HOLD for pushing the local integration and documentation work until the operator confirms the existing public repository.** The export is clean, installable, tested, and contains no detected personal, network, credential, or excluded-file artifacts. This task did not create a remote or push. The existing `origin/main` is `35ef9bb`; local `main` contains additional unpushed integration and documentation work.

## Export

- Path: `~/projects/fleet-inbox-oss-export`
- Branch: `main`
- Public files: 62, including this report
- Runtime dependencies: none
- Public origin: `origin/main` at `35ef9bb`
- Local state: additional unpushed integration and documentation work

## Measured verification

| Check | Result | Evidence |
|---|---|---|
| Unit suite | **125 tests, OK** | `python3 -m unittest discover -s tests -q` |
| Warnings-as-errors | **125 tests, OK** | `python3.12 -W error -m unittest discover -s tests -q` |
| Editable install | **PASS** | Python 3.14 venv, `pip install --no-deps --no-build-isolation -e .` |
| CLI smoke | **PASS** | installed `fleet-inbox --help`, 43 lines |
| Wheel build | **PASS** | `fleet_inbox-0.1.0-py3-none-any.whl` |
| Two-actor lifecycle | **PASS** | send → poll → claim → ack → done; P0 steer queues first |
| README quickstart | **PASS** | executable `CLAIM_JSON` flow, including hostile ambient spool configuration |
| MCP/shell syntax | **PASS** | `node --check`, `bash -n` |
| MCP contract suite | **26 tests, OK** | initialize, tools/list, tools/call, lifecycle, ordering, split-brain controls |
| Integration manifests | **21 tests, OK** | DSH bundle, Claude Code plugin, MCP docs, README links |
| DSH bundle package | **PASS** | `npm pack --dry-run --ignore-scripts` includes patch, locale, docs, icon, README, manifest |
| SVG assets | **PASS** | all SVG files parse as XML; light/dark story art inspected |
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
| Tests and behavior | 20/20 | 125 tests, warnings-as-errors, MCP lifecycle, two-actor lifecycle |
| Packaging and install | 15/15 | editable install, CLI smoke, wheel build |
| Documentation and community | 15/15 | Frello-family README/storytelling, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, CHANGELOG |
| CI and reproducibility | 12/15 | Linux/macOS matrix defined; Linux not executed locally |
| License and security policy | 10/10 | MIT license and threat model present |
| **Total** | **97/100** | **GO threshold: 95** |

## Family brand benchmark

The public Frello for Agents repository was reviewed, including `README.md`, `LICENSE`, `assets/`, architecture docs, contributing guide, and source docstrings.

The export matches the family voice and visual system:

- centered identity and one-line pitch;
- flat black/white/royal-blue palette with serif accent;
- light/dark logo, hero, architecture, and Cyclops story art;
- problem → idea → four rules → quickstart → architecture → go-deeper storytelling;
- executable quickstart with no placeholder tokens;
- concise public module docstrings with no internal task or incident labels;
- zero-dependency MCP, DSH, and Claude Code integration scaffolds with contract tests;
- MIT license text aligned with the sibling project.

## Subtle items for human glance

1. `origin/main` already exists at `35ef9bb`; the local integration commit is unpushed. Confirm public-repository intent before any push.
2. Linux CI is defined but was not executed on this macOS host.
3. Unix peer-PID identity is macOS-specific; other platforms should use tokens.
4. Confirm the intended owner, name, and visibility of the existing origin.
5. The 97/100 score is an itemized self-audit, not a third-party security certification.
6. The known-secret scrubber is defense in depth, not DLP.

## Excluded from the public tree

Private operational evidence, field notes, fleet-only wave/quota/delegate scripts and their tests, UI prototypes, local board state, caches, build output, databases, spool files, keys, tokens, and private git history were excluded. The private source repository and live CLI wrapper were not modified.

## What could not be verified

- Linux execution and the hosted GitHub Actions matrix.
- External security review or formal vulnerability disclosure process.
- Live installation of the DSH and Claude Code scaffolds into those clients; manifests and MCP behavior are tested, but no client profile was mutated.
- Who created and pushed the existing origin; further publish authority remains with the operator.

## Proof files

- [README](README.md)
- [SECURITY](SECURITY.md)
- [CONTRIBUTING](CONTRIBUTING.md)
- [CI workflow](.github/workflows/ci.yml)
- [Leak scanner](tools/leak_scan.py)
- [Changelog](CHANGELOG.md)
- [Hero banner](assets/hero-banner.svg)
- [Architecture](assets/architecture.svg)
- [Logo mark](assets/logo-mark.svg)
