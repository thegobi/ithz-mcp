## 0.1.0a22 · build 5 · approval draft

Optional [BASIC AUTONOMY](docs/BASIC_AUTONOMY.md) service, portable stdio configuration,
checkpoint recovery and explicit reconciliation of uncertain effects. The memory profile
does not start autonomous work. Canonical hash encoding now takes a strict UTF-8 fast
path with a compatibility fallback. Pin the full build ID and wheel digest, since
build 4 uses the same package version and filename. No silent archive migration.

# ITHZ MCP39 • 0.1.0a22

Read the [release and operator guide](docs/MCP39.md) before installation. This candidate uses local single-generation storage, explicit operation receipts and scoped admission. Older instructions below are background only. New authorized work requires a fresh host decision. Do not mix writers.

## Background

ITHZ-MCP is a local-first project-memory server for AI coding agents. MCP36 adds source-bound memory influence receipts, typed evidence views and deterministic safety checks. MCP36.4 adds an explicitly enabled, bounded shadow canary for evaluating those controls before they are trusted on consequential work.

This repository contains the generic public core. It intentionally excludes organization-specific constitutions and profiles, customer or participant data, private project archives, case ledgers, provider settings, credentials, logs and internal operating documents.

## New in MCP38

Start a task with a concrete workflow proposal: steps, advisory agent roles, dependencies, checks, bounded repair loops and approval boundaries. The opt-in sequential local coordinator binds check evidence to a frozen task contract and checkout, preserves failures and revalidates existing MCP37 review evidence. Agents and external-action permissions remain with the host. See [usage, contract and limits](docs/MCP38_DEVELOPMENT_WORKFLOW.md).

```bash
ithz-mcp workflow-plan --project . --goal "Fix duplicate reservations" --check "Duplicate and cancellation acceptance tests"
```

## Retained MCP37.1 review

Opt-in exact-diff independent code review, lossless multipart review with mandatory integration, and explicit one-use recovery with sanitized provider diagnostics. See [usage and limits](docs/MCP37_1_CODE_REVIEW.md).

## Retained MCP36.6 repairs

MCP36.6 binds active displayed text and routing to the signed record, delivers bounded verified artifact content to opponents and the judge, and preserves signed source references through native projection into the claim matrix. Integrity verification is separate from actual content delivery. Missing or changed evidence cannot complete a binding. See [end-to-end integrity](docs/MCP36_6_END_TO_END_INTEGRITY.md).

## Retained MCP36.5 controls

MCP36.5 separates source binding, signed evidence support and activation authority; rechecks typed memory on read; and makes evidence sufficiency distinct from structural view isolation. Optional blind-first review takes six metered runs, while the default remains five. Retrieval gains stable rank fusion and explicit optional provider identity, without enabling a new embedding model or claiming measured quality gains. See [release notes](RELEASE_NOTES.md) and [operator trust setup](docs/MCP36_5_EVIDENCE_TRUST.md).

## Retained MCP36.4 controls

- Memory is treated as evidence, not truth. Retrieved records keep provenance, status and contradiction signals.
- The system can compile role-specific evidence views and hashes instead of silently feeding the same memory to every reviewer.
- Poisoned-memory and no-memory controls are deterministic and local.
- The canary is absent/off by default. It must be explicitly enabled, expires automatically and has a case limit.
- Canary cases are fixed to `analysis.read`, require an independent cross-lab opponent and complete usage telemetry, mint no capability token and are not mirrored into `project.ithz`.
- A local kill switch pauses new canary cases while preserving existing receipts.

MCP39 remains alpha software. A passing canary is review evidence, not permission to deploy, publish, send messages, change payments or perform another external action.

## Install from the GitHub release

Download the wheel and `SHA256SUMS.txt` from the release, verify the checksum, then install into an isolated Python environment:

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install .\ithz_mcp-0.1.0a22-py3-none-any.whl
.\.venv\Scripts\ithz-mcp version
```

Linux/macOS:

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install ./ithz_mcp-0.1.0a22-py3-none-any.whl
./.venv/bin/ithz-mcp version
```

## Quick local verification

These checks do not call an external model:

```bash
ithz-mcp run-mcp36-memory-integrity
ithz-mcp run-mcp36-4-canary
```

The second command exercises the deterministic canary fixtures. To inspect or enable the bounded project canary through the CCG CLI:

```bash
ccg-ithz canary-status --project .
ccg-ithz canary-enable --project . --max-cases 5 --expires-hours 24
ccg-ithz canary-pause --project .
```

Running a live multi-model court additionally depends on model-provider configuration. Do not put provider secrets in a repository or project-memory archive.

## Upgrade

Install the new wheel into a fresh virtual environment first. Existing `project.ithz` archives are not rewritten merely by installing the package. Back up the project, run the two deterministic checks above, inspect `ithz-mcp version`, then verify the project configuration. Canary participation remains a separate, optional choice. Keep the old environment available for rollback until the pilot is accepted.

The package is not a Git replacement, cloud-sync service or production database. No general token-saving claim is made.

## Development

```bash
python -m venv .venv
./.venv/bin/python -m pip install -e .
./.venv/bin/python -m unittest discover -s tests -p "test_*.py"
```

On Windows use `.venv\Scripts\python` instead.

## License and security

See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md). Do not report a vulnerability by opening an issue that contains secrets or private data.
