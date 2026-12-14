# MCP39 reliability alpha

Version `0.1.0a22` is an opt-in alpha. Use a disposable project and the matching separately distributed `mcp39.3` codec. Neither an archive nor an MCP tool description grants execution rights.

## Installation and first checks

For a public installation follow the README. The offline example assumes a locally prepared, hash-pinned wheelhouse. Use a fresh Python 3.12 environment. The import baseline is Python 3.10 or later. Compare the wheel and codec SHA-256 with a manifest obtained through a trusted channel. Pin deployment dependencies by hash. Keep the prior environment and configuration intact.

```powershell
python -m venv .venv-a22
$python = (Resolve-Path .venv-a22/Scripts/python.exe).Path
& $python -m pip install --no-index --find-links ./wheelhouse --require-hashes -r ./a22.lock
$env:ITHZ_NATIVE_EXE = (Resolve-Path ./codec/ithz-native.exe).Path
& $python -I -B -m ithz_mcp archive-verify-content --project ./sandbox --deep
& $python -I -B -m ithz_mcp mcp-server --project ./sandbox --mode read-only --storage-profile native-archive --protocol mcp
```

On Linux the Python path is `.venv-a22/bin/python`. Use a native local filesystem. Do not mix WSL and native writers or run old and new writers on one archive. For a first installation create a copy of an existing test archive before running deep verification. The lock file with suffix `.writer` persists by design. Never delete it to recover a busy writer. A legacy `.lock` requires investigation with all clients stopped. A permission or disk error is a failed attempt. Re-read the current generation and retry only with the same operation ID and identical input after reconciliation.

## Wire contract and examples

Use UTF-8 JSON-RPC over stdio with a single message per line. Start with `initialize`, send `notifications/initialized`, then list tools. Use the returned input and output schemas for the active profile. The API inventory is in [MCP39_API.json](MCP39_API.json). The default memory profile is read-only. Add `--mode write-enabled` only to an authorized isolated writer. Select `--mode read-only` explicitly on CCG. As a second safeguard set `ITHZ_FROZEN=1` for evidence-only deployments. Any value freezes the admitted operations. The memory process cannot suspend an unrelated program.

```json
{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"ithz_archive_append_event","arguments":{"kind":"note","text":"Kontrola Θ","operation_id":"lab.0001"}}}
{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"ithz_archive_search_context","arguments":{"query":"evt_000001","limit":1}}}
```

For conditional updates include `expected_archive_sha256` from the last read. A repeated successful operation reports `replayed` and the original operation hash. Never infer a new commit from the current archive hash. Supply a stable operation ID for a logical operation, including when a client restarts. A different payload under the same ID conflicts. This guarantee applies to receipted appends and checkpoints. Other tools have their own domain semantics.

Treat `_ithz.status` and domain validity independently. `empty` is a valid zero-row reply. `partial`, `truncated`, `invalid_source`, `stale`, transport errors and tool failures require reconciliation. Follow `next_cursor` on the same query and generation. Check exact evidence gaps and excerpt IDs. Retrieve omitted bytes with `ithz_archive_get_evidence` under the same generation. Restricted source data stays withheld. An event ordinal orders recorded observations. A historical UTC cut requires reliable recorded times. Exact matches take precedence over lexical ranking. `ithz_archive_correct_event` creates a new, linked observation.

A queued checkpoint is pending until `ithz_checkpoint_status` returns a completed receipt for its `job_id`. Text clients should fetch that receipt too. Use synchronous mode if the host cannot manage a worker. Queue retries are explicit and bounded. Reconcile unresolved work before reissuing. Never promote a partial checkpoint or a prepared plan to execution authority.

## Trust and custody

An embedded digest covers bytes. Content support, scientific acceptance, technical approval and authorization to act are distinct. Signed support binds a candidate to source bytes. Independent activation controls visibility within its scope and validity interval. Historical data is not back-signed. Human identity and actual institutional independence require external provisioning. Do not treat key count as proof of independence.

Install the trust extra from a pinned, offline wheelhouse. Use distinct protected identities for the operator, support reviewer, activator, action controller, independent reviewer and state service. Use a read-only absolute policy path in `ITHZ_MEMORY_TRUST_POLICY` and a separately delivered file pin in `ITHZ_MEMORY_TRUST_SHA256`. Pin an external project and actor profile with `ITHZ_AUTHORITY_FILE` and `ITHZ_AUTHORITY_SHA256`. Its policy digest must match. See the strict profile in `control.profile`, the policy validators and the test-only shapes in `tests/host_fixture.py`. Never reuse test keys. No MCP method creates or signs an epoch.

Provision genesis STOP. Initialize service storage once using `control.initialize_state(project)`. Publish each externally signed extension via `epoch_operator.publish_signed_epoch` under the same admission lock. The service must independently call `epoch_operator.confirm_epoch` and compare the expected head before acknowledging. Restore the service high-water mark with the history or stay frozen. A fresh active mandate and exact one-use permission are required for sensitive admission. An admitted process can finish. Record its result separately from permission to continue. Task status never restarts a process. The host must enforce checks on timers, messages, external tools, direct filesystem access and credential brokers.

The independent witness is separate from task admission. Export an unsigned proposal with `archive-witness-request`. A separate authority must verify the prefix and sign it, store the chain outside the writer boundary and distribute the latest pin independently. Use `archive-verify-content --deep --require-pinned` with `--project-id`, `--witness-chain`, `--pinned-head` and `--public-key`. A valid unwitnessed extension does not attest a new head. Use the operator procedure before any sensitive action. See [Evidence Trust](MCP36_5_EVIDENCE_TRUST.md) for historical background.

## Upgrade and rollback

There is no background migration. Read an old archive in place only with immutable input protection and a compatible codec. The first authorized update adds v1 history and inventory commitments. Never point an older writer at this updated copy. Preserve the exact old generation, access controls, hashes, receipt journal and pinned control state. Stop clients before swapping configurations. Verify both profiles and the host freeze on a restored copy. Roll back the client selection atomically, retaining any new generation for reviewed reconciliation. Never discard newer confirmed operations or lower a trusted epoch.

Optional `ITHZ_METRICS_DIR` must be a pre-created operator-controlled directory outside the project. Records use opaque IDs, timings, sizes and bounded source references. Missing usage stays unknown. Do not infer model billing from bytes. Treat memory text as untrusted evidence. Isolate the process, its settings and local writers. This release offers no global host stop, external custody, power-loss certification, cross-kernel locking.
