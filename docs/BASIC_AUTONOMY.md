# MCP39 build 6 · BASIC AUTONOMY

Portable companion for the existing admission service. The default profile can report
status only. It never schedules a job or releases a stop. A fresh protected service
ledger, controller and independent reviewer, trusted subprocess or queue admission
and exclusive ownership of the state directory are prerequisites for enabling tasks.
No production key material is supplied. Optional memory Evidence Trust is separate.

## Client setup
Install the matching edition and native codec in an isolated runtime. For memory use
the existing read-only or explicitly write-enabled native-archive configuration.
Use the command below to print a separate, status-only stdio entry. Merge it with the
host configuration. Do not copy workspace secrets or override other servers.

    python -IB -m ithz_mcp.host_adapters config codex --project <absolute-directory>

Use codex or codex-app for config.toml, claude for .mcp.json, gemini for .gemini/settings.json,
cursor for .cursor/mcp.json, vscode for .vscode/mcp.json and mcp for the generic template.
The optional hook command accepts the client, project, task, scope, revision and head.
It returns an explicit veto on missing authority. It is advisory and never grants launch.
The host must still call the guarded dispatch function immediately before each effect.
Use a single local lock domain for each project. Do not point Windows and a Linux
mount at the same live database or archive.

## Service contract
Use existing MCP39 epoch_operator publication and independent confirmation. During
genesis STOP call control.initialize_state(project) followed by basic.initialize(project).
Both are operator-only. Do not retrofit an existing populated ledger or replace a missing
one. Do not run --service directly inside the proposing agent's account. Provision
separate actor profiles on a protected service and authenticate each client externally.

    python -IB -m ithz_mcp.basic_stdio --project <directory> --service

ithz_basic_status checks and records the observed authority floor. ledger_drained refers
only to admitted ledger tasks and pending outcomes. ithz_basic_checkpoint returns a
revision, stable owner, scope, immutable evidence references and checkpoint digest.
Do not act on a stale generation. Resolve the references with the memory API and
recheck decision validity. The supervisor must retain the referenced checkpoint bytes.

ithz_basic_transition accepts request and optional context. Use tools/list for the
strict schema. Supply context at creation, then omit to inherit or explicitly update
it at a checkpoint. Permissions derive only from the authenticated service identity.
Changing providers does not change owner. A new principal needs separate delegation.
Task starts are recorded facts. Only a protected host may submit the matching dispatch.
The service requires the current head and signed exact single-use grants for create,
deliver, start, recover and resume. Resume after STOP requires a newer active mandate.
A technical block can be recovered in the same epoch with a specific restart grant.
The task must be reserved and started again. Cancellation is terminal.

For a real enqueue, pass host_adapters.ADAPTERS[name].launch the project, a ticket
and a trusted bounded local callback. Ticket keys are task_id, scope, revision,
expected_head, route, effect_id, payload_sha256 and checkpoint_sha256. Check the
payload against its digest inside the trusted queue. Route names are start, delegate,
message, handoff, restart, continue and timer. Issue a separate grant for that exact
ticket. Persist UNKNOWN first, then enqueue under the admission lock. Use the same
effect ID after uncertain delivery. Revalidate at dequeue. Never wait for a model or
long-running process while holding the lock. A queue receipt does not prove execution
downstream. An unknown outcome blocks new work pending independent reconciliation.

STOP prevents new admissions. Record stop_checkpoint, verify actual quiescence through
a supervisor and use acknowledge_stop. A newer STOP may confirm an inert checkpoint
only after a fresh check. During STOP use resolve_at_stop with a separately dual-signed
decision bound to the exact effect, scope and head. This operation cannot launch work.
Use a replacement task before revision 4092 and retain the prior receipts. Reinstall
the previous runtime as a pair on rollback. Keep its tasks disconnected from any
new service ledger. Never roll back the authority floor.

## Managed execution in build 6

Use a dedicated Linux service UID with a trusted launcher, fixed actor, project,
runtime and clean environment. Keep the profile, public keys, epoch documents,
grants and every parent under root ownership without group or other write access.
State must be service-owned 0700 with root-controlled parents. Initialize at
genesis STOP. Use NoNewPrivileges=yes, no capabilities, no root groups, no
agent access to the service account. Protect project and runtime paths from
replacement. Use out-of-band signers. Bind each authenticated caller to a fixed
operator profile. Never forward a user-selected environment, executable or profile.
Identity provisioning and independent signers must be verified outside the server.
This mode requires Linux and local storage. A Windows administrator controlling
WSL is outside its boundary. Never enable the cooperative --service in an agent account.

    python -IB -m ithz_mcp.basic_stdio --managed --project /srv/project

For start, delegate, continue, restart, timer, message and handoff, the last
trusted consumer calls adapter.consume(project, ticket, payload_bytes, handlers).
Use the SHA-256 of exact bytes and a dedicated grant whose subject is
`{"local_completion_v1": ticket}`. A fixed handler must complete a short local
action inside the STOP lock before returning. No network waits, deferred execution
or subprocess launches inside this callback. Uncertain effects require reconciliation.
Queue admission via adapter.launch and local completion via adapter.consume are
mutually exclusive for a revision. Deferred work needs a fresh checkpoint revision
and grant at consumption. External workers and timers require their own integration.
STOP blocks new admissions after lock acquisition. It cannot revoke completed effects
or kill unrelated processes. Drain work before a supervisor acknowledgement.

## Codex transport

Use ithz_mcp.codex_channel.one_call with a trusted absolute executable, dedicated
CODEX_HOME and preconfigured ithz_basic stdio server. Each request uses a new
ephemeral app-server thread without a model turn. Pass the callable, original
actor, request and context to confirmed_transition. After transport loss a fresh
checkpoint read can verify actor, request digest, context, owner, epoch and revision.
Missing or divergent results remain unconfirmed. No mutation is automatically
resent. The deadline bounds caller wait. Child termination is best effort.
Supervise process lifetime separately.
