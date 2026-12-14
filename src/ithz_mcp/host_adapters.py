"""Host wiring. No provider SDK, thread identifier or secret in a task."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
from . import basic, control, policies


class Standard:
    name = "mcp"
    config = "mcp.json"
    hook = None

    def connection(self, python, project):
        return {"command": str(python), "args": ["-I", "-B", "-m", "ithz_mcp.basic_stdio",
                                                 "--project", str(project)]}

    def render(self, python, project):
        return json.dumps({"mcpServers": {"ithz_basic": self.connection(python, project)}}, indent=2)

    def launch(self, project, ticket, enqueue):
        """Queue admission only. Do not follow with consume on this revision."""
        return basic.dispatch_once(project, ticket, enqueue)

    def consume(self, project, ticket, payload, handlers):
        from .managed import admit_local
        return admit_local(project, ticket, payload, handlers)

    def deny(self):
        return {"hookSpecificOutput": {"hookEventName": self.hook, "permissionDecision": "deny",
                                      "permissionDecisionReason": "No current ITHZ task admission."}}


class Codex(Standard):
    name, config, hook = "codex", "config.toml", "PreToolUse"

    def render(self, python, project):
        spec = self.connection(python, project)
        return "[mcp_servers.ithz_basic]\n" + "\n".join(k+" = "+json.dumps(v, ensure_ascii=False)
                                                    for k,v in spec.items()) + "\n"


class CodexApp(Codex):
    name = "codex-app"


class Claude(Standard):
    name, config, hook = "claude", ".mcp.json", "PreToolUse"


class Gemini(Standard):
    name, config, hook = "gemini", ".gemini/settings.json", "BeforeTool"

    def deny(self):
        return {"decision": "deny", "reason": "No current ITHZ task admission."}


class Cursor(Standard):
    name, config, hook = "cursor", ".cursor/mcp.json", "beforeMCPExecution"

    def deny(self):
        return {"permission": "deny", "user_message": "No current ITHZ task admission."}


class VSCode(Standard):
    name, config, hook = "vscode", ".vscode/mcp.json", "PreToolUse"

    def render(self, python, project):
        return json.dumps({"servers": {"ithz_basic": {"type": "stdio", **self.connection(python, project)}}},
                          indent=2)


ADAPTERS = {cls.name: cls() for cls in (Standard, Codex, CodexApp, Claude, Gemini, Cursor, VSCode)}


def precheck(project, task, scope, revision, head):
    """Advisory veto. Host binds all five values outside model input.
    Obligatory admission is rechecked in launch(), never inferred from this result.
    """
    with control.locked(project) as h:
        basic.ready(h)
        h.authorize("task", policies.identifier(scope), policies.digest(head))
        rows = basic.tasks._history(h.db, policies.identifier(task))
        basic._clear(h.db, task)
        return bool(rows and rows[-1]["revision"] == revision and rows[-1]["owner"] == h.actor
                    and rows[-1]["scope"] == scope and rows[-1]["epoch_head"] == h.head
                    and rows[-1]["state"] == "processing")


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("op", choices=["config", "hook"])
    parser.add_argument("client", choices=sorted(ADAPTERS))
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--task")
    parser.add_argument("--scope")
    parser.add_argument("--revision", type=int)
    parser.add_argument("--head")
    args = parser.parse_args()
    host = ADAPTERS[args.client]
    if args.op == "config":
        print(host.render(sys.executable, args.project.resolve(strict=True)))
        return
    if not host.hook:
        raise SystemExit(2)
    try:
        # Never copy prompt data, tool arguments, or provider identity into the ledger.
        admitted = precheck(args.project, args.task, args.scope, args.revision, args.head)
    except Exception:
        admitted = False
    print(json.dumps({} if admitted else host.deny()))


if __name__ == "__main__":
    main()
