from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ithz_mcp import contracts, mcp_server as server, observability, protocol as rpc
from ithz_mcp.ccg import mcp_server as court


def frame(name, args, request_id=0):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": name, "arguments": args}}


class Protocol(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.project = self.root / "project"
        self.project.mkdir()
        env = patch.dict(os.environ, {"CCG_BACKEND": "scripted", "ITHZ_MCP_PROJECTS": "", "ITHZ_METRICS_DIR": ""})
        env.start()
        self.addCleanup(env.stop)

    def test_unicode_raw_escape_and_text_compatibility(self):
        phrase = "Žilina ∫ Θ ε κ γ τ ℏ 🛰 n\u030c"
        req = frame("ithz_workflow_plan", {"goal": phrase}, "nič")
        for mode in ("read-only", "write-enabled"):
            for locale in ("cp1250", "cp1252", "ascii"):
                data = b"".join((json.dumps(req, ensure_ascii=e)+"\r\n").encode() for e in (True, False))
                stdin = io.TextIOWrapper(io.BytesIO(data), encoding=locale, errors="surrogateescape")
                out = io.BytesIO()
                wrapper = io.TextIOWrapper(out, encoding=locale)
                server.serve_stdio(self.project, stdin, wrapper, storage_profile="native-archive", server_mode=mode)
                replies = [json.loads(line) for line in out.getvalue().decode("utf-8").splitlines()]
                self.assertEqual(len(replies), 2)
                for reply in replies:
                    self.assertEqual(reply["id"], "nič")
                    self.assertEqual(reply["result"]["structuredContent"]["goal"], phrase)
                    self.assertIn(phrase, reply["result"]["content"][0]["text"])

    def test_bad_frame_never_dispatches_and_next_message_works(self):
        raw = rpc.encoded(frame("ithz_archive_append_event", {"kind": "note", "text": "PRIVATE"}))
        bad = [b"", b"\xef\xbb\xbf{}", b"[]", b"false", b"\xc4", b"\x80", b"\xed\xa0\x80",
               b'{"a":NaN}', b'{"a":1e9999}', b'{"a":-Infinity}', b'{"a":{},"a":{}}',
               raw.replace(b"PRIVATE", b"\\udcfe"), raw.replace(b"PRIVATE", b"\xffPRIVATE"),
               raw.replace(b'"kind":', b'"\\uD800":'), b"["*9000 + b"]"*9000]
        ping = rpc.encoded({"jsonrpc": "2.0", "method": "ping", "id": 0})
        body = b"\n".join([*bad, ping, raw])  # final complete JSON has no terminating LF
        for service, suffix in ((server, ["mcp", "native-archive", "write-enabled"]), (server, []), (court, [])):
            with patch.object(service, "call_tool") as spy:
                out = io.BytesIO()
                service.serve_stdio(self.project, io.BytesIO(body), out, *suffix)
                spy.assert_not_called()
            self.assertNotIn(b"PRIVATE", out.getvalue())
            replies = [json.loads(line) for line in out.getvalue().decode().splitlines()]
            self.assertEqual(len(replies), len(bad)+2)
            self.assertTrue(all("error" in row for row in replies[:-2]))
            self.assertEqual(replies[-2], {"jsonrpc": "2.0", "id": 0, "result": {}})
            self.assertEqual(replies[-1]["error"]["code"], -32700)
        self.assertFalse(any(self.project.iterdir()))

    def test_size_bound_drains_without_dispatching_second_part(self):
        ping = b'{"jsonrpc":"2.0","method":"ping","id":9}\n'
        with patch.object(rpc, "MAX_FRAME_BYTES", 100):
            out = io.BytesIO()
            server.serve_stdio(self.project, io.BytesIO(b"x"*400+ping+ping), out)
        rows = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["error"]["code"], -32700)
        self.assertEqual(rows[1]["id"], 9)

    def test_no_id_no_effect_even_write_enabled(self):
        for service, call, options in ((server, "ithz_archive_append_event", ["native-archive", "write-enabled"]),
                                       (court, "ccg_initialize_project", [])):
            with patch.object(service, "call_tool") as spy:
                for method in (call, "tools/call", "notifications/initialized"):
                    req = frame(call, {"kind": "note", "text": "not executed"})
                    del req["id"]
                    req["method"] = method
                    self.assertIsNone(service.handle_line(json.dumps(req), self.project, *options))
                    for invalid in (True, {}, [], None, 1.2, "x"*300):
                        self.assertEqual(service.handle_line(json.dumps({**req, "id": invalid}),
                                                            self.project, *options)["error"]["code"], -32600)
                spy.assert_not_called()

    def test_all_catalogs_match_routes_and_read_only_denies_every_write(self):
        for profile in ("legacy", "native-archive"):
            ro = server.active_tools(profile)
            rw = server.active_tools(profile, "write-enabled")
            catalog = server.mcp_tool_schemas(profile, "write-enabled")
            self.assertEqual(rw, {tool["name"] for tool in catalog})
            self.assertEqual(len(catalog), len(rw))
            for tool in catalog:
                self.assertEqual(tool["annotations"]["readOnlyHint"], tool["name"] in ro)
                self.assertIn("_ithz", tool["outputSchema"]["required"])
                self.assertFalse(tool["inputSchema"]["additionalProperties"])
            for name in rw - ro:
                for req in (frame(name, {}), {"jsonrpc": "2.0", "method": name, "id": 1}):
                    self.assertEqual(server.handle_line(json.dumps(req), self.project, profile)["error"]["code"], -32601)
        self.assertFalse(any(self.project.iterdir()))

    def test_strict_params_and_denied_root(self):
        for args in ({"limit": 1.0}, {"limit": False}, {"limit": 51}, {"limit": -4}, {"other": True}):
            result = server.handle_line(json.dumps(frame("ithz_archive_search_context", dict(query="x", **args))),
                                        self.project, "native-archive")
            self.assertEqual(result["error"]["code"], -32602)
        for key in ("project", "memory_zone_path"):
            result = server.handle_line(json.dumps(frame("ithz_archive_append_event",
                {key: str(self.root), "kind": "note", "text": "denied"})),
                self.project, "native-archive", "write-enabled")
            self.assertTrue(result["result"]["isError"])
            self.assertIn("scope_denied", result["result"]["structuredContent"]["error_code"])
        self.assertEqual(list(self.root.iterdir()), [self.project])
        self.assertFalse(any(self.project.iterdir()))

    def test_missing_legacy_and_court_status_do_not_initialize(self):
        for name in ("ithz_get_context_pack", "ithz_focus_context_pack"):
            res = server.handle_line(json.dumps(frame(name, {"query": "gate"})), self.project)
            self.assertTrue(res["result"]["isError"])
        for name in ("ccg_status", "ccg_memory_integrity_status", "ccg_mcp36_canary_status"):
            res = court.handle_line(json.dumps(frame(name, {})), self.project)
            self.assertFalse(res["result"]["isError"], res)
        self.assertFalse(any(self.project.iterdir()))

    def deliver(self, name, args, value, budget=65536, generation="a"*64):
        with observability.operation(name) as info:
            info["generation_after"] = generation
            req_id = "ž"*241
            result = contracts.tool_result(req_id, name, args, value, info, budget)
            self.assertLessEqual(len(rpc.encoded(contracts.envelope(req_id, result, budget))), budget)
            return result

    def test_rejected_first_append_does_not_initialize(self):
        for spec in ({"text": "   "}, {"text": "test", "supersedes": ["evt_000003"]},
                     {"text": "clean", "source": "   "}):
            req = frame("ithz_archive_append_event", {"kind": "note", **spec})
            result = server.handle_line(json.dumps(req), self.project, "native-archive", "write-enabled")
            self.assertTrue(result["result"]["isError"], result)
            self.assertNotEqual(result["result"]["structuredContent"].get("commit_state"), "committed")
            self.assertFalse(any(self.project.iterdir()))

    @unittest.skipUnless(os.environ.get("ITHZ_NATIVE_EXE"), "native codec required")
    def test_valid_first_append_and_repeat_in_both_profiles(self):
        for profile in ("legacy", "native-archive"):
            for direct in (True, False):
                dest = self.project / f"{profile}{direct}"
                dest.mkdir()
                spec = {"kind": "note", "text": "first Δ", "operation_id": "op-1"}
                name = "ithz_archive_append_event"
                req = frame(name, spec)
                if direct:
                    req.update(method=name, params=spec)
                for repeat in (False, True):
                    result = server.handle_line(json.dumps(req), dest, profile, "write-enabled")
                    body = result["result"]
                    if not direct:
                        self.assertFalse(body["isError"], result)
                        body = body["structuredContent"]
                    self.assertEqual(body["event_count"], 1)
                    self.assertIs(body["replayed"], repeat)
                    self.assertIs(body["appended"], not repeat)
                    self.assertEqual(body["event"]["text"], spec["text"])
                    self.assertTrue((dest / "project.ithz").is_file())

    def test_effective_arguments_are_singular_and_match(self):
        from ithz_mcp import mcp_config
        cfg = self.root / "sample.json"
        (self.project / "project.md").write_text("boot")
        for profile in ("native-archive", "legacy"):
            for mode in ("read-only", "write-enabled"):
                config = mcp_config.config_template(self.project, "codex", profile, mode)
                item = config["mcpServers"]["ithz-mcp"]
                def valid():
                    cfg.write_text(json.dumps(config), "utf-8")
                    return mcp_config.validate_config(cfg)["passed"]
                self.assertTrue(valid())
                for extra in ("--mode=write-enabled", "--protocol=direct", "--project=" + str(self.root),
                              "--storage-profile=legacy", "--mo=read-only", "--smoke", "--project"):
                    item["args"].append(extra)
                    self.assertFalse(valid(), extra)
                    item["args"].pop()
                orig = item["args"].copy()
                index = orig.index("--mode")
                item["args"][index:index+2] = ["--mode=" + mode]
                self.assertTrue(valid())
                item["args"] = orig
                item["args"][orig.index("--project")+1] = str(self.root)
                self.assertFalse(valid())

    def test_nested_state_redirects_denied_in_both_servers(self):
        import subprocess
        sibling = self.root / "other"
        sibling.mkdir()
        (sibling / "index.json").write_text(json.dumps({"files": [], "sentinel": "outside"}))
        (sibling / "manifest.json").write_text(json.dumps({"sentinel": "outside"}))
        for sub, api, name, args in (
            (".ithz_mcp/index", server, "ithz_why_file", {"path": "README.md"}),
            (".ithz-ccg/cases/ccg_fake", court, "ccg_get_case", {"case_id": "ccg_fake"})):
            link = self.project / sub
            link.parent.mkdir(parents=True)
            try:
                link.symlink_to(sibling, target_is_directory=True)
            except OSError:
                if os.name != "nt":
                    raise
                subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                "New-Item -ItemType Junction -Path $env:TEST_LINK -Target $env:TEST_DIR | Out-Null"],
                               env={**os.environ, "TEST_LINK": str(link), "TEST_DIR": str(sibling)}, check=True)
            self.assertEqual(link.resolve(), sibling.resolve())
            reply = api.handle_line(json.dumps(frame(name, args)), self.project)
            self.assertNotIn("outside", json.dumps(reply))
            self.assertEqual(reply["result"]["structuredContent"]["error_code"], "redirected_state_entry")

    def test_profile_status_and_bad_checks_survive_truncation(self):
        res = self.deliver("ithz_context_status", {}, {"storage_profile": "native-archive", "tools": [],
                  "index_exists": False, "archive_exists": True, "safe_verify_ok": True})
        self.assertTrue(res["structuredContent"]["_ithz"]["complete"])
        large = "a" * 100000
        case = self.deliver("ccg_get_case", {}, {
            "manifest": {"case_id": "ccg_001"}, "events": [large],
            "final": {"case_id": "ccg_001", "final_verdict": "STOP", "formal_reasons": ["blocked"],
                      "capability_token": "must-not-appear"}})
        self.assertTrue(case["structuredContent"]["_ithz"]["truncated"])
        self.assertNotIn("must-not-appear", json.dumps(case))
        self.assertEqual(case["structuredContent"]["final"]["final_verdict"], "STOP")
        self.assertEqual(case["structuredContent"]["final"]["formal_reasons"], ["blocked"])
        for name, flag in (("ccg_verify_case", "valid"), ("ithz_archive_status", "memory_synthesis_valid"),
                           ("ithz_archive_status", "project_ledger_valid")):
            res = self.deliver(name, {}, {flag: False, "text": large})
            self.assertIs(res["structuredContent"][flag], False)
            self.assertEqual(res["structuredContent"]["_ithz"]["status"], "invalid_source")

    def test_empty_case_and_limit_probe(self):
        folder = self.project / ".ithz-ccg" / "cases" / "ccg_001"
        folder.mkdir(parents=True)
        def invoke(name, args):
            return court.handle_line(json.dumps(frame(name, args)), self.project)["result"]["structuredContent"]
        self.assertFalse(invoke("ccg_verify_case", {"case_id": "ccg_001"})["valid"])
        (folder / "manifest.json").write_text('{"case_id":"ccg_001"}')
        result = invoke("ccg_list_cases", {"limit": 1})
        self.assertTrue(result["_ithz"]["complete"])
        self.assertEqual(result["_ithz"]["total"], 1)

    def test_no_empty_contract_no_metrics_into_project(self):
        with patch.dict(os.environ, {"ITHZ_METRICS_DIR": str(self.project)}):
            server.handle_line(json.dumps(frame("ithz_context_status", {})), self.project)
        self.assertFalse(any(self.project.iterdir()))
        for schema in server.mcp_tool_schemas("native-archive", "write-enabled") + court.tool_schemas():
            name = schema["name"]
            self.assertTrue(contracts.domain_keys(name))
            self.assertFalse(self.deliver(name, {}, {})["structuredContent"]["_ithz"]["complete"], name)

    def test_export_measures_only_delivered_rows(self):
        rows = [{"event_id": f"evt_{n:06}", "text": "z"*2400} for n in range(1,8)]
        res = self.deliver("ithz_archive_search_context", {}, {"rows": rows}, 16000)["structuredContent"]
        self.assertLess(len(res["rows"]), len(rows))
        self.assertEqual(res["_ithz"]["operation"]["source_ids"], [r["event_id"] for r in res["rows"]])

    def test_domain_data_preserved(self):
        for name, value in (("ithz_can_i_claim", {"can_claim": False, "reason": "blocked"}),
                            ("ithz_archive_status", {"safe_verify_ok": False, "archive_error": "invalid"}),
                            ("ithz_archive_append_memory_record", {"appended": True, "accepted": False, "active": False}),
                            ("ithz_archive_search_context", {"rows": []}),
                            ("ithz_archive_search_context", {"rows": [{"event_id": "evt_000002"}]})):
            result = self.deliver(name, {}, value)
            body = result["structuredContent"]
            self.assertEqual(body, json.loads(result["content"][0]["text"]))
            self.assertEqual({k: v for k, v in body.items() if k != "_ithz"}, value)
            if value.get("rows") == []:
                self.assertEqual(body["_ithz"]["status"], "empty")
            if value.get("safe_verify_ok") is False:
                self.assertEqual(body["_ithz"]["status"], "invalid_source")

    def test_bound_pagination_and_stale_cursor(self):
        rows = [{"event_id": f"evt_{i:06d}", "text": 'ľ"🙂'*220} for i in range(1, 38)]
        name = "ithz_archive_search_context"
        value = {"rows": rows, "has_more": False, "total_matches": len(rows)}
        args = {"query": "x", "limit": 50}
        seen = []
        for _ in range(len(rows)):
            body = self.deliver(name, args, value, 16000)["structuredContent"]
            seen.extend(body["rows"])
            meta = body["_ithz"]
            self.assertEqual(meta["count"], len(body["rows"]))
            self.assertFalse(meta["complete"])
            if not meta["next_cursor"]:
                break
            args["page_cursor"] = meta["next_cursor"]
            for key, new in (("generation", "b"*64), ("query", "z")):
                with self.assertRaisesRegex(rpc.RpcError, "stale"):
                    self.deliver(name, {**args, "query": new if key == "query" else "x"}, value, 16000,
                                 new if key == "generation" else "a"*64)
        self.assertEqual(rows, seen)

    def test_over_limit_write_retains_receipt(self):
        value = {"appended": True, "operation_id": "retry42", "replayed": False,
                 "event": {"text": "↗"*50000, "event_id": "evt_000003"},
                 "update": {"archive_sha256_after": "b"*64, "status": "committed"}}
        result = self.deliver("ithz_archive_append_event", {}, value)
        data = result["structuredContent"]
        self.assertEqual(data["operation_id"], "retry42")
        self.assertEqual(data["event"]["event_id"], "evt_000003")
        self.assertTrue(data["appended"])
        self.assertEqual(data["_ithz"]["status"], "truncated")
        self.assertFalse(data["_ithz"]["complete"])
        self.assertEqual(data, json.loads(result["content"][0]["text"]))

    def test_export_contains_no_user_content_or_absolute_paths(self):
        metrics = self.root / "metrics"
        metrics.mkdir()
        req = frame("ithz_workflow_plan", {"goal": "PRIVATE DATA"}, "PRIVATE NAME")
        with patch.dict(os.environ, {"ITHZ_METRICS_DIR": str(metrics), "ITHZ_AGENT_ID": "PRIVATE LABEL"}):
            result = server.handle_line(json.dumps(req), self.project)
        path, = list(metrics.glob("*.json"))
        raw = path.read_text("utf-8")
        self.assertNotIn("PRIVATE", raw)
        self.assertNotIn(str(self.root), raw)
        row = json.loads(raw)
        self.assertEqual(row["request_id"], result["result"]["structuredContent"]["_ithz"]["request_id"])
        self.assertEqual(row["response_bytes"], len(rpc.encoded(result)))
        self.assertEqual(row["agent_hash"], hashlib.sha256(b"PRIVATE LABEL").hexdigest())
        self.assertIn("serialize_response", row["phases_ms"])
        self.assertIsNone(row["usage"])
