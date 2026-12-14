"""The registered HTTP and local process adapters are never live in these tests."""
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from host_fixture import Host
from ithz_mcp import agent_intake, control
from ithz_mcp.ccg import mcp_server, models, transport


class Response(io.BytesIO):
    status = 200

    def __init__(self):
        body = {"evidence_hash": "1"*64}
        envelope = {"candidates": [{"content": {"parts": [{"text": json.dumps(body)}]}}]}
        super().__init__(json.dumps(envelope).encode())


class Adapters(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "project"
        self.root.mkdir()
        self.host = Host(self.root.parent / "operator", self.root)
        env = self.host.actor("worker")
        env.start()
        self.addCleanup(env.stop)
        self.model = models.GeminiBackend("synthetic", "example")
        self.request = ("analysis", "test evidence", {"type": "object"}, "1"*64, self.root)
        https = patch("ithz_mcp.ccg.transport.http.client.HTTPSConnection")
        self.conn = https.start().return_value
        self.addCleanup(https.stop)
        self.conn.getresponse.side_effect = Response

    def invoke(self, model=None):
        return transport.invoke(self.root, model or self.model, *self.request)

    def test_denial_is_before_any_network_send_or_shell_start(self):
        self.assertRaises(control.Denied, self.invoke)
        self.assertRaises(control.Denied, self.model.run, *self.request)
        self.assertRaises(control.Denied, self.invoke, models.GrokBackend("synthetic"))
        self.conn.request.assert_not_called()
        with patch("subprocess.Popen") as popen, patch.object(models, "_resolve_codex_app_server_executable", return_value=sys.executable):
            self.assertRaises(control.Denied, self.invoke, models.CodexAppServerBackend())
            with patch.object(agent_intake, "codex_cli_path", return_value=sys.executable):
                receipt = agent_intake._run_codex_intake(self.root, "sample", self.root / "work")
                self.assertEqual(receipt["reason"], "intake_permission_denied")
            popen.assert_not_called()

    def test_exact_grant_replay_and_stop_between_parts(self):
        original = control._grant

        def approve(session, request):
            self.host.grant(request)
            return original(session, request)
        with patch.object(control, "_grant", side_effect=approve):
            result = self.invoke()
        self.assertEqual(result.data["evidence_hash"], "1"*64)
        self.assertRaisesRegex(control.Denied, "spent", self.invoke)
        with control.bound(self.root, "ccg"):
            self.host.advance("STOP")
            self.assertRaises(control.Denied, self.invoke)
            self.host.advance("ACTIVE")
            self.assertRaisesRegex(control.Denied, "stale", self.invoke)
        self.assertRaises(control.Denied, self.invoke)
        self.conn.request.assert_called_once()

    def test_changed_prompt_or_model_cannot_reuse_grant(self):
        original = control._grant

        def issue_but_interrupt(session, request):
            self.host.grant(request)
            self.assertTrue(original(session, request))
            raise control.Denied("simulated_abort")

        with patch.object(control, "_grant", side_effect=issue_but_interrupt):
            self.assertRaises(control.Denied, self.invoke)
        self.assertRaises(control.Denied, self.invoke, models.GeminiBackend("synthetic", "other"))
        self.request = (self.request[0], "amended", *self.request[2:])
        self.assertRaises(control.Denied, self.invoke)
        self.conn.request.assert_not_called()

    def test_read_only_server_and_frozen_process(self):
        lines = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "ccg_initialize_project", "arguments": {}}}]
        stream = io.BytesIO(b"".join(json.dumps(obj).encode() + b"\n" for obj in lines))
        output = io.BytesIO()
        mcp_server.serve_stdio(self.root, stream, output, read_only=True)
        a, b = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual({tool["name"] for tool in a["result"]["tools"]}, mcp_server.READS)
        self.assertIn("error", b)
        self.assertFalse(any(self.root.iterdir()))
        with patch.dict(os.environ, {"ITHZ_FROZEN": "1"}):
            self.assertRaises(control.Denied, self.invoke)
        self.conn.request.assert_not_called()
