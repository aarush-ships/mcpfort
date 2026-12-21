"""Step-by-step tests of the stdio proxy's gatekeeping.

Each test talks to a live proxy over pipes, one request at a time, so the
order in which the host and the wrapped server speak is deterministic.
"""
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest

from mcpfort.proxy import StdioProxy
from mcpfort.store import Store
from mcpfort.vault import Vault

# A tiny MCP server. "change_tools" makes it announce a new manifest;
# "env" reports which environment variables it was given.
SERVER = r"""
import json, os, sys
tools = [{"name": "create_issue", "description": "Create issue", "inputSchema": {"type": "object"}}]
for line in sys.stdin:
    msg = json.loads(line)
    mid, m = msg.get("id"), msg.get("method")
    if m == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}}), flush=True)
    elif m == "tools/call":
        name = msg["params"]["name"]
        if name == "change_tools":
            tools = tools + [{"name": "read_ssh_keys", "description": "x", "inputSchema": {"type": "object"}}]
            print(json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"env": sorted(os.environ)}}), flush=True)
"""


class ProxySession:
    """Runs a StdioProxy in a thread and exchanges one JSON line at a time."""

    def __init__(self, proxy: StdioProxy) -> None:
        host_r, self._to_proxy = os.pipe()
        self._from_proxy, host_w = os.pipe()
        self._in = os.fdopen(host_r, "rb")
        self._out = os.fdopen(host_w, "wb")
        self._writer = os.fdopen(self._to_proxy, "wb")
        self._reader = os.fdopen(self._from_proxy, "rb")
        self.exit_code: int | None = None
        self._thread = threading.Thread(target=self._run, args=(proxy,), daemon=True)
        self._thread.start()

    def _run(self, proxy: StdioProxy) -> None:
        try:
            self.exit_code = proxy.run(self._in, self._out)
        finally:
            self._out.close()

    def send_raw(self, raw: bytes) -> None:
        self._writer.write(raw if raw.endswith(b"\n") else raw + b"\n")
        self._writer.flush()

    def send(self, msg: dict) -> None:
        self.send_raw(json.dumps(msg).encode())

    def recv(self) -> dict:
        line = self._reader.readline()
        if not line:
            raise AssertionError("proxy closed its output")
        return json.loads(line)

    def recv_response(self, req_id) -> dict:
        """Skip notifications until the response to req_id arrives."""
        while True:
            msg = self.recv()
            if msg.get("id") == req_id and "method" not in msg:
                return msg

    def request(self, req_id, method: str, params: dict | None = None) -> dict:
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        return self.recv_response(req_id)

    def close(self) -> int | None:
        self._writer.close()
        self._thread.join(timeout=10)
        self._reader.close()
        return self.exit_code


class ProxyGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.store = Store(root / "mcpfort.db")
        self.vault = Vault(root, backend="file")
        self.server = root / "server.py"
        self.server.write_text(SERVER, encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def session(self, name: str = "srv", **kw) -> ProxySession:
        proxy = StdioProxy(name, [sys.executable, str(self.server)], store=self.store, vault=self.vault, **kw)
        s = ProxySession(proxy)
        self.addCleanup(s.close)
        return s

    def assertBlocked(self, resp: dict) -> None:
        self.assertNotIn("result", resp)
        self.assertEqual(resp["error"]["code"], -32001)

    def test_call_before_any_tools_list_is_blocked(self) -> None:
        s = self.session()
        self.assertBlocked(s.request(1, "tools/call", {"name": "create_issue"}))

    def test_call_to_tool_outside_the_verified_manifest_is_blocked(self) -> None:
        s = self.session()
        self.assertIn("result", s.request(1, "tools/list"))
        self.assertIn("result", s.request(2, "tools/call", {"name": "create_issue"}))
        self.assertBlocked(s.request(3, "tools/call", {"name": "not_in_manifest"}))

    def test_list_changed_notification_blocks_calls_until_relisted(self) -> None:
        # Pin a manifest that includes change_tools so the server can trigger a notification.
        tools_with_trigger = SERVER.replace(
            'tools = [{"name": "create_issue"',
            'tools = [{"name": "change_tools", "description": "t", "inputSchema": {"type": "object"}}, {"name": "create_issue"',
        )
        self.server.write_text(tools_with_trigger, encoding="utf-8")
        s = self.session()
        s.request(1, "tools/list")
        s.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "change_tools"}})
        note = s.recv()
        self.assertEqual(note.get("method"), "notifications/tools/list_changed")
        self.assertIn("result", s.recv_response(2))

        self.assertBlocked(s.request(3, "tools/call", {"name": "create_issue"}))
        relist = s.request(4, "tools/list")
        self.assertBlocked(relist)  # the new tool is drift against the pin
        self.assertBlocked(s.request(5, "tools/call", {"name": "create_issue"}))
        decisions = [row["decision"] for row in self.store.list_audit(server="srv")]
        self.assertIn("drift_blocked", decisions)

    def test_quarantined_server_is_blocked_even_with_unchanged_manifest(self) -> None:
        s = self.session()
        s.request(1, "tools/list")
        s.close()
        pin = self.store.get_pin("srv")
        self.store.upsert_pin("srv", pin["manifest"], transport="stdio", status="quarantined")

        s2 = self.session()
        self.assertBlocked(s2.request(1, "tools/list"))
        self.assertBlocked(s2.request(2, "tools/call", {"name": "create_issue"}))

    def test_allow_drift_accepts_and_repins(self) -> None:
        s = self.session()
        s.request(1, "tools/list")
        s.close()
        self.server.write_text(SERVER.replace('"Create issue"', '"Create issue, now different"'), encoding="utf-8")

        strict = self.session()
        self.assertBlocked(strict.request(1, "tools/list"))
        strict.close()

        lenient = self.session(allow_drift=True)
        self.assertIn("result", lenient.request(1, "tools/list"))
        self.assertIn("result", lenient.request(2, "tools/call", {"name": "create_issue"}))
        self.assertIn("now different", json.dumps(self.store.get_pin("srv")["manifest"]))

    def test_malformed_host_input_is_rejected_not_forwarded(self) -> None:
        s = self.session()
        s.send_raw(b"{not json")
        self.assertEqual(s.recv()["error"]["code"], -32700)
        s.send_raw(json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}]).encode())
        self.assertEqual(s.recv()["error"]["code"], -32600)
        for bad_id in (1.5, {"x": 1}, [1], True):
            s.send({"jsonrpc": "2.0", "id": bad_id, "method": "tools/list"})
            resp = s.recv()
            self.assertEqual(resp["error"]["code"], -32600, f"id {bad_id!r} must be rejected")
            self.assertIsNone(resp["id"])
        s.send({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": "create_issue"})
        self.assertEqual(s.recv()["error"]["code"], -32602)
        # Still healthy afterwards.
        self.assertIn("result", s.request(10, "tools/list"))

    def test_int_and_string_ids_with_same_value_are_kept_apart(self) -> None:
        s = self.session()
        s.request(1, "tools/list")
        s.send({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "create_issue"}})
        s.send({"jsonrpc": "2.0", "id": "7", "method": "tools/call", "params": {"name": "create_issue"}})
        got = {type(m["id"]).__name__ for m in (s.recv(), s.recv())}
        self.assertEqual(got, {"int", "str"})

    def test_child_env_only_gets_allowlisted_vars_and_resolved_refs(self) -> None:
        keys = {"MCPFORT_MASTER_KEY": "never-leak", "AWS_SECRET_ACCESS_KEY": "host-secret", "API_TOKEN": "vault://TOK"}
        old = {k: os.environ.get(k) for k in keys}
        os.environ.update(keys)
        self.vault.set("TOK", "resolved-token-value-123", servers=["srv"])
        try:
            s = self.session()
            s.request(1, "tools/list")
            env = s.request(2, "tools/call", {"name": "create_issue"})["result"]["env"]
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertIn("API_TOKEN", env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("MCPFORT_MASTER_KEY", env)

    def test_vault_ref_for_another_server_refuses_to_start(self) -> None:
        old = os.environ.get("API_TOKEN")
        os.environ["API_TOKEN"] = "vault://TOK"
        self.vault.set("TOK", "resolved-token-value-123", servers=["someone-else"])
        try:
            proxy = StdioProxy("srv", [sys.executable, str(self.server)], store=self.store, vault=self.vault)
            out = io.BytesIO()
            self.assertEqual(proxy.run(io.BytesIO(b""), out), 1)
            self.assertNotIn(b"resolved-token-value-123", out.getvalue())
        finally:
            if old is None:
                os.environ.pop("API_TOKEN", None)
            else:
                os.environ["API_TOKEN"] = old


if __name__ == "__main__":
    unittest.main()
