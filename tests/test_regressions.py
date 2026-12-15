import http.client
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from mcpfort.proxy import StdioProxy
from mcpfort.server import run_server
from mcpfort.store import Store
from mcpfort.vault import Vault

SECRET = "stderr-leak-secret-987654321"

STDERR_LEAK_SCRIPT = """
import json, os, sys
sys.stderr.write("debug: token=" + os.environ.get("LEAKY_TOKEN", "") + "\\n")
sys.stderr.flush()
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "tools/list":
        sys.stderr.write("listing tools with " + os.environ.get("LEAKY_TOKEN", "") + "\\n")
        sys.stderr.flush()
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": []}}), flush=True)
"""


class StderrScrubTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "mcpfort.db")
        self.vault = Vault(self.root, backend="file")
        self._old = os.environ.get("LEAKY_TOKEN")
        os.environ["LEAKY_TOKEN"] = "vault://LEAKY_TOKEN"
        self.vault.set("LEAKY_TOKEN", SECRET, servers=["leaky-srv"])

    def tearDown(self) -> None:
        if self._old is None:
            os.environ.pop("LEAKY_TOKEN", None)
        else:
            os.environ["LEAKY_TOKEN"] = self._old
        self.tmp.cleanup()

    def test_child_stderr_is_scrubbed_before_reaching_host(self) -> None:
        script = self.root / "leaky.py"
        script.write_text(STDERR_LEAK_SCRIPT, encoding="utf-8")
        req = (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n").encode()
        err_buf = io.BytesIO()
        StdioProxy("leaky-srv", [sys.executable, str(script)], store=self.store, vault=self.vault).run(
            io.BytesIO(req), io.BytesIO(), host_err=err_buf
        )
        captured = err_buf.getvalue().decode("utf-8", "replace")
        self.assertNotIn(SECRET, captured)
        self.assertIn("debug: token=[REDACTED]", captured)
        self.assertIn("listing tools with [REDACTED]", captured)


class ServerHeaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.srv, self.token = run_server(host="127.0.0.1", port=0, store=Store(root / "m.db"), vault=Vault(root, backend="file"))
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def _get(self, path: str, host_header: str):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.putrequest("GET", path, skip_host=True)
        conn.putheader("Host", host_header)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp, body

    def test_index_sets_strict_csp_with_matching_nonce(self) -> None:
        resp, body = self._get("/", f"127.0.0.1:{self.port}")
        self.assertEqual(resp.status, 200)
        csp = resp.getheader("Content-Security-Policy") or ""
        self.assertIn("default-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)
        m = re.search(r"script-src 'nonce-([A-Za-z0-9_-]+)'", csp)
        self.assertIsNotNone(m, csp)
        html = body.decode("utf-8")
        self.assertIn(f'<script nonce="{m.group(1)}">', html)
        self.assertNotIn("<script>", html)

    def test_json_responses_also_carry_csp(self) -> None:
        resp, _ = self._get("/api/state", f"127.0.0.1:{self.port}")
        self.assertIn("default-src 'none'", resp.getheader("Content-Security-Policy") or "")

    def test_host_without_port_is_rejected(self) -> None:
        for host in ("127.0.0.1", "localhost", "[::1]"):
            with self.subTest(host=host):
                resp, _ = self._get("/", host)
                self.assertEqual(resp.status, 403)

    def test_host_with_wrong_port_is_rejected(self) -> None:
        resp, _ = self._get("/", f"127.0.0.1:{self.port + 1}")
        self.assertEqual(resp.status, 403)

    def test_host_with_exact_port_is_accepted(self) -> None:
        for host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}"):
            with self.subTest(host=host):
                resp, _ = self._get("/", host)
                self.assertEqual(resp.status, 200)


if __name__ == "__main__":
    unittest.main()
