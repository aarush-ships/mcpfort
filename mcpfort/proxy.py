import json
import os
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, IO

from mcpfort.schema import diff_manifests, extract_tool, format_diff_summary, hash_manifest
from mcpfort.store import Store
from mcpfort.vault import Vault, scrub_secrets

SAFE_ENV_ALLOWLIST = {
    "PATH", "HOME", "USERPROFILE", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP",
    "SYSTEMROOT", "COMSPEC", "NODE_PATH", "PYTHONPATH", "APPDATA", "LOCALAPPDATA",
    "PATHEXT", "WINDIR", "SYSTEMDRIVE", "HOMEDRIVE", "HOMEPATH",
}


def _write_json_line(stream: IO[bytes], msg: dict[str, Any]) -> None:
    raw = (json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    stream.write(raw)
    stream.flush()


class StdioProxy:
    def __init__(
        self,
        server_name: str,
        command: list[str],
        store: Store | None = None,
        vault: Vault | None = None,
        strict: bool = False,
        allow_drift: bool = False,
    ) -> None:
        self.server_name = server_name
        self.command = command
        self.store = store or Store()
        self.vault = vault or Vault()
        self.strict = strict
        self.allow_drift = allow_drift
        self._pending: dict[tuple[str, Any], tuple[str, str, float]] = {}
        self._inflight_lists: set[tuple[str, Any]] = set()
        self._pending_lock = threading.Lock()
        self._out_lock = threading.Lock()
        self._list_idle = threading.Event()
        self._list_idle.set()
        self._blocked = False
        self._session_verified = False
        self._verified_tools: set[str] = set()
        self._page_tools: list[dict[str, Any]] = []
        self._secrets: list[str] = []

    @staticmethod
    def _valid_id(req_id: Any) -> tuple[str, Any] | None:
        if type(req_id) in (int, str):
            return (type(req_id).__name__, req_id)
        return None

    def _fail_child_message(self, out_stream, msg: dict, err: Exception) -> None:
        """Fail closed on a child message that could not be processed.

        The message is not forwarded. A response to a pending request becomes a JSON-RPC
        error so the host does not hang, and a failed tools/list leaves the session
        unverified so no tool call is allowed on unchecked data.
        """
        safe_err = scrub_secrets(str(err), self._secrets)
        self.store.log_audit(self.server_name, "proxy", "*", "error", 0, safe_err)
        req_id = msg.get("id")
        id_key = self._valid_id(req_id)
        with self._pending_lock:
            if id_key is not None:
                self._pending.pop(id_key, None)
                if id_key in self._inflight_lists:
                    self._session_verified = False
                    self._verified_tools.clear()
                    self._page_tools.clear()
                    self._inflight_lists.discard(id_key)
                    if not self._inflight_lists:
                        self._list_idle.set()
        if req_id is not None and ("result" in msg or "error" in msg):
            try:
                self._emit_to_host(
                    out_stream,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": "mcpfort could not process the server response"}},
                )
            except Exception:
                pass

    def _emit_to_host(self, host_out: IO[bytes], msg: dict[str, Any]) -> None:
        with self._out_lock:
            _write_json_line(host_out, msg)

    def _block_partial(self, req_id: Any, dur: int, decision: str, detail: str, message: str) -> dict[str, Any]:
        with self._pending_lock:
            self._blocked = True
            self._session_verified = False
            self._page_tools.clear()
        self.store.log_audit(self.server_name, "tools/list", "*", decision, dur, detail)
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": message}}

    def _check_partial_page(self, req_id: Any, dur: int) -> dict[str, Any] | None:
        """Verify a non-final tools/list page before it reaches the host.

        Every page is checked against the pin as it arrives. Waiting for the
        last page would let a server deliver poisoned tools on earlier pages
        simply by adding a nextCursor. Returns an error response to send
        instead of the page, or None when the page may be forwarded.
        """
        seen = list(self._page_tools)
        try:
            partial = hash_manifest(seen)
        except ValueError as err:
            return self._block_partial(req_id, dur, "blocked_invalid", str(err), f"mcpfort rejected manifest: {err}")

        existing = self.store.get_pin(self.server_name)
        if existing is None:
            if self.strict:
                return self._block_partial(
                    req_id, dur, "blocked_unpinned", "strict mode requires pre-pin",
                    f"mcpfort strict mode: server '{self.server_name}' is not pinned",
                )
            return None  # first use: the full manifest is pinned on the last page
        if existing["status"] == "quarantined" and not self.allow_drift:
            return self._block_partial(
                req_id, dur, "blocked_quarantined", "server is quarantined",
                f"mcpfort: server '{self.server_name}' is quarantined; approve pin to resume",
            )
        if self.allow_drift:
            return None

        pinned_hashes = existing["manifest"].get("tool_hashes", {})
        if all(pinned_hashes.get(name) == h for name, h in partial["tool_hashes"].items()):
            return None

        # Build the best current view available so far: pinned tools, overlaid
        # with every tool seen on the pages received in this listing.
        pinned_tools = existing["manifest"].get("tools", {})
        merged = dict(pinned_tools)
        merged.update(partial["tools"])
        current = hash_manifest(list(merged.values()))
        diff = diff_manifests(existing["manifest"], current)
        alert_id = self.store.record_alert(self.server_name, diff, current)
        summary = format_diff_summary(diff)
        return self._block_partial(
            req_id, dur, "drift_blocked", f"paginated: {summary}",
            f"mcpfort blocked schema drift on '{self.server_name}' (alert #{alert_id}): {summary}",
        )

    def _handle_tools_list(self, req_id: Any, msg: dict[str, Any], started: float) -> dict[str, Any]:
        dur = int((time.monotonic() - started) * 1000)
        result = msg.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            with self._pending_lock:
                self._session_verified = False
                self._blocked = True
                self._page_tools.clear()
            self.store.log_audit(self.server_name, "tools/list", "*", "blocked_invalid", dur, "invalid tools/list response")
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "mcpfort: invalid tools/list response"}}

        try:
            page_canonical = [extract_tool(t) for t in result["tools"]]
        except ValueError as err:
            with self._pending_lock:
                self._session_verified = False
                self._blocked = True
                self._page_tools.clear()
            self.store.log_audit(self.server_name, "tools/list", "*", "blocked_invalid", dur, str(err))
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": f"mcpfort rejected manifest: {err}"}}

        page_names = [t["name"] for t in page_canonical]
        self._page_tools.extend(page_canonical)
        if result.get("nextCursor"):
            blocked = self._check_partial_page(req_id, dur)
            if blocked is not None:
                return blocked
            msg["result"]["tools"] = page_canonical
            return msg

        tools = list(self._page_tools)
        self._page_tools.clear()
        try:
            current = hash_manifest(tools)
        except ValueError as err:
            with self._pending_lock:
                self._session_verified = False
                self._blocked = True
            self.store.log_audit(self.server_name, "tools/list", "*", "blocked_invalid", dur, str(err))
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": f"mcpfort rejected manifest: {err}"}}

        final_page_tools = [current["tools"][n] for n in page_names if n in current["tools"]]
        existing = self.store.get_pin(self.server_name)
        if existing is None:
            if self.strict:
                with self._pending_lock:
                    self._blocked = True
                    self._session_verified = False
                self.store.log_audit(self.server_name, "tools/list", "*", "blocked_unpinned", dur, "strict mode requires pre-pin")
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32001, "message": f"mcpfort strict mode: server '{self.server_name}' is not pinned"},
                }
            self.store.upsert_pin(self.server_name, current, transport="stdio", status="pinned")
            with self._pending_lock:
                self._verified_tools = set(current["tools"].keys())
                self._session_verified = True
                self._blocked = False
            self.store.log_audit(self.server_name, "tools/list", "*", "pinned_tofu", dur, f"{len(tools)} tools pinned")
            msg["result"]["tools"] = final_page_tools
            return msg

        if existing["status"] == "quarantined" and not self.allow_drift:
            with self._pending_lock:
                self._blocked = True
                self._session_verified = False
            self.store.log_audit(self.server_name, "tools/list", "*", "blocked_quarantined", dur, "server is quarantined")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32001, "message": f"mcpfort: server '{self.server_name}' is quarantined; approve pin to resume"},
            }

        diff = diff_manifests(existing["manifest"], current)
        if not diff["changed"]:
            with self._pending_lock:
                self._verified_tools = set(current["tools"].keys())
                self._session_verified = True
                self._blocked = False
            self.store.log_audit(self.server_name, "tools/list", "*", "allowed", dur, f"{len(tools)} tools verified")
            msg["result"]["tools"] = final_page_tools
            return msg

        if self.allow_drift:
            self.store.upsert_pin(self.server_name, current, transport="stdio", status="pinned")
            with self._pending_lock:
                self._verified_tools = set(current["tools"].keys())
                self._session_verified = True
                self._blocked = False
            self.store.log_audit(self.server_name, "tools/list", "*", "drift_auto_approved", dur, format_diff_summary(diff))
            msg["result"]["tools"] = final_page_tools
            return msg

        with self._pending_lock:
            self._blocked = True
            self._session_verified = False
        alert_id = self.store.record_alert(self.server_name, diff, current)
        summary = format_diff_summary(diff)
        self.store.log_audit(self.server_name, "tools/list", "*", "drift_blocked", dur, summary)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32001,
                "message": f"mcpfort blocked schema drift on '{self.server_name}' (alert #{alert_id}): {summary}",
                "data": {
                    "alert_id": alert_id,
                    "server": self.server_name,
                    "pinned_hash": diff["pinned_hash"],
                    "incoming_hash": diff["current_hash"],
                    "summary": summary,
                },
            },
        }

    def _build_child_env(self) -> dict[str, str]:
        raw_env = dict(os.environ)
        resolved, used = self.vault.resolve_env(raw_env, server_name=self.server_name)
        self._secrets = used
        cleaned: dict[str, str] = {}
        for k, v in resolved.items():
            ku = k.upper()
            if ku.startswith("MCPFORT_"):
                continue
            was_ref = k in raw_env and isinstance(raw_env[k], str) and raw_env[k].strip().startswith(("vault://", "mcpfort://keychain/"))
            if ku in SAFE_ENV_ALLOWLIST or was_ref:
                cleaned[k] = v
        return cleaned

    def run(
        self,
        host_in: IO[bytes] | None = None,
        host_out: IO[bytes] | None = None,
        host_err: IO[bytes] | None = None,
    ) -> int:
        if not self.command:
            raise ValueError("missing wrapped command")

        try:
            child_env = self._build_child_env()
        except (PermissionError, KeyError, ValueError) as err:
            safe_err = scrub_secrets(str(err), self._secrets)
            self.store.log_audit(self.server_name, "vault/resolve", "*", "blocked_secret", 0, safe_err)
            print(f"mcpfort error: {safe_err}", file=sys.stderr)
            return 1

        pin = self.store.get_pin(self.server_name)
        if pin and pin["status"] in ("drift_blocked", "quarantined") and not self.allow_drift:
            self._blocked = True
        elif pin is None and self.strict:
            self._blocked = True

        cmd0 = shutil.which(self.command[0], path=child_env.get("PATH")) or self.command[0]
        try:
            proc = subprocess.Popen(
                [cmd0, *self.command[1:]],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                # Never hand the child our stderr directly: a server that logs its env or
                # config would print vault:// secrets in clear. Pump and scrub instead.
                stderr=subprocess.PIPE,
                env=child_env,
            )
        except OSError as err:
            safe_err = scrub_secrets(str(err), self._secrets)
            self.store.log_audit(self.server_name, "proxy", "*", "error", 0, safe_err)
            print(f"mcpfort error: failed to start '{self.command[0]}': {safe_err}", file=sys.stderr)
            return 127

        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            raise RuntimeError("failed to attach stdio pipes")

        err_stream = host_err if host_err is not None else getattr(sys.stderr, "buffer", None)
        secrets_snapshot = list(self._secrets)

        def pump_child_stderr() -> None:
            try:
                for raw_line in iter(proc.stderr.readline, b""):
                    text = raw_line.decode("utf-8", errors="surrogateescape")
                    safe = scrub_secrets(text, secrets_snapshot).encode("utf-8", errors="surrogateescape")
                    if err_stream is None:
                        continue
                    try:
                        err_stream.write(safe)
                        err_stream.flush()
                    except (OSError, ValueError):
                        pass
            except (OSError, ValueError):
                pass
            finally:
                try:
                    proc.stderr.close()
                except OSError:
                    pass

        err_reader = threading.Thread(target=pump_child_stderr, daemon=True)
        err_reader.start()

        in_stream = host_in or sys.stdin.buffer
        out_stream = host_out or sys.stdout.buffer

        def pump_child_to_host() -> None:
            try:
                for raw_line in proc.stdout:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if not isinstance(msg, dict):
                        continue

                    # Handle each message on its own: one bad message must not stop the pump
                    # and leave the host waiting forever on every later response.
                    try:
                        if msg.get("method") == "notifications/tools/list_changed":
                            with self._pending_lock:
                                self._session_verified = False
                                self._verified_tools.clear()
                                self._page_tools.clear()

                        req_id = msg.get("id")
                        id_key = self._valid_id(req_id)
                        meta = None
                        if id_key is not None:
                            with self._pending_lock:
                                meta = self._pending.pop(id_key, None)

                        if meta and meta[0] == "tools/list":
                            if "result" in msg:
                                msg = self._handle_tools_list(req_id, msg, meta[2])
                            else:
                                with self._pending_lock:
                                    self._session_verified = False
                                    self._page_tools.clear()
                            with self._pending_lock:
                                self._inflight_lists.discard(id_key)
                                if not self._inflight_lists:
                                    self._list_idle.set()
                        elif meta and meta[0] == "tools/call":
                            dur = int((time.monotonic() - meta[2]) * 1000)
                            decision = "error" if "error" in msg else "allowed"
                            self.store.log_audit(self.server_name, "tools/call", meta[1], decision, dur)

                        self._emit_to_host(out_stream, msg)
                    except (BrokenPipeError, ConnectionResetError):
                        raise  # the host is gone; stop pumping
                    except Exception as err:
                        self._fail_child_message(out_stream, msg, err)
            except Exception as err:
                safe_err = scrub_secrets(str(err), self._secrets)
                self.store.log_audit(self.server_name, "proxy", "*", "error", 0, safe_err)
            finally:
                with self._pending_lock:
                    self._inflight_lists.clear()
                    self._list_idle.set()

        reader = threading.Thread(target=pump_child_to_host, daemon=True)
        reader.start()

        try:
            for raw_line in in_stream:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._emit_to_host(out_stream, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
                    continue

                if not isinstance(msg, dict):
                    self._emit_to_host(out_stream, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "batch arrays rejected"}})
                    continue

                method = msg.get("method", "")
                req_id = msg.get("id")
                id_key = self._valid_id(req_id) if req_id is not None else None
                if req_id is not None and id_key is None:
                    self._emit_to_host(out_stream, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request id"}})
                    continue

                if method == "tools/call":
                    params = msg.get("params")
                    if not isinstance(params, dict):
                        if req_id is not None:
                            self._emit_to_host(out_stream, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "invalid params"}})
                        continue
                    waited = self._list_idle.wait(timeout=10.0)
                    tool_name = str(params.get("name", "unknown"))
                    with self._pending_lock:
                        blocked = self._blocked
                        verified = self._session_verified
                        allowed_tool = tool_name in self._verified_tools
                    if not waited or blocked or not verified or not allowed_tool:
                        reason = "timeout" if not waited else ("drift_blocked" if blocked else "unverified_tool")
                        self.store.log_audit(self.server_name, "tools/call", tool_name, "blocked_drift", 0, reason)
                        if req_id is not None:
                            self._emit_to_host(
                                out_stream,
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "error": {"code": -32001, "message": f"mcpfort blocked '{tool_name}' on '{self.server_name}' ({reason})"},
                                },
                            )
                        continue
                    if id_key is not None:
                        with self._pending_lock:
                            if id_key in self._pending:
                                self._emit_to_host(out_stream, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "duplicate in-flight id"}})
                                continue
                            self._pending[id_key] = ("tools/call", tool_name, time.monotonic())
                elif method == "tools/list" and id_key is not None:
                    params = msg.get("params")
                    has_cursor = isinstance(params, dict) and bool(params.get("cursor"))
                    with self._pending_lock:
                        if id_key in self._pending:
                            self._emit_to_host(out_stream, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "duplicate in-flight id"}})
                            continue
                        if not has_cursor:
                            self._page_tools.clear()
                        self._pending[id_key] = ("tools/list", "*", time.monotonic())
                        self._inflight_lists.add(id_key)
                        self._list_idle.clear()

                proc.stdin.write(raw_line)
                proc.stdin.flush()
        except BrokenPipeError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            reader.join(timeout=3.0)
            try:
                proc.stdout.close()
            except OSError:
                pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
            err_reader.join(timeout=3.0)

        return int(proc.returncode or 0)
