from contextlib import closing
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any

from mcpfort import home_dir, utc_now
from mcpfort.schema import format_diff_summary


def _safe_json(raw: Any, default: dict[str, Any]) -> dict[str, Any]:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else default
    except (TypeError, json.JSONDecodeError):
        return default


class Store:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or (home_dir() / "mcpfort.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_db(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS pins (
                    server TEXT PRIMARY KEY,
                    transport TEXT NOT NULL DEFAULT 'stdio',
                    bundle_hash TEXT NOT NULL,
                    manifest_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pinned',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server TEXT NOT NULL,
                    pinned_hash TEXT NOT NULL,
                    incoming_hash TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    diff_json TEXT NOT NULL,
                    incoming_manifest_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    server TEXT NOT NULL,
                    method TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    detail TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(id DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_server ON alerts(server, status);
                """
            )

    def get_pin(self, server: str) -> dict[str, Any] | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM pins WHERE server = ?", (server,)).fetchone()
            if not row:
                return None
            return {
                "server": row["server"],
                "transport": row["transport"],
                "bundle_hash": row["bundle_hash"],
                "manifest": _safe_json(row["manifest_json"], {"tools": {}, "tool_hashes": {}, "bundle_hash": ""}),
                "status": row["status"],
                "updated_at": row["updated_at"],
            }

    def list_pins(self, include_manifest: bool = False) -> list[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM pins ORDER BY server ASC").fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                manifest = _safe_json(row["manifest_json"], {"tools": {}})
                tools = manifest.get("tools")
                tool_count = len(tools) if isinstance(tools, (dict, list)) else 0
                item: dict[str, Any] = {
                    "server": row["server"],
                    "transport": row["transport"],
                    "bundle_hash": row["bundle_hash"],
                    "tool_count": tool_count,
                    "status": row["status"],
                    "updated_at": row["updated_at"],
                }
                if include_manifest:
                    item["manifest"] = manifest
                out.append(item)
            return out

    def upsert_pin(
        self,
        server: str,
        manifest: dict[str, Any],
        transport: str = "stdio",
        status: str = "pinned",
    ) -> None:
        bhash = manifest.get("bundle_hash")
        if not isinstance(bhash, str) or not bhash.strip():
            raise ValueError("manifest missing valid bundle_hash")
        now = utc_now()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO pins (server, transport, bundle_hash, manifest_json, status, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(server) DO UPDATE SET
                        transport = excluded.transport,
                        bundle_hash = excluded.bundle_hash,
                        manifest_json = excluded.manifest_json,
                        status = excluded.status,
                        updated_at = excluded.updated_at
                    """,
                    (server, transport, bhash, json.dumps(manifest, sort_keys=True), status, now),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def record_alert(self, server: str, diff: dict[str, Any], incoming_manifest: dict[str, Any]) -> int:
        now = utc_now()
        summary = format_diff_summary(diff)
        pinned_hash = str(diff.get("pinned_hash") or "")
        incoming_hash = str(diff.get("current_hash") or "")
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("UPDATE alerts SET status = 'superseded' WHERE server = ? AND status = 'pending'", (server,))
                cur = conn.execute(
                    """
                    INSERT INTO alerts (
                        server, pinned_hash, incoming_hash, summary,
                        diff_json, incoming_manifest_json, status, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
                    """,
                    (
                        server,
                        pinned_hash,
                        incoming_hash,
                        summary,
                        json.dumps(diff, sort_keys=True),
                        json.dumps(incoming_manifest, sort_keys=True),
                        now,
                    ),
                )
                conn.execute("UPDATE pins SET status = 'drift_blocked', updated_at = ? WHERE server = ?", (now, server))
                conn.execute("COMMIT")
                return int(cur.lastrowid)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_alerts(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            if status:
                rows = conn.execute("SELECT * FROM alerts WHERE status = ? ORDER BY id DESC LIMIT ?", (status, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [
                {
                    "id": row["id"],
                    "server": row["server"],
                    "pinned_hash": row["pinned_hash"],
                    "incoming_hash": row["incoming_hash"],
                    "summary": row["summary"],
                    "diff": _safe_json(row["diff_json"], {"changed": True, "diffs": []}),
                    "status": row["status"],
                    "created_at": row["created_at"],
                }
                for row in rows
            ]

    def approve_server(self, server: str) -> dict[str, Any] | None:
        now = utc_now()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM alerts WHERE server = ? AND status = 'pending' ORDER BY id DESC LIMIT 1",
                    (server,),
                ).fetchone()
                target_status = "pending"
                if not row:
                    row = conn.execute(
                        "SELECT * FROM alerts WHERE server = ? AND status = 'quarantined' ORDER BY id DESC LIMIT 1",
                        (server,),
                    ).fetchone()
                    target_status = "quarantined"
                if not row:
                    pin_row = conn.execute(
                        "SELECT * FROM pins WHERE server = ? AND status = 'quarantined'",
                        (server,),
                    ).fetchone()
                    if not pin_row:
                        conn.execute("ROLLBACK")
                        return None
                    conn.execute("UPDATE pins SET status = 'pinned', updated_at = ? WHERE server = ?", (now, server))
                    conn.execute("COMMIT")
                    return {"server": server, "bundle_hash": pin_row["bundle_hash"], "status": "pinned"}

                manifest = _safe_json(row["incoming_manifest_json"], {})
                raw_bhash = manifest.get("bundle_hash")
                if not isinstance(raw_bhash, str) or not raw_bhash.strip():
                    conn.execute("ROLLBACK")
                    return None
                bhash = raw_bhash.strip()
                cur = conn.execute(
                    "UPDATE alerts SET status = 'approved' WHERE id = ? AND status = ?",
                    (row["id"], target_status),
                )
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK")
                    return None
                conn.execute(
                    "UPDATE alerts SET status = 'superseded' WHERE server = ? AND status = 'pending' AND id != ?",
                    (server, row["id"]),
                )
                conn.execute(
                    """
                    INSERT INTO pins (server, transport, bundle_hash, manifest_json, status, updated_at)
                    VALUES (?, 'stdio', ?, ?, 'pinned', ?)
                    ON CONFLICT(server) DO UPDATE SET
                        bundle_hash = excluded.bundle_hash,
                        manifest_json = excluded.manifest_json,
                        status = 'pinned',
                        updated_at = excluded.updated_at
                    """,
                    (server, bhash, json.dumps(manifest, sort_keys=True), now),
                )
                conn.execute("COMMIT")
                return {"server": server, "bundle_hash": bhash, "status": "pinned"}
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def reject_server(self, server: str) -> bool:
        now = utc_now()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "UPDATE alerts SET status = 'quarantined' WHERE server = ? AND status = 'pending'",
                    (server,),
                )
                if cur.rowcount > 0:
                    conn.execute("UPDATE pins SET status = 'quarantined', updated_at = ? WHERE server = ?", (now, server))
                conn.execute("COMMIT")
                return cur.rowcount > 0
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def log_audit(
        self,
        server: str,
        method: str,
        tool: str,
        decision: str,
        duration_ms: int = 0,
        detail: str = "",
    ) -> None:
        dur = int(duration_ms or 0)
        det = str(detail or "")[:500]
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO audit_log (ts, server, method, tool, decision, duration_ms, detail)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (utc_now(), str(server), str(method), str(tool), str(decision), dur, det),
                )
                if cur.lastrowid and cur.lastrowid % 100 == 0:
                    conn.execute(
                        "DELETE FROM audit_log WHERE id <= (SELECT id FROM audit_log ORDER BY id DESC LIMIT 1 OFFSET 5000)"
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_audit(self, limit: int = 100, server: str | None = None) -> list[dict[str, Any]]:
        safe_limit = max(1, int(limit))
        with self._lock, closing(self._connect()) as conn:
            if server:
                rows = conn.execute("SELECT * FROM audit_log WHERE server = ? ORDER BY id DESC LIMIT ?", (server, safe_limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (safe_limit,)).fetchall()
            return [dict(row) for row in rows]
