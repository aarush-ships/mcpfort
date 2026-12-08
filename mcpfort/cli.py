import argparse
import getpass
import json
from pathlib import Path
import sys

from mcpfort.config_wrap import VALID_SERVER_RE, default_config_paths, unwrap_config_file, wrap_config_file
from mcpfort.proxy import StdioProxy
from mcpfort.server import render_audit_markdown, run_server, seed_demo_rugpull
from mcpfort.store import Store
from mcpfort.vault import Vault


def _positive_int(raw: str) -> int:
    val = int(raw)
    if val < 1:
        raise argparse.ArgumentTypeError("value must be >= 1")
    return val


def _valid_port(raw: str) -> int:
    val = int(raw)
    if not (0 <= val <= 65535):
        raise argparse.ArgumentTypeError("port must be between 0 and 65535")
    return val


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mcpfort")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--config", type=Path)
    p_init.add_argument("--dry-run", action="store_true")

    p_unwrap = sub.add_parser("unwrap")
    p_unwrap.add_argument("--config", type=Path, required=True)
    p_unwrap.add_argument("--restore-secrets", action="store_true")

    p_wrap = sub.add_parser("wrap")
    p_wrap.add_argument("--server", required=True)
    p_wrap.add_argument("--strict", action="store_true")
    p_wrap.add_argument("--allow-drift", action="store_true")
    p_wrap.add_argument("target", nargs=argparse.REMAINDER)

    sub.add_parser("status")

    p_app = sub.add_parser("approve")
    p_app.add_argument("server")

    p_rej = sub.add_parser("reject")
    p_rej.add_argument("server")

    p_sec = sub.add_parser("secret")
    sec_sub = p_sec.add_subparsers(dest="sec_cmd", required=True)
    s_set = sec_sub.add_parser("set")
    s_set.add_argument("name")
    s_set.add_argument("--server", action="append", default=None)
    s_set.add_argument("--stdin", action="store_true")
    s_scope = sec_sub.add_parser("scope")
    s_scope.add_argument("name")
    s_scope.add_argument("--server", action="append", default=[])
    sec_sub.add_parser("list")
    s_rm = sec_sub.add_parser("rm")
    s_rm.add_argument("name")

    p_aud = sub.add_parser("audit")
    p_aud.add_argument("--limit", type=_positive_int, default=30)
    p_aud.add_argument("--server")
    p_aud.add_argument("--format", choices=["json", "md"], default="json")
    p_aud.add_argument("--out", type=Path)

    p_ui = sub.add_parser("ui")
    p_ui.add_argument("--port", type=_valid_port, default=4711)

    sub.add_parser("demo")
    return p


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wrap_target: list[str] | None = None
    if raw_argv and raw_argv[0] == "wrap" and "--" in raw_argv:
        sep = raw_argv.index("--")
        wrap_target = raw_argv[sep + 1 :]
        raw_argv = raw_argv[:sep]

    args = _build_parser().parse_args(raw_argv)
    store = Store()
    vault = Vault()

    if args.cmd == "init":
        paths = [args.config] if args.config else default_config_paths()
        if not paths:
            print("no MCP config files found; pass --config <path>", file=sys.stderr)
            return 1
        try:
            results = [wrap_config_file(p, vault, dry_run=args.dry_run) for p in paths]
        except (OSError, ValueError, json.JSONDecodeError) as err:
            print(f"mcpfort: {err}", file=sys.stderr)
            return 1
        print(json.dumps(results, indent=2))
        return 0

    if args.cmd == "unwrap":
        try:
            res = unwrap_config_file(args.config, vault=vault, restore_secrets=args.restore_secrets)
        except (OSError, ValueError, json.JSONDecodeError) as err:
            print(f"mcpfort: {err}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "wrap":
        if not VALID_SERVER_RE.fullmatch(args.server):
            print(f"mcpfort: invalid server name: {args.server!r}", file=sys.stderr)
            return 2
        if wrap_target is not None:
            target = wrap_target
        else:
            target = list(args.target)
            if target and target[0] == "--":
                target = target[1:]
        if not target:
            print("missing wrapped command after --", file=sys.stderr)
            return 2
        return StdioProxy(args.server, target, store=store, vault=vault, strict=args.strict, allow_drift=args.allow_drift).run()

    if args.cmd == "status":
        print(
            json.dumps(
                {
                    "vault_backend": vault.backend_name,
                    "pins": store.list_pins(),
                    "pending_alerts": store.list_alerts(status="pending"),
                    "secrets": vault.list_entries(),
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "approve":
        res = store.approve_server(args.server)
        if not res:
            print(f"no pending or quarantined drift alert for {args.server}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "reject":
        quarantined = store.reject_server(args.server)
        print(json.dumps({"server": args.server, "quarantined": quarantined}, indent=2))
        return 0 if quarantined else 1

    if args.cmd == "secret":
        try:
            if args.sec_cmd == "set":
                val = sys.stdin.read().rstrip("\r\n") if args.stdin else getpass.getpass(f"Value for {args.name}: ")
                print(json.dumps(vault.set(args.name, val, servers=args.server), indent=2))
                return 0
            if args.sec_cmd == "scope":
                print(json.dumps(vault.set_scope(args.name, args.server), indent=2))
                return 0
            if args.sec_cmd == "list":
                print(json.dumps(vault.list_entries(), indent=2))
                return 0
            if args.sec_cmd == "rm":
                return 0 if vault.delete(args.name) else 1
        except (ValueError, KeyError, EOFError) as err:
            msg = err.args[0] if isinstance(err, KeyError) and err.args else str(err)
            print(f"mcpfort: {msg}", file=sys.stderr)
            return 1

    if args.cmd == "audit":
        rows = store.list_audit(limit=args.limit, server=args.server)
        output = (
            render_audit_markdown(rows, store.list_pins())
            if args.format == "md"
            else json.dumps(rows, indent=2) + "\n"
        )
        if args.out:
            args.out.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        return 0

    if args.cmd == "demo":
        sim = seed_demo_rugpull(store)
        print(json.dumps({"alert_id": sim["alert_id"], "server": sim["server"]}, indent=2))
        return 0

    if args.cmd == "ui":
        try:
            srv, _ = run_server(host="127.0.0.1", port=args.port, store=store, vault=vault)
        except OSError as err:
            print(f"mcpfort: failed to bind ui server: {err}", file=sys.stderr)
            return 1
        print(f"mcpfort ui listening on http://127.0.0.1:{srv.server_port}", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    return 1
