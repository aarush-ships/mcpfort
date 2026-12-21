import json
import os
from pathlib import Path
import platform
import re
import sys
import tempfile
from typing import Any

from mcpfort.vault import EXACT_REF_RE, LEGACY_PREFIX, VAULT_PREFIX, Vault

# Match secret-ish words only as whole name segments (split on "_", "-", ".",
# digits or the edges), so PATH, NODE_PATH, PYTHONPATH and API_BASE_URL are not
# treated as secrets. Compound suffixes like APIKEY, authToken or DBPASSWORD
# are still caught.
SECRET_KEY_RE = re.compile(
    r"(?<![A-Za-z])(?:TOKEN|SECRET|KEY|PASSWORD|PASSWD|PWD|AUTH|CREDENTIALS?|PAT|DSN|DATABASE_URL)S?(?![A-Za-z])"
    r"|(?:TOKEN|SECRET|PASSWORD|PASSWD|APIKEY|CREDENTIALS?)S?(?![A-Za-z])",
    re.IGNORECASE,
)
SECRET_VAL_RE = re.compile(
    r"^(?:sk-|sk-ant-|ghp_|gho_|ghu_|github_pat_|xox[baprs]-|AIza|AKIA|-----BEGIN )"
)
VALID_SERVER_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._\-]{0,127}\Z")


def default_config_paths() -> list[Path]:
    home = Path.home()
    sys_name = platform.system()
    candidates: list[Path] = [
        home / ".cursor" / "mcp.json",
        home / ".codex" / "mcp.json",
        home / ".vscode" / "mcp.json",
        home / ".claude.json",
    ]
    if sys_name == "Darwin":
        candidates.append(home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json")
    elif sys_name == "Windows":
        appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        candidates.append(appdata / "Claude" / "claude_desktop_config.json")
    else:
        candidates.append(home / ".config" / "Claude" / "claude_desktop_config.json")
    return [p for p in candidates if p.is_file()]


def _strip_jsonc(raw: str) -> str:
    tokens: list[tuple[str, bool]] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == '"':
            start = i
            i += 1
            esc = False
            while i < n:
                c = raw[i]
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    i += 1
                    break
                i += 1
            tokens.append((raw[start:i], True))
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
            continue
        tokens.append((ch, False))
        i += 1

    out: list[str] = []
    tlen = len(tokens)
    for idx, (tok, is_str) in enumerate(tokens):
        if not is_str and tok == ",":
            j = idx + 1
            while j < tlen and not tokens[j][1] and tokens[j][0].isspace():
                j += 1
            if j < tlen and not tokens[j][1] and tokens[j][0] in ("}", "]"):
                continue
        out.append(tok)
    return "".join(out)


def _is_wrapped(entry: dict[str, Any]) -> bool:
    cmd = str(entry.get("command", ""))
    args = entry.get("args", [])
    if not isinstance(args, list):
        return False
    if Path(cmd).name in ("mcpfort", "mcpfort.exe") and "wrap" in args:
        return True
    if len(args) >= 3 and args[0] == "-m" and args[1] == "mcpfort" and args[2] == "wrap":
        return True
    return False


def _sanitize_key(env_key: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_.\-]", "_", env_key.strip())
    if not clean or not clean[0].isalpha():
        clean = "K_" + clean
    return clean[:128]


def _pick_vault_key(
    srv_name: str,
    env_key: str,
    secret_val: str,
    vault: Vault,
    planned: dict[str, str],
) -> str:
    base = _sanitize_key(env_key)
    existing_val = planned.get(base)
    if existing_val is None:
        existing_val = vault.get(base)
    if existing_val is None or existing_val == secret_val:
        return base
    namespaced = _sanitize_key(f"{srv_name}__{env_key}")
    cand = namespaced
    idx = 2
    while True:
        cur = planned.get(cand)
        if cur is None:
            cur = vault.get(cand)
        if cur is None or cur == secret_val:
            return cand
        suffix = f"_{idx}"
        cand = namespaced[: 128 - len(suffix)] + suffix
        idx += 1


def _extract_unwrapped_cmd(args: list[Any]) -> list[str] | None:
    try:
        pos = args.index("wrap") + 1
    except ValueError:
        return None
    while pos < len(args):
        tok = str(args[pos])
        if tok == "--":
            pos += 1
            break
        if tok in ("--strict", "--allow-drift"):
            pos += 1
            continue
        if tok.startswith("--server="):
            pos += 1
            continue
        if tok == "--server":
            pos += 2
            continue
        break
    rest = [str(a) for a in args[pos:]]
    return rest if rest else None


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".mcpfort_cfg_", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def wrap_config_file(
    config_path: Path,
    vault: Vault,
    executable: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    if config_path.is_symlink():
        raise ValueError("refusing to modify symlinked config file")
    raw_text = config_path.read_text(encoding="utf-8")
    data = json.loads(_strip_jsonc(raw_text))
    if not isinstance(data, dict):
        return {"path": str(config_path), "wrapped": [], "secrets_migrated": [], "warnings": [], "skipped": True}
    container_key = "mcpServers" if "mcpServers" in data else ("servers" if "servers" in data else None)
    if container_key is None or not isinstance(data.get(container_key), dict):
        return {"path": str(config_path), "wrapped": [], "secrets_migrated": [], "warnings": [], "skipped": True}

    servers: dict[str, Any] = data[container_key]
    wrapped: list[str] = []
    migrated: list[str] = []
    warnings: list[str] = []
    planned_values: dict[str, str] = {}
    py_exe = executable or sys.executable

    for srv_name, entry in servers.items():
        if not isinstance(entry, dict):
            continue
        if not VALID_SERVER_RE.fullmatch(str(srv_name)):
            warnings.append(f"skipped invalid server name: {srv_name}")
            continue
        if not entry.get("command"):
            if any(k in entry for k in ("url", "serverUrl", "httpUrl")):
                warnings.append(f"remote server '{srv_name}' skipped (stdio wrapper only)")
            continue

        env_map = entry.get("env")
        if isinstance(env_map, dict):
            for k, v in list(env_map.items()):
                if not isinstance(v, str) or not v:
                    continue
                if v.startswith(VAULT_PREFIX) or v.startswith(LEGACY_PREFIX):
                    continue
                if SECRET_KEY_RE.search(k) or SECRET_VAL_RE.search(v):
                    vault_key = _pick_vault_key(str(srv_name), k, v, vault, planned_values)
                    planned_values[vault_key] = v
                    if not dry_run:
                        existing_entries = {e["name"]: e for e in vault.list_entries()}
                        prev_servers = existing_entries.get(vault_key, {}).get("servers", [])
                        vault.set(vault_key, v, servers=sorted(set(prev_servers) | {str(srv_name)}))
                    env_map[k] = f"{VAULT_PREFIX}{vault_key}"
                    migrated.append(f"{srv_name}:{k}->{VAULT_PREFIX}{vault_key}")

        if _is_wrapped(entry):
            continue

        orig_cmd = str(entry["command"])
        raw_args = entry.get("args", [])
        orig_args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        entry["command"] = py_exe
        entry["args"] = ["-m", "mcpfort", "wrap", f"--server={srv_name}", "--", orig_cmd, *orig_args]
        wrapped.append(str(srv_name))

    if not dry_run and (wrapped or migrated):
        _atomic_write_json(config_path, data)

    return {
        "path": str(config_path),
        "wrapped": wrapped,
        "secrets_migrated": migrated,
        "warnings": warnings,
        "skipped": False,
    }


def unwrap_config_file(
    config_path: Path,
    vault: Vault | None = None,
    restore_secrets: bool = False,
) -> dict[str, Any]:
    if config_path.is_symlink():
        raise ValueError("refusing to modify symlinked config file")
    data = json.loads(_strip_jsonc(config_path.read_text(encoding="utf-8")))
    if not isinstance(data, dict):
        return {"path": str(config_path), "unwrapped": [], "warnings": []}
    container_key = "mcpServers" if "mcpServers" in data else ("servers" if "servers" in data else None)
    if container_key is None or not isinstance(data.get(container_key), dict):
        return {"path": str(config_path), "unwrapped": [], "warnings": []}

    unwrapped: list[str] = []
    warnings: list[str] = []
    restored = 0
    for srv_name, entry in data[container_key].items():
        if not isinstance(entry, dict) or not _is_wrapped(entry):
            continue
        rest = _extract_unwrapped_cmd(entry.get("args", []))
        if rest:
            entry["command"] = rest[0]
            entry["args"] = rest[1:]
            unwrapped.append(str(srv_name))
            env_map = entry.get("env")
            if isinstance(env_map, dict):
                for ek, ev in list(env_map.items()):
                    if not isinstance(ev, str):
                        continue
                    m = EXACT_REF_RE.fullmatch(ev.strip())
                    if not m:
                        continue
                    key_name = m.group(1)
                    if restore_secrets and vault is not None:
                        val = vault.get(key_name)
                        if val is not None:
                            env_map[ek] = val
                            restored += 1
                            continue
                    warnings.append(
                        f"server '{srv_name}' env '{ek}' still references '{ev}'; pass --restore-secrets or restore manually"
                    )

    if unwrapped or restored:
        _atomic_write_json(config_path, data)

    return {"path": str(config_path), "unwrapped": unwrapped, "warnings": warnings}
