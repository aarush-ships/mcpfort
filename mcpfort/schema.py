import difflib
import hashlib
import json
import math
import re
from typing import Any
import unicodedata

TOOL_FIELDS = ("name", "description", "inputSchema", "outputSchema", "annotations")
TOOL_NAME_RE = re.compile(r"\A[A-Za-z0-9_.\-]{1,128}\Z")


def _clean_text(val: str) -> str:
    norm = unicodedata.normalize("NFC", val)
    for ch in norm:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            raise ValueError("invisible unicode tag character rejected")
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Cs") or (cat == "Cc" and ch not in ("\n", "\r", "\t")):
            raise ValueError("disallowed control or bidi character rejected")
    return norm


def canonicalize(obj: Any) -> Any:
    if isinstance(obj, dict):
        keys = list(obj.keys())
        for k in keys:
            if not isinstance(k, str):
                raise ValueError("non-string dict key rejected")
        out: dict[str, Any] = {}
        for k in sorted(keys):
            clean_k = _clean_text(k)
            if clean_k in out:
                raise ValueError(f"duplicate normalized dict key rejected: {clean_k!r}")
            out[clean_k] = canonicalize(obj[k])
        return out
    if isinstance(obj, (list, tuple)):
        return [canonicalize(v) for v in obj]
    if isinstance(obj, str):
        return _clean_text(obj)
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError("non-finite float rejected")
        if obj == 0.0:
            return 0
    return obj


def extract_tool(tool: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(tool, dict):
        raise ValueError("tool entry must be an object")
    keys = list(tool.keys())
    for k in keys:
        if not isinstance(k, str):
            raise ValueError("non-string tool key rejected")
    raw_name = tool.get("name")
    if not isinstance(raw_name, str) or not TOOL_NAME_RE.fullmatch(raw_name):
        raise ValueError(f"invalid tool name: {raw_name!r}")
    out: dict[str, Any] = {}
    seen_raw: set[str] = set()
    for key in TOOL_FIELDS:
        if key in tool:
            clean_k = _clean_text(key)
            if clean_k in out:
                raise ValueError(f"duplicate normalized tool key rejected: {clean_k!r}")
            out[clean_k] = canonicalize(tool[key])
            seen_raw.add(key)
    for key in sorted(keys):
        if key in seen_raw:
            continue
        clean_k = _clean_text(key)
        if clean_k in out:
            raise ValueError(f"duplicate normalized tool key rejected: {clean_k!r}")
        out[clean_k] = canonicalize(tool[key])
    return out


def canonical_json(obj: Any) -> str:
    return json.dumps(
        canonicalize(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def pretty_json(obj: Any) -> str:
    return json.dumps(
        canonicalize(obj),
        sort_keys=True,
        indent=2,
        ensure_ascii=True,
        allow_nan=False,
    )


def hash_manifest(tools: list[dict[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    tool_hashes: dict[str, str] = {}
    tools_map: dict[str, dict[str, Any]] = {}
    for item in tools:
        normalized = extract_tool(item)
        name = normalized["name"]
        if name in seen:
            raise ValueError(f"duplicate tool name rejected: {name}")
        seen.add(name)
        tools_map[name] = normalized
        tool_hashes[name] = hashlib.sha256(canonical_json(normalized).encode("utf-8")).hexdigest()
    ordered_hashes = {k: tool_hashes[k] for k in sorted(tool_hashes)}
    bundle_hash = hashlib.sha256(canonical_json(ordered_hashes).encode("utf-8")).hexdigest()
    return {
        "bundle_hash": bundle_hash,
        "tool_hashes": ordered_hashes,
        "tools": {k: tools_map[k] for k in sorted(tools_map)},
    }


def _side_by_side(old_lines: list[str], new_lines: list[str]) -> list[dict[str, Any]]:
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
    rows: list[dict[str, Any]] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        span = max(i2 - i1, j2 - j1)
        for off in range(span):
            has_l = i1 + off < i2
            has_r = j1 + off < j2
            rows.append(
                {
                    "tag": tag,
                    "left_no": i1 + off + 1 if has_l else None,
                    "left": old_lines[i1 + off] if has_l else "",
                    "right_no": j1 + off + 1 if has_r else None,
                    "right": new_lines[j1 + off] if has_r else "",
                }
            )
    return rows


def _changed_fields(old_tool: dict[str, Any], new_tool: dict[str, Any]) -> list[str]:
    return [
        key
        for key in sorted(set(old_tool) | set(new_tool))
        if (key in old_tool) != (key in new_tool)
        or canonical_json(old_tool.get(key)) != canonical_json(new_tool.get(key))
    ]


def diff_manifests(pinned: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    old_tools = pinned.get("tools") if isinstance(pinned.get("tools"), dict) else {}
    new_tools = current.get("tools") if isinstance(current.get("tools"), dict) else {}
    old_hashes = pinned.get("tool_hashes") if isinstance(pinned.get("tool_hashes"), dict) else {}
    new_hashes = current.get("tool_hashes") if isinstance(current.get("tool_hashes"), dict) else {}

    old_names = set(old_tools)
    new_names = set(new_tools)
    added = sorted(new_names - old_names)
    removed = sorted(old_names - new_names)
    modified: list[str] = []
    for n in sorted(old_names & new_names):
        oh = old_hashes.get(n)
        nh = new_hashes.get(n)
        if oh is not None and nh is not None:
            if oh != nh:
                modified.append(n)
        elif canonical_json(old_tools[n]) != canonical_json(new_tools[n]):
            modified.append(n)

    entries = (
        [(n, "modified", old_tools[n], new_tools[n]) for n in modified]
        + [(n, "added", None, new_tools[n]) for n in added]
        + [(n, "removed", old_tools[n], None) for n in removed]
    )

    diffs: list[dict[str, Any]] = []
    for name, kind, old_t, new_t in entries:
        old_lines = pretty_json(old_t).splitlines() if old_t is not None else []
        new_lines = pretty_json(new_t).splitlines() if new_t is not None else []
        from_file = f"pinned/{name}.json" if old_t is not None else "/dev/null"
        to_file = f"current/{name}.json" if new_t is not None else "/dev/null"
        unified = "\n".join(difflib.unified_diff(old_lines, new_lines, fromfile=from_file, tofile=to_file, lineterm=""))
        fields = (
            _changed_fields(old_t, new_t)
            if isinstance(old_t, dict) and isinstance(new_t, dict)
            else sorted((new_t or old_t or {}).keys())
        )
        diffs.append(
            {
                "tool": name,
                "kind": kind,
                "old_hash": old_hashes.get(name),
                "new_hash": new_hashes.get(name),
                "changed_fields": fields,
                "unified": unified,
                "side_by_side": _side_by_side(old_lines, new_lines),
            }
        )

    old_bhash = str(pinned.get("bundle_hash") or "")
    new_bhash = str(current.get("bundle_hash") or "")
    changed = bool(added or removed or modified) or (old_bhash != new_bhash)
    return {
        "changed": changed,
        "pinned_hash": old_bhash,
        "current_hash": new_bhash,
        "added": added,
        "removed": removed,
        "modified": modified,
        "diffs": diffs,
    }


def format_diff_summary(diff: dict[str, Any]) -> str:
    if not diff.get("changed"):
        return "no schema changes"
    parts: list[str] = []
    for label in ("modified", "added", "removed"):
        items = diff.get(label)
        if isinstance(items, (list, tuple)) and items:
            parts.append(f"{label}: " + ", ".join(str(x) for x in items))
    return "; ".join(parts) if parts else "bundle hash mismatch"
