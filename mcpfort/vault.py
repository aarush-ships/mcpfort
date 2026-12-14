import base64
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import tempfile
import threading

from mcpfort import home_dir, utc_now

SERVICE_NAME = "mcpfort"
INDEX_KEY = "__mcpfort_index__"
VAULT_PREFIX = "vault://"
LEGACY_PREFIX = "mcpfort://keychain/"
MACOS_ENV_PREFIX = "b64:"
KEY_NAME_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_.\-]{0,127}\Z")
EXACT_REF_RE = re.compile(r"\A(?:vault://|mcpfort://keychain/)([A-Za-z][A-Za-z0-9_.\-]{0,127})\Z")
PBKDF2_ITERS = 200_000


def validate_key_name(name: str) -> str:
    clean = name.strip()
    if clean == INDEX_KEY or not KEY_NAME_RE.fullmatch(clean):
        raise ValueError("invalid secret key name")
    return clean


def mask_secret(value: str) -> str:
    if len(value) < 20:
        return "••••••••"
    return f"••••{value[-4:]}"


def _atomic_write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    fd, tmp_name = tempfile.mkstemp(prefix=".mcpfort_", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        if os.name == "posix":
            os.chmod(path, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _derive_keys(master: bytes, salt: bytes) -> tuple[bytes, bytes]:
    prk = hashlib.pbkdf2_hmac("sha256", master, salt, PBKDF2_ITERS, dklen=32)
    enc_key = hmac.new(prk, b"mcpfort-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(prk, b"mcpfort-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _ctr_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    total = len(data)
    if total == 0:
        return b""
    blocks = b"".join(
        hmac.new(enc_key, nonce + c.to_bytes(8, "big"), hashlib.sha256).digest()
        for c in range((total + 31) // 32)
    )[:total]
    return (int.from_bytes(data, "big") ^ int.from_bytes(blocks, "big")).to_bytes(total, "big")


def encrypt_blob(plaintext: bytes, master: bytes) -> bytes:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(master, salt)
    ct = _ctr_xor(enc_key, nonce, plaintext)
    tag = hmac.new(mac_key, b"mcpfort-v1" + salt + nonce + ct, hashlib.sha256).digest()
    env = {
        "v": 1,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }
    return json.dumps(env, separators=(",", ":")).encode("utf-8")


def decrypt_blob(raw: bytes, master: bytes) -> bytes:
    try:
        env = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ValueError("corrupt vault format") from err
    if not isinstance(env, dict):
        raise ValueError("corrupt vault format")
    if env.get("v") != 1:
        raise ValueError("unsupported vault format version")
    for field in ("salt", "nonce", "tag", "ct"):
        if not isinstance(env.get(field), str):
            raise ValueError("corrupt vault format")
    try:
        salt = base64.b64decode(env["salt"], validate=True)
        nonce = base64.b64decode(env["nonce"], validate=True)
        tag = base64.b64decode(env["tag"], validate=True)
        ct = base64.b64decode(env["ct"], validate=True)
    except ValueError as err:
        raise ValueError("corrupt vault format") from err
    enc_key, mac_key = _derive_keys(master, salt)
    expected = hmac.new(mac_key, b"mcpfort-v1" + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("vault authentication failed")
    return _ctr_xor(enc_key, nonce, ct)


class _IndexedBackend:
    name = "indexed"

    def _read_raw(self, account: str) -> str | None:
        raise NotImplementedError

    def _write_raw(self, account: str, value: str) -> None:
        raise NotImplementedError

    def _delete_raw(self, account: str) -> bool:
        raise NotImplementedError

    def _index(self) -> set[str]:
        raw = self._read_raw(INDEX_KEY)
        if not raw:
            return set()
        try:
            parsed = json.loads(raw)
            return {str(x) for x in parsed} if isinstance(parsed, list) else set()
        except json.JSONDecodeError:
            return set()

    def get(self, key: str) -> str | None:
        return self._read_raw(key)

    def set(self, key: str, value: str) -> None:
        self._write_raw(key, value)
        keys = self._index()
        keys.add(key)
        self._write_raw(INDEX_KEY, json.dumps(sorted(keys)))

    def delete(self, key: str) -> bool:
        ok = self._delete_raw(key)
        keys = self._index()
        if key in keys:
            keys.discard(key)
            self._write_raw(INDEX_KEY, json.dumps(sorted(keys)))
        return ok

    def list_keys(self) -> list[str]:
        return sorted(self._index())


_KEYFILE_WARNED = False


def _warn_keyfile_once(key_path: Path) -> None:
    """Tell the user, once per process, that the file fallback is weak.

    Without MCPFORT_MASTER_KEY the master key lives in a file beside the
    ciphertext. That keeps secrets out of config files and casual view, but
    anyone who can read the MCP Fort directory can decrypt the vault.
    """
    global _KEYFILE_WARNED
    if _KEYFILE_WARNED:
        return
    _KEYFILE_WARNED = True
    import sys
    print(
        f"mcpfort warning: no OS keychain found; using the file vault with its key at {key_path}. "
        "Anyone who can read that directory can decrypt your secrets. "
        "Set MCPFORT_MASTER_KEY from a password manager for real at-rest protection.",
        file=sys.stderr,
    )


class EncryptedFileVault:
    name = "file"

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or home_dir()
        self.vault_path = self.root / "vault.enc"
        self.key_path = self.root / ".vault.key"
        self._cache_sig: tuple[int, int, int, int, bytes] | None = None
        self._cache_entries: dict[str, str] | None = None

    def _master_key(self) -> bytes:
        from_env = os.environ.get("MCPFORT_MASTER_KEY")
        if from_env:
            return from_env.encode("utf-8")
        _warn_keyfile_once(self.key_path)
        if self.key_path.exists():
            return self.key_path.read_bytes().strip()
        key = base64.urlsafe_b64encode(secrets.token_bytes(32))
        _atomic_write_private(self.key_path, key)
        return key

    @property
    def protects_at_rest(self) -> bool:
        """True only when the master key is not stored next to the vault."""
        return bool(os.environ.get("MCPFORT_MASTER_KEY"))

    def load_all(self) -> dict[str, str]:
        if not self.vault_path.exists():
            self._cache_sig = None
            self._cache_entries = {}
            return {}
        master = self._master_key()
        key_digest = hashlib.sha256(master).digest()
        st = self.vault_path.stat()
        sig = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size, key_digest)
        if self._cache_sig == sig and self._cache_entries is not None:
            return dict(self._cache_entries)
        data = decrypt_blob(self.vault_path.read_bytes(), master)
        parsed = json.loads(data.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("corrupt vault payload")
        entries = {str(k): str(v) for k, v in parsed.items()}
        self._cache_sig = sig
        self._cache_entries = entries
        return dict(entries)

    def _save_all(self, entries: dict[str, str]) -> None:
        master = self._master_key()
        payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
        _atomic_write_private(self.vault_path, encrypt_blob(payload, master))
        st = self.vault_path.stat()
        key_digest = hashlib.sha256(master).digest()
        self._cache_sig = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size, key_digest)
        self._cache_entries = dict(entries)

    def get(self, key: str) -> str | None:
        return self.load_all().get(key)

    def set(self, key: str, value: str) -> None:
        entries = self.load_all()
        entries[key] = value
        self._save_all(entries)

    def delete(self, key: str) -> bool:
        entries = self.load_all()
        if key not in entries:
            return False
        del entries[key]
        self._save_all(entries)
        return True

    def list_keys(self) -> list[str]:
        return sorted(self.load_all().keys())


class WindowsDpapiVault:
    name = "windows-dpapi"

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or home_dir()
        self.vault_path = self.root / "vault.dpapi"

    @staticmethod
    def available() -> bool:
        return platform.system() == "Windows" and hasattr(ctypes, "windll")

    def _crypt(self, data: bytes, protect: bool) -> bytes:
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

        buf = ctypes.create_string_buffer(data, len(data))
        in_blob = DATA_BLOB(len(data), buf)
        out_blob = DATA_BLOB()
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
        ok = fn(ctypes.byref(in_blob), None, None, None, None, 0x1, ctypes.byref(out_blob))
        if not ok:
            raise RuntimeError("windows dpapi operation failed")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)

    def load_all(self) -> dict[str, str]:
        if not self.vault_path.exists():
            return {}
        plain = self._crypt(self.vault_path.read_bytes(), protect=False)
        parsed = json.loads(plain.decode("utf-8"))
        return {str(k): str(v) for k, v in parsed.items()}

    def _save_all(self, entries: dict[str, str]) -> None:
        payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
        _atomic_write_private(self.vault_path, self._crypt(payload, protect=True))

    def get(self, key: str) -> str | None:
        return self.load_all().get(key)

    def set(self, key: str, value: str) -> None:
        entries = self.load_all()
        entries[key] = value
        self._save_all(entries)

    def delete(self, key: str) -> bool:
        entries = self.load_all()
        if key not in entries:
            return False
        del entries[key]
        self._save_all(entries)
        return True

    def list_keys(self) -> list[str]:
        return sorted(self.load_all().keys())


class MacOSKeychainVault(_IndexedBackend):
    name = "macos-keychain"

    @staticmethod
    def available() -> bool:
        if platform.system() != "Darwin" or not shutil.which("security"):
            return False
        res = subprocess.run(["security", "default-keychain"], capture_output=True, text=True, timeout=5)
        return res.returncode == 0

    def _read_raw(self, account: str) -> str | None:
        res = subprocess.run(
            ["security", "find-generic-password", "-s", SERVICE_NAME, "-a", account, "-w"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode != 0:
            return None
        out = res.stdout.rstrip("\r\n")
        if out.startswith(MACOS_ENV_PREFIX):
            try:
                return base64.b64decode(out[len(MACOS_ENV_PREFIX) :].encode("ascii")).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                return out
        return out

    def _write_raw(self, account: str, value: str) -> None:
        if "\n" in account or "\r" in account:
            raise ValueError("invalid keychain account name")
        wrapped = MACOS_ENV_PREFIX + base64.b64encode(value.encode("utf-8")).decode("ascii")
        hex_val = wrapped.encode("ascii").hex()
        cmd = f'add-generic-password -U -s "{SERVICE_NAME}" -a "{account}" -X {hex_val}\n'
        res = subprocess.run(["security", "-i"], input=cmd, capture_output=True, text=True, timeout=10)
        if res.returncode != 0:
            raise RuntimeError("keychain write failed")

    def _delete_raw(self, account: str) -> bool:
        res = subprocess.run(
            ["security", "delete-generic-password", "-s", SERVICE_NAME, "-a", account],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return res.returncode == 0


class LinuxSecretToolVault(_IndexedBackend):
    name = "linux-secret-tool"

    @staticmethod
    def available() -> bool:
        if platform.system() != "Linux" or not shutil.which("secret-tool"):
            return False
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
            return False
        try:
            res = subprocess.run(
                ["secret-tool", "lookup", "service", SERVICE_NAME, "account", INDEX_KEY],
                capture_output=True,
                text=True,
                timeout=3,
            )
            return res.returncode in (0, 1)
        except (OSError, subprocess.SubprocessError):
            return False

    def _read_raw(self, account: str) -> str | None:
        res = subprocess.run(
            ["secret-tool", "lookup", "service", SERVICE_NAME, "account", account],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return None if res.returncode != 0 else res.stdout.rstrip("\r\n")

    def _write_raw(self, account: str, value: str) -> None:
        res = subprocess.run(
            ["secret-tool", "store", f"--label=mcpfort:{account}", "service", SERVICE_NAME, "account", account],
            input=value,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode != 0:
            raise RuntimeError("secret-tool store failed")

    def _delete_raw(self, account: str) -> bool:
        res = subprocess.run(
            ["secret-tool", "clear", "service", SERVICE_NAME, "account", account],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return res.returncode == 0


class Vault:
    def __init__(self, root: Path | None = None, backend: str | None = None) -> None:
        self.root = root or home_dir()
        self.meta_path = self.root / "vault.meta.json"
        self._lock = threading.RLock()
        forced = (backend or os.environ.get("MCPFORT_VAULT_BACKEND", "")).strip().lower()
        if forced == "file":
            self.backend = EncryptedFileVault(self.root)
        elif forced in ("windows", "dpapi"):
            self.backend = WindowsDpapiVault(self.root)
        elif forced == "macos":
            self.backend = MacOSKeychainVault()
        elif forced == "linux":
            self.backend = LinuxSecretToolVault()
        else:
            self.backend = self._detect_backend()

    def _detect_backend(self) -> object:
        if MacOSKeychainVault.available():
            return MacOSKeychainVault()
        if WindowsDpapiVault.available():
            return WindowsDpapiVault(self.root)
        if LinuxSecretToolVault.available():
            return LinuxSecretToolVault()
        return EncryptedFileVault(self.root)

    @property
    def backend_name(self) -> str:
        return self.backend.name

    def _load_meta(self) -> dict[str, dict]:
        if not self.meta_path.exists():
            return {}
        try:
            raw = json.loads(self.meta_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_meta(self, meta: dict[str, dict]) -> None:
        payload = json.dumps(meta, sort_keys=True, indent=2).encode("utf-8")
        _atomic_write_private(self.meta_path, payload)

    def get(self, key: str) -> str | None:
        with self._lock:
            return self.backend.get(validate_key_name(key))

    def set(self, key: str, value: str, servers: list[str] | None = None) -> dict:
        clean = validate_key_name(key)
        if not value:
            raise ValueError("secret value required")
        with self._lock:
            self.backend.set(clean, value)
            meta = self._load_meta()
            existing = meta.get(clean, {})
            scoped = sorted({s.strip() for s in (servers if servers is not None else existing.get("servers", [])) if s.strip()})
            entry = {
                "name": clean,
                "masked": mask_secret(value),
                "servers": scoped,
                "updated_at": utc_now(),
            }
            meta[clean] = entry
            self._save_meta(meta)
            return entry

    def set_scope(self, key: str, servers: list[str]) -> dict:
        clean = validate_key_name(key)
        scoped = sorted({s.strip() for s in servers if s.strip()})
        with self._lock:
            val = self.backend.get(clean)
            if val is None:
                raise KeyError(f"unknown secret: {clean}")
            meta = self._load_meta()
            existing = meta.get(clean)
            if not isinstance(existing, dict):
                meta[clean] = {"name": clean, "masked": mask_secret(val), "servers": scoped, "updated_at": utc_now()}
            else:
                existing["servers"] = scoped
                existing["updated_at"] = utc_now()
            self._save_meta(meta)
            return meta[clean]

    def delete(self, key: str) -> bool:
        clean = validate_key_name(key)
        with self._lock:
            ok = self.backend.delete(clean)
            meta = self._load_meta()
            removed_meta = clean in meta
            if removed_meta:
                del meta[clean]
                self._save_meta(meta)
            return ok or removed_meta

    def list_keys(self) -> list[str]:
        with self._lock:
            return sorted(set(self._load_meta().keys()) | set(self.backend.list_keys()))

    def list_entries(self) -> list[dict]:
        with self._lock:
            meta = self._load_meta()
            all_keys = sorted(set(meta.keys()) | set(self.backend.list_keys()))
            return [
                {
                    "name": k,
                    "masked": meta.get(k, {}).get("masked", "••••••••"),
                    "servers": meta.get(k, {}).get("servers", []),
                    "updated_at": meta.get(k, {}).get("updated_at", ""),
                    "ref": f"{VAULT_PREFIX}{k}",
                }
                for k in all_keys
            ]

    def is_allowed_for_server(self, key: str, server_name: str | None) -> bool:
        if not server_name:
            return True
        info = self._load_meta().get(key)
        return bool(info and server_name in info.get("servers", []))

    def resolve_env(self, env_map: dict[str, str], server_name: str | None = None) -> tuple[dict[str, str], list[str]]:
        with self._lock:
            cached_all: dict[str, str] | None = None
            loaded_all = False
            resolved: dict[str, str] = {}
            secrets_used: list[str] = []
            for k, v in env_map.items():
                if k.upper().startswith("MCPFORT_"):
                    continue
                m = EXACT_REF_RE.fullmatch(v.strip()) if isinstance(v, str) else None
                if not m:
                    resolved[k] = v
                    continue
                key_name = validate_key_name(m.group(1))
                if server_name and not self.is_allowed_for_server(key_name, server_name):
                    raise PermissionError(f"secret '{key_name}' is not scoped to server '{server_name}'")
                if not loaded_all:
                    loaded_all = True
                    if isinstance(self.backend, (EncryptedFileVault, WindowsDpapiVault)):
                        cached_all = self.backend.load_all()
                val = cached_all.get(key_name) if cached_all is not None else self.backend.get(key_name)
                if val is None:
                    raise KeyError(f"missing vault secret: {key_name}")
                resolved[k] = val
                secrets_used.append(val)
            return resolved, secrets_used


def scrub_secrets(text: str, secret_values: list[str]) -> str:
    out = text
    for val in sorted(set(secret_values), key=len, reverse=True):
        if len(val) >= 4:
            out = out.replace(val, "[REDACTED]")
    return out
