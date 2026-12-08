from datetime import datetime, timezone
import os
from pathlib import Path

__version__ = "0.1.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def home_dir() -> Path:
    root = Path(os.environ.get("MCPFORT_HOME", Path.home() / ".mcpfort")).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
    return root
