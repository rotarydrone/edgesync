from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


STATE_VERSION = 1


def empty_state() -> dict[str, Any]:
    return {"version": STATE_VERSION, "tokens": {}}


def load_state(path: Path | str) -> dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return empty_state()
    with path.open("r", encoding="utf-8") as source:
        state = json.load(source)
    if state.get("version") != STATE_VERSION:
        raise ValueError(f"Unsupported state version: {state.get('version')!r}")
    if not isinstance(state.get("tokens"), dict):
        raise ValueError("Invalid state: tokens must be an object")
    return state


def save_state(path: Path | str, state: dict[str, Any]) -> None:
    """Write tokens and device keys without exposing them in process listings."""
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent, text=True
    )
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(state, output, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_name, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def save_json_secret(path: Path | str, value: Any) -> None:
    save_state(path, value)
