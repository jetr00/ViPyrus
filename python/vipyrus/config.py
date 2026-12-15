from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

APP_DIR_NAME = "ViPyrus"
DATA_DIR_ENV = "VIPYRUS_DATA_DIR"
ENV_FILE_ENV = "VIPYRUS_ENV_FILE"


def data_dir() -> Path:
    """Return the per-user directory ViPyrus may use for local data."""
    override = os.environ.get(DATA_DIR_ENV, "").strip()
    if override:
        return Path(override).expanduser()

    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        return Path(local_appdata) / APP_DIR_NAME

    xdg_data_home = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data_home:
        return Path(xdg_data_home) / "vipyrus"

    return Path.home() / ".local" / "share" / "vipyrus"


def _env_candidates() -> list[Path]:
    explicit = os.environ.get(ENV_FILE_ENV, "").strip()
    if explicit:
        return [Path(explicit).expanduser()]

    candidates = [data_dir() / ".env", Path.cwd() / ".env"]
    unique: list[Path] = []
    seen: set[Path] = set()

    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(candidate)

    return unique


def load_env() -> list[Path]:
    """Load .env files without overriding variables already in the process."""
    loaded: list[Path] = []
    for path in _env_candidates():
        if path.is_file() and load_dotenv(path, override=False):
            loaded.append(path)
    return loaded
