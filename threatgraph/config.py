"""Application settings, read from environment variables and an optional .env file.

No credential is ever stored in source. The Anthropic SDK reads
ANTHROPIC_API_KEY (or an `ant auth login` profile) on its own; this module
only reports whether one appears to be configured.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env", override=False)


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be a number, got {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    db_path: Path
    sample_logs_dir: Path
    statement_timeout_s: float
    claude_model: str

    @property
    def ai_configured(self) -> bool:
        """True when an Anthropic credential is visible to the SDK via env vars."""
        return bool(os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN"))


def load_settings() -> Settings:
    def _path(var: str, default: Path) -> Path:
        p = Path(os.getenv(var) or default)
        return p if p.is_absolute() else PROJECT_ROOT / p

    return Settings(
        db_path=_path("THREATGRAPH_DB_PATH", PROJECT_ROOT / "data" / "graph_db"),
        sample_logs_dir=_path("THREATGRAPH_SAMPLE_DIR", PROJECT_ROOT / "data" / "sample_logs"),
        statement_timeout_s=_env_float("THREATGRAPH_QUERY_TIMEOUT_S", 30.0),
        claude_model=os.getenv("THREATGRAPH_CLAUDE_MODEL", "claude-opus-5-5"),
    )


settings = load_settings()
