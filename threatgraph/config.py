"""Application settings, read from environment variables and an optional .env file.

No credential is ever stored in source. The AI assistant uses an Anthropic
API key from ANTHROPIC_API_KEY (environment or .env). A Claude Code login or
a Claude Pro/Max subscription is NOT an API credential and is never used.
The key is excluded from the settings repr so it cannot leak into logs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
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


def _env_choice(name: str, choices: tuple[str, ...], default: str) -> str:
    raw = (os.getenv(name) or "").strip().lower()
    if not raw:
        return default
    if raw not in choices:
        raise ValueError(f"Environment variable {name} must be one of {', '.join(choices)}, got {raw!r}")
    return raw


@dataclass(frozen=True)
class Settings:
    db_path: Path
    sample_logs_dir: Path
    statement_timeout_s: float
    claude_model: str
    anthropic_api_key: str | None = field(default=None, repr=False)
    ai_timeout_s: float = 180.0
    ai_fallback: str = "default"        # "default": Anthropic's per-category refusal fallback; "off": none

    @property
    def ai_fallback_enabled(self) -> bool:
        return self.ai_fallback == "default"

    @property
    def ai_configured(self) -> bool:
        """True when an Anthropic API key is set (environment or .env)."""
        return bool(self.anthropic_api_key)


def load_settings() -> Settings:
    def _path(var: str, default: Path) -> Path:
        p = Path(os.getenv(var) or default)
        return p if p.is_absolute() else PROJECT_ROOT / p

    return Settings(
        db_path=_path("THREATGRAPH_DB_PATH", PROJECT_ROOT / "data" / "graph_db"),
        sample_logs_dir=_path("THREATGRAPH_SAMPLE_DIR", PROJECT_ROOT / "data" / "sample_logs"),
        statement_timeout_s=_env_float("THREATGRAPH_QUERY_TIMEOUT_S", 30.0),
        claude_model=os.getenv("THREATGRAPH_CLAUDE_MODEL") or "claude-opus-5-5",
        anthropic_api_key=(os.getenv("ANTHROPIC_API_KEY") or "").strip() or None,
        ai_timeout_s=_env_float("THREATGRAPH_AI_TIMEOUT_S", 180.0),
        ai_fallback=_env_choice("THREATGRAPH_AI_FALLBACK", ("default", "off"), "default"),
    )


settings = load_settings()
