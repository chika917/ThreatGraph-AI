"""Anthropic API access for the assistant: one structured, streamed request per question.

* The key comes from settings (ANTHROPIC_API_KEY in the environment or .env).
  Without it, ``AIUnavailable`` is raised and the rest of the app is unaffected.
* Output is constrained to a JSON schema (``output_config.format``) and parsed.
* Server-side refusal fallback is enabled (``fallbacks="default"``): if the
  model's safety classifier declines - security logs can look like attack
  content - the API retries on a fallback model inside the same call.
* The SDK retries transient errors (429 / 5xx / connection) itself; whatever
  still fails is turned into an ``AIError`` with an analyst-readable message.
* The assistant has no tools: it cannot run commands or write to the graph.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable

import anthropic

from threatgraph.config import Settings

FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AIError(Exception):
    """A failed assistant request. ``kind`` lets the UI choose a message; ``retryable`` a retry button."""

    def __init__(self, kind: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.kind, self.message, self.retryable = kind, message, retryable


class AIUnavailable(AIError):
    def __init__(self) -> None:
        super().__init__("not_configured", "The AI assistant is not configured: set ANTHROPIC_API_KEY in .env "
                                           "(an Anthropic API key, not a Claude Code login or Claude subscription).")


@dataclass
class AIResult:
    data: dict[str, Any]
    model: str
    usage: dict[str, int] = field(default_factory=dict)
    fallback_used: bool = False
    elapsed_s: float = 0.0


def _default_factory(settings: Settings) -> Any:
    return anthropic.Anthropic(api_key=settings.anthropic_api_key, timeout=settings.ai_timeout_s, max_retries=2)


# Tests replace this with a fake client; nothing in the test suite reaches the network.
client_factory: Callable[[Settings], Any] = _default_factory


def _translate(exc: Exception) -> AIError:
    if isinstance(exc, anthropic.AuthenticationError):
        return AIError("auth", "The Anthropic API rejected the API key. Check ANTHROPIC_API_KEY in .env.")
    if isinstance(exc, anthropic.PermissionDeniedError):
        return AIError("permission", "This API key is not allowed to use the configured model.")
    if isinstance(exc, anthropic.NotFoundError):
        return AIError("model", "The configured model was not found. Check THREATGRAPH_CLAUDE_MODEL.")
    if isinstance(exc, anthropic.RateLimitError):
        return AIError("rate_limit", "The Anthropic API rate limit was reached (after automatic retries). "
                                     "Wait a minute and try again.", retryable=True)
    if isinstance(exc, anthropic.BadRequestError):
        return AIError("bad_request", f"The request was rejected: {exc.message}")
    if isinstance(exc, anthropic.APIStatusError):
        if exc.status_code >= 500:
            return AIError("server", f"The Anthropic API is unavailable or overloaded ({exc.status_code}). "
                                     "Try again shortly.", retryable=True)
        return AIError("api", f"Anthropic API error {exc.status_code}: {exc.message}")
    if isinstance(exc, anthropic.APITimeoutError):
        return AIError("timeout", "The request timed out. Try again, or ask a narrower question.", retryable=True)
    if isinstance(exc, anthropic.APIConnectionError):
        return AIError("connection", "Could not reach the Anthropic API. Check the network connection.",
                       retryable=True)
    return AIError("unexpected", f"Unexpected error calling the AI assistant: {type(exc).__name__}")


def call_structured(settings: Settings, *, system: list[dict], user: str, schema: dict,
                    effort: str = "medium", max_tokens: int = 16000) -> AIResult:
    """One streamed request whose final text is JSON matching ``schema``."""
    import time

    if not settings.ai_configured:
        raise AIUnavailable()
    client = client_factory(settings)
    t0 = time.perf_counter()
    try:
        with client.beta.messages.stream(
            model=settings.claude_model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config={"effort": effort, "format": {"type": "json_schema", "schema": schema}},
            betas=[FALLBACK_BETA],
            fallbacks="default",
        ) as stream:
            message = stream.get_final_message()
    except anthropic.APIError as exc:
        raise _translate(exc) from exc

    if message.stop_reason == "refusal":
        category = getattr(getattr(message, "stop_details", None), "category", None)
        raise AIError("refusal", "The model declined this request" + (f" ({category})" if category else "")
                      + ". Try rephrasing the question.")
    if message.stop_reason == "max_tokens":
        raise AIError("truncated", "The answer was too long and was cut off. Ask a narrower question.",
                      retryable=True)
    text = next((b.text for b in message.content if getattr(b, "type", None) == "text"), None)
    if not text:
        raise AIError("invalid_output", "The model returned no answer.", retryable=True)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AIError("invalid_output", "The model's answer was not valid JSON.", retryable=True) from exc

    usage = getattr(message, "usage", None)
    iterations = getattr(usage, "iterations", None) or []
    return AIResult(
        data=data, model=getattr(message, "model", settings.claude_model),
        usage={k: getattr(usage, k, 0) or 0 for k in ("input_tokens", "output_tokens", "cache_read_input_tokens",
                                                      "cache_creation_input_tokens")} if usage else {},
        fallback_used=any(getattr(i, "type", "") == "fallback_message" for i in iterations),
        elapsed_s=time.perf_counter() - t0)
