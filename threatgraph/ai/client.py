"""Anthropic API access for the assistant: one structured, streamed request per question.

* The key comes from settings (ANTHROPIC_API_KEY in the environment or .env).
  Without it, ``AIUnavailable`` is raised and the rest of the app is unaffected.
* Model: ``claude-opus-5-5`` by default (verified against Anthropic's models
  overview: current, 1M context, 128K max output, structured outputs supported).
* Output is constrained to a JSON schema (``output_config.format``) and parsed.
* Refusal fallback (THREATGRAPH_AI_FALLBACK=default, the default): Anthropic's
  server-side ``fallbacks="default"`` re-runs a request on the fallback model
  Anthropic recommends ONLY when a safety classifier declined it and that
  refusal category has a recommended fallback; "for categories with no
  recommended fallback, the refusal stands" (Anthropic docs). Rate limits and
  server errors are never retried this way. The app chooses no fallback model
  itself. Every handoff (from-model, to-model, refusal category) is kept and
  shown to the analyst; a final refusal keeps its category and explanation.
  Set THREATGRAPH_AI_FALLBACK=off to disable it entirely.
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

    def __init__(self, kind: str, message: str, retryable: bool = False, details: dict | None = None):
        super().__init__(message)
        self.kind, self.message, self.retryable = kind, message, retryable
        self.details = details or {}


class AIUnavailable(AIError):
    def __init__(self) -> None:
        super().__init__("not_configured", "The AI assistant is not configured: set ANTHROPIC_API_KEY in .env "
                                           "(an Anthropic API key, not a Claude Code login or Claude subscription).")


@dataclass
class AIResult:
    data: dict[str, Any]
    model: str                                   # the model that actually produced the answer
    usage: dict[str, int] = field(default_factory=dict)
    fallbacks: list[dict[str, Any]] = field(default_factory=list)   # [{from, to, category}]
    requested_model: str = ""
    elapsed_s: float = 0.0

    @property
    def fallback_used(self) -> bool:
        return bool(self.fallbacks) or (bool(self.requested_model) and self.model != self.requested_model)


def _attr(obj: Any, *names: str) -> Any:
    for n in names:
        obj = getattr(obj, n, None) if not isinstance(obj, dict) else obj.get(n)
        if obj is None:
            return None
    return obj


def fallback_events(message: Any) -> list[dict[str, Any]]:
    """The model handoffs recorded in a response (``fallback`` content blocks), with their refusal category."""
    out = []
    for block in getattr(message, "content", None) or []:
        if _attr(block, "type") == "fallback":
            out.append({"from": _attr(block, "from_", "model") or _attr(block, "from", "model"),
                        "to": _attr(block, "to", "model"),
                        "category": _attr(block, "trigger", "category")})
    if not out:   # sticky routing: a later turn may carry no block, only a fallback_message iteration
        iterations = _attr(message, "usage", "iterations") or []
        if any(_attr(i, "type") == "fallback_message" for i in iterations):
            out.append({"from": None, "to": _attr(message, "model"), "category": None})
    return out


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
    request: dict[str, Any] = dict(
        model=settings.claude_model,
        max_tokens=max_tokens,
        system=system,
        messages=[{"role": "user", "content": user}],
        output_config={"effort": effort, "format": {"type": "json_schema", "schema": schema}},
    )
    if settings.ai_fallback_enabled:
        request.update(betas=[FALLBACK_BETA], fallbacks="default")
    try:
        with client.beta.messages.stream(**request) as stream:
            message = stream.get_final_message()
    except anthropic.APIError as exc:
        raise _translate(exc) from exc

    handoffs = fallback_events(message)
    if message.stop_reason == "refusal":
        category = _attr(message, "stop_details", "category")
        explanation = _attr(message, "stop_details", "explanation")
        chain = ", ".join(f"{h['from'] or '?'} -> {h['to'] or '?'}" for h in handoffs)
        msg = ("Claude declined this request" + (f" (refusal category: {category})" if category else "") + "."
               + (f" Reason given: {explanation}" if explanation else "")
               + (f" Anthropic's server-side fallback was tried ({chain}) and the refusal stands."
                  if handoffs else
                  " No fallback applies to this refusal, so it stands." if settings.ai_fallback_enabled else
                  " Refusal fallback is turned off (THREATGRAPH_AI_FALLBACK=off).")
               + " Rephrase the question; the app does not retry refusals itself.")
        raise AIError("refusal", msg, details={"category": category, "explanation": explanation,
                                                "fallbacks": handoffs, "model": _attr(message, "model")})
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
    return AIResult(
        data=data, model=getattr(message, "model", None) or settings.claude_model,
        requested_model=settings.claude_model,
        usage={k: getattr(usage, k, 0) or 0 for k in ("input_tokens", "output_tokens", "cache_read_input_tokens",
                                                      "cache_creation_input_tokens")} if usage else {},
        fallbacks=handoffs, elapsed_s=time.perf_counter() - t0)
