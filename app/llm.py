"""Thin wrapper around the Anthropic SDK.

Every LLM stage goes through `structured_call`, which:
  * forces a Pydantic-validated JSON response (structured outputs),
  * enables server-side refusal fallbacks,
  * raises LLMUnavailable on any failure so callers can degrade to the
    deterministic heuristic engine. The pipeline never fails open just because
    the model is down.
"""
from __future__ import annotations

import logging
import os
from typing import TypeVar

import anthropic
from pydantic import BaseModel

log = logging.getLogger("mal.llm")

MODEL = os.getenv("MAL_LLM_MODEL", "claude-opus-5-5")
T = TypeVar("T", bound=BaseModel)

_client: anthropic.Anthropic | None = None


class LLMUnavailable(Exception):
    pass


def llm_enabled() -> bool:
    if os.getenv("MAL_LLM_DISABLED") == "1":
        return False
    return bool(os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN"))


def _get_client() -> anthropic.Anthropic:
    global _client
    if _client is None:
        _client = anthropic.Anthropic(timeout=120.0, max_retries=2)
    return _client


def structured_call(
    *,
    system: str,
    user_content: str,
    schema: type[T],
    effort: str = "medium",
    max_tokens: int = 16000,
) -> tuple[T, str]:
    """Return (validated_output, model_that_served_it)."""
    if not llm_enabled():
        raise LLMUnavailable("ANTHROPIC_API_KEY not configured")

    try:
        resp = _get_client().beta.messages.parse(
            model=MODEL,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user_content}],
            output_format=schema,
            output_config={"effort": effort},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
    except anthropic.RateLimitError as e:
        log.warning("LLM rate limited: %s", e)
        raise LLMUnavailable("rate limited") from e
    except anthropic.APIStatusError as e:
        log.warning("LLM API error %s: %s", e.status_code, e)
        raise LLMUnavailable(f"API error {e.status_code}") from e
    except anthropic.APIConnectionError as e:
        log.warning("LLM connection error: %s", e)
        raise LLMUnavailable("connection error") from e
    except Exception as e:  # validation errors etc.
        log.warning("LLM call failed: %s", e)
        raise LLMUnavailable(type(e).__name__) from e

    if resp.stop_reason == "refusal":
        raise LLMUnavailable("model declined the request")
    if resp.stop_reason == "max_tokens":
        raise LLMUnavailable("response truncated")
    if resp.parsed_output is None:
        raise LLMUnavailable("no structured output returned")
    return resp.parsed_output, resp.model
