"""Configurable server-side LLM provider for the AI Investigation Agent.

Supports `gemini`, `openai`, and `openai_compatible` endpoints via `httpx.AsyncClient`
with explicit timeouts, exponential backoff retries, and strict Pydantic JSON validation.
Never exposes API keys to clients or logs.
"""

from __future__ import annotations

import asyncio
import json
import random
import re
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from app.core.config import Settings
from app.core.exceptions import LLMConfigurationError, LLMProviderError
from app.core.logging import get_logger

logger = get_logger(__name__)

_JSON_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)


class LLMFindingPayload(BaseModel):
    statement: str
    evidence_refs: list[str] = Field(default_factory=list)


class LLMHistoricalComparisonPayload(BaseModel):
    memory_id: str
    retrieval_reason: str | None = None
    relevance_explanation: str
    shared_indicators: list[str] = Field(default_factory=list)
    unique_differences: list[str] = Field(default_factory=list)
    historical_root_cause: str | None = None
    historical_remediation: str | None = None
    historical_outcome: str | None = None
    applicability_assessment: str | None = None
    verification_needed: list[str] = Field(default_factory=list)


class LLMRecommendationPayload(BaseModel):
    title: str
    category: Literal["investigation", "containment", "hardening"] = "investigation"
    description: str
    rationale: str
    source: Literal[
        "current_evidence",
        "log_detection",
        "historical_memory",
        "ai_hypothesis",
    ] = "current_evidence"
    historical_basis: str | None = None
    requires_analyst_approval: bool = True
    is_disruptive: bool = False
    reuses_historical_step: bool = False


class LLMAgentAnalysisOutput(BaseModel):
    """Structured JSON contract required from the configured LLM provider."""

    executive_summary: str
    attack_category: str
    patterns_and_relationships: list[str] = Field(default_factory=list)
    confirmed_evidence: list[LLMFindingPayload] = Field(default_factory=list)
    ai_hypotheses: list[LLMFindingPayload] = Field(default_factory=list)
    investigation_steps: list[str] = Field(default_factory=list)
    proposed_root_cause: str
    confidence_level: Literal["high", "medium", "low"]
    confidence_score: float = Field(ge=0.0, le=1.0)
    confidence_explanation: str
    uncertainty_notes: list[str] = Field(default_factory=list)
    historical_comparisons: list[LLMHistoricalComparisonPayload] = Field(
        default_factory=list
    )
    recommendations: list[LLMRecommendationPayload] = Field(default_factory=list)


class ConfigurableLLMClient:
    """Async server-side LLM client supporting multiple providers via environment config."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._provider = settings.llm_provider.strip().lower() or "gemini"
        self._model = settings.llm_model.strip() or "gemini-4-hydrogen"
        self._transport = transport

    @property
    def provider(self) -> str:
        return self._provider

    @property
    def model(self) -> str:
        return self._model

    def _validate_configuration(self) -> str:
        api_key = self._settings.effective_llm_api_key
        if self._provider in {"gemini", "openai"} and not api_key:
            raise LLMConfigurationError(
                f"LLM API key is not configured for provider '{self._provider}'. "
                "Set LLM_API_KEY (or GEMINI_API_KEY for Gemini) on the server."
            )
        if self._provider == "openai_compatible" and not self._settings.llm_base_url.strip():
            raise LLMConfigurationError(
                "LLM_BASE_URL must be configured when LLM_PROVIDER=openai_compatible."
            )
        if self._provider not in {"gemini", "openai", "openai_compatible"}:
            raise LLMConfigurationError(
                f"Unsupported LLM_PROVIDER '{self._provider}'. Expected gemini, openai, or openai_compatible."
            )
        return api_key

    async def analyze_incident(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
    ) -> LLMAgentAnalysisOutput:
        """Invoke the configured LLM provider with timeout, retries, and JSON validation."""
        api_key = self._validate_configuration()
        attempts = self._settings.llm_max_attempts
        base_delay = self._settings.llm_retry_base_delay_seconds
        timeout = self._settings.llm_timeout_seconds

        last_exc: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                async with httpx.AsyncClient(
                    timeout=httpx.Timeout(timeout),
                    transport=self._transport,
                ) as http:
                    raw_text = await self._dispatch_request(
                        http=http,
                        api_key=api_key,
                        system_prompt=system_prompt,
                        user_prompt=user_prompt,
                    )
                return self._parse_structured_output(raw_text)
            except (LLMConfigurationError, LLMProviderError) as exc:
                last_exc = exc
                if attempt >= attempts or not self._is_retryable_provider_error(exc):
                    raise
            except (httpx.TimeoutException, httpx.NetworkError, httpx.TransportError) as exc:
                last_exc = exc
                if attempt >= attempts:
                    logger.error(
                        "LLM provider '%s' transport failure after %d attempts: %s",
                        self._provider,
                        attempt,
                        type(exc).__name__,
                    )
                    raise LLMProviderError(
                        f"LLM provider '{self._provider}' unreachable or timed out: {type(exc).__name__}",
                        details={"provider": self._provider, "attempts": attempt},
                    ) from exc

            delay = base_delay * (2 ** (attempt - 1)) + random.uniform(0.0, 0.25)
            logger.warning(
                "Retrying LLM provider '%s' call (attempt %d/%d) in %.2fs",
                self._provider,
                attempt,
                attempts,
                delay,
            )
            await asyncio.sleep(delay)

        raise LLMProviderError(
            f"LLM provider '{self._provider}' failed unexpectedly.",
            details={"error": type(last_exc).__name__ if last_exc else "unknown"},
        )

    @staticmethod
    def _is_retryable_provider_error(exc: Exception) -> bool:
        if isinstance(exc, LLMConfigurationError):
            return False
        details = getattr(exc, "details", None)
        if isinstance(details, dict):
            status_code = details.get("status_code")
            if isinstance(status_code, int) and status_code in {429, 500, 502, 503, 504}:
                return True
        return False

    async def _dispatch_request(
        self,
        *,
        http: httpx.AsyncClient,
        api_key: str,
        system_prompt: str,
        user_prompt: str,
    ) -> str:
        if self._provider == "gemini":
            base_url = (
                self._settings.llm_base_url.strip().rstrip("/")
                or "https://generativelanguage.googleapis.com"
            )
            url = f"{base_url}/v1beta/models/{self._model}:generateContent"
            headers = {
                "Content-Type": "application/json",
                "x-goog-api-key": api_key,
            }
            body: dict[str, Any] = {
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {
                    "responseMimeType": "application/json",
                },
            }
            resp = await http.post(url, headers=headers, json=body)
            if resp.status_code >= 400:
                raise LLMProviderError(
                    f"Gemini API returned HTTP {resp.status_code}.",
                    details={"provider": "gemini", "status_code": resp.status_code},
                )
            data = resp.json()
            candidates = data.get("candidates") or []
            if not candidates:
                raise LLMProviderError(
                    "Gemini API returned no completion candidates.",
                    details={"provider": "gemini"},
                )
            parts = candidates[0].get("content", {}).get("parts", [])
            text_chunks = [p.get("text", "") for p in parts if isinstance(p, dict) and p.get("text")]
            if not text_chunks:
                raise LLMProviderError(
                    "Gemini API candidate contained empty text output.",
                    details={"provider": "gemini"},
                )
            return "\n".join(text_chunks)

        # OpenAI / OpenAI-compatible endpoint
        base_url = (
            self._settings.llm_base_url.strip().rstrip("/")
            or "https://api.openai.com/v1"
        )
        url = f"{base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        body = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {"type": "json_object"},
        }
        resp = await http.post(url, headers=headers, json=body)
        if resp.status_code >= 400:
            raise LLMProviderError(
                f"LLM endpoint returned HTTP {resp.status_code}.",
                details={"provider": self._provider, "status_code": resp.status_code},
            )
        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            raise LLMProviderError(
                "LLM endpoint returned no choices.",
                details={"provider": self._provider},
            )
        content = choices[0].get("message", {}).get("content", "")
        if not isinstance(content, str) or not content.strip():
            raise LLMProviderError(
                "LLM response message content was empty.",
                details={"provider": self._provider},
            )
        return content

    @staticmethod
    def _parse_structured_output(raw_text: str) -> LLMAgentAnalysisOutput:
        cleaned = raw_text.strip()
        if fence_match := _JSON_FENCE_RE.match(cleaned):
            cleaned = fence_match.group(1).strip()

        try:
            parsed_json = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise LLMProviderError(
                "LLM output was not valid JSON.",
                details={"parse_error": str(exc)},
            ) from exc

        try:
            return LLMAgentAnalysisOutput.model_validate(parsed_json)
        except Exception as exc:
            raise LLMProviderError(
                f"LLM output failed schema validation: {exc}",
                details={"validation_error": str(exc)},
            ) from exc
