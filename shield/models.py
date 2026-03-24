from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Decision = Literal["allow", "warn", "block", "redact"]
MAX_TEXT_LENGTH = 64_000


class Violation(BaseModel):
    rule_id: str
    category: Literal["prompt_injection", "tool_policy", "output_safety", "token_classifier"]
    severity: Literal["low", "medium", "high", "critical"]
    action: Decision
    description: str
    evidence: str | None = None


class PreGuardRequest(BaseModel):
    text: str = Field(..., max_length=MAX_TEXT_LENGTH)
    request_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolCallRequest(BaseModel):
    tool_name: str = Field(..., max_length=256)
    arguments: dict[str, Any] = Field(default_factory=dict)
    request_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class PostGuardRequest(BaseModel):
    text: str = Field(..., max_length=MAX_TEXT_LENGTH)
    request_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class GuardDecisionResponse(BaseModel):
    request_id: str
    stage: Literal["pre", "tool_call", "post"]
    decision: Decision
    allowed: bool
    latency_ms: float
    classifier_score: float | None = None
    sanitized_text: str | None = None
    violations: list[Violation] = Field(default_factory=list)


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool", "function"]
    content: str = Field(..., max_length=MAX_TEXT_LENGTH)


class ProxyChatRequest(BaseModel):
    model: str = "demo-echo"
    messages: list[ChatMessage]
    request_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ProxyChatResponse(BaseModel):
    request_id: str
    decision: Decision
    allowed: bool
    model: str
    content: str | None = None
    pre_check: GuardDecisionResponse
    post_check: GuardDecisionResponse | None = None
