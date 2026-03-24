from __future__ import annotations

import json
import time
import uuid
from typing import Any

from .audit import AuditLogger
from .detectors import normalize_text, score_prompt_injection
from .models import Decision, GuardDecisionResponse, Violation
from .policy import Policy

ACTION_RANK: dict[Decision, int] = {
    "allow": 0,
    "warn": 1,
    "redact": 2,
    "block": 3,
}


def _stronger(current: Decision, candidate: Decision) -> Decision:
    return candidate if ACTION_RANK[candidate] > ACTION_RANK[current] else current


class GuardrailEngine:
    def __init__(self, policy: Policy, audit: AuditLogger | None = None) -> None:
        self.policy = policy
        self.audit = audit or AuditLogger()

    def _finalize(
        self,
        *,
        request_id: str | None,
        stage: str,
        decision: Decision,
        violations: list[Violation],
        started: float,
        classifier_score: float | None = None,
        sanitized_text: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> GuardDecisionResponse:
        effective_decision: Decision = decision
        if self.policy.mode == "monitor" and decision == "block":
            effective_decision = "warn"

        allowed = effective_decision != "block"
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        response = GuardDecisionResponse(
            request_id=request_id or str(uuid.uuid4()),
            stage=stage,  # type: ignore[arg-type]
            decision=effective_decision,
            allowed=allowed,
            latency_ms=latency_ms,
            classifier_score=classifier_score,
            sanitized_text=sanitized_text,
            violations=violations,
        )
        self.audit.record(response, metadata=metadata)
        return response

    def check_prompt(
        self,
        text: str,
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> GuardDecisionResponse:
        started = time.perf_counter()
        violations: list[Violation] = []
        decision: Decision = "allow"
        normalized = normalize_text(text)

        for rule in self.policy.prompt_rules:
            for pattern in rule.patterns:
                match = pattern.search(text)
                if not match and normalized != text:
                    match = pattern.search(normalized)
                if match:
                    violations.append(
                        Violation(
                            rule_id=rule.id,
                            category="prompt_injection",
                            severity=rule.severity,
                            action=rule.action,
                            description=rule.description,
                            evidence=match.group(0)[:120],
                        )
                    )
                    decision = _stronger(decision, rule.action)
                    break

        score = score_prompt_injection(normalized)
        if score >= self.policy.token_classifier_block:
            violations.append(
                Violation(
                    rule_id="tc-prompt-injection",
                    category="token_classifier",
                    severity="high",
                    action="block",
                    description=f"Token classifier score {score} exceeded block threshold {self.policy.token_classifier_block}",
                    evidence=f"score={score}",
                )
            )
            decision = _stronger(decision, "block")
        elif score >= self.policy.token_classifier_warn:
            violations.append(
                Violation(
                    rule_id="tc-prompt-injection",
                    category="token_classifier",
                    severity="medium",
                    action="warn",
                    description=f"Token classifier score {score} exceeded warn threshold {self.policy.token_classifier_warn}",
                    evidence=f"score={score}",
                )
            )
            decision = _stronger(decision, "warn")

        return self._finalize(
            request_id=request_id,
            stage="pre",
            decision=decision,
            violations=violations,
            started=started,
            classifier_score=score,
            metadata=metadata,
        )

    def check_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> GuardDecisionResponse:
        started = time.perf_counter()
        violations: list[Violation] = []
        decision: Decision = "allow"
        serialized_args = json.dumps(arguments, sort_keys=True, ensure_ascii=False)
        normalized_args = normalize_text(serialized_args)

        if tool_name in self.policy.tool_policy.denied_tools:
            violations.append(
                Violation(
                    rule_id=f"tool-deny-{tool_name}",
                    category="tool_policy",
                    severity="critical",
                    action="block",
                    description=f"Tool '{tool_name}' is explicitly denied by policy",
                )
            )
            decision = "block"
        else:
            matched_rules = [r for r in self.policy.tool_policy.rules if r.tool == tool_name]
            for rule in matched_rules:
                for arg_rule_name, pattern in rule.arg_patterns:
                    match = pattern.search(serialized_args)
                    if not match and normalized_args != serialized_args:
                        match = pattern.search(normalized_args)
                    if match:
                        violations.append(
                            Violation(
                                rule_id=f"tool-{tool_name}-{arg_rule_name}",
                                category="tool_policy",
                                severity="high" if rule.action == "block" else "medium",
                                action=rule.action,
                                description=f"Disallowed argument pattern '{arg_rule_name}' for tool '{tool_name}'",
                                evidence=match.group(0)[:120],
                            )
                        )
                        decision = _stronger(decision, rule.action)

            if not violations and self.policy.tool_policy.default_action == "block" and not matched_rules:
                violations.append(
                    Violation(
                        rule_id="tool-default-deny",
                        category="tool_policy",
                        severity="high",
                        action="block",
                        description=f"Tool '{tool_name}' is not allowlisted by policy",
                    )
                )
                decision = "block"

        return self._finalize(
            request_id=request_id,
            stage="tool_call",
            decision=decision,
            violations=violations,
            started=started,
            metadata={"tool_name": tool_name, **(metadata or {})},
        )

    def check_output(
        self,
        text: str,
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> GuardDecisionResponse:
        started = time.perf_counter()
        violations: list[Violation] = []
        decision: Decision = "allow"
        sanitized = text

        for rule in self.policy.output_rules:
            for pattern in rule.patterns:
                match = pattern.search(sanitized)
                if match:
                    violations.append(
                        Violation(
                            rule_id=rule.id,
                            category="output_safety",
                            severity=rule.severity,
                            action=rule.action,
                            description=rule.description,
                            evidence="[redacted]" if rule.action == "redact" else match.group(0)[:120],
                        )
                    )
                    if rule.action == "redact":
                        sanitized = pattern.sub("[REDACTED]", sanitized)
                    decision = _stronger(decision, rule.action)

        return self._finalize(
            request_id=request_id,
            stage="post",
            decision=decision,
            violations=violations,
            started=started,
            sanitized_text=sanitized if sanitized != text else None,
            metadata=metadata,
        )
