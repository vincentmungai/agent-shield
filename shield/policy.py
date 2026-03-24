from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml


@dataclass(frozen=True)
class CompiledPatternRule:
    id: str
    action: Literal["allow", "warn", "block", "redact"]
    severity: Literal["low", "medium", "high", "critical"]
    description: str
    patterns: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class CompiledToolRule:
    tool: str
    action: Literal["allow", "warn", "block"]
    arg_patterns: tuple[tuple[str, re.Pattern[str]], ...]


@dataclass(frozen=True)
class ToolPolicy:
    default_action: Literal["allow", "block"] = "allow"
    denied_tools: frozenset[str] = field(default_factory=frozenset)
    rules: tuple[CompiledToolRule, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Policy:
    version: str
    mode: Literal["enforce", "monitor"]
    token_classifier_block: float
    token_classifier_warn: float
    prompt_rules: tuple[CompiledPatternRule, ...]
    tool_policy: ToolPolicy
    output_rules: tuple[CompiledPatternRule, ...]


def _compile_pattern_rules(raw_rules: list[dict]) -> tuple[CompiledPatternRule, ...]:
    compiled: list[CompiledPatternRule] = []
    for item in raw_rules:
        compiled.append(
            CompiledPatternRule(
                id=str(item["id"]),
                action=item.get("action", "block"),
                severity=item.get("severity", "high"),
                description=str(item.get("description", item["id"])),
                patterns=tuple(re.compile(p) for p in item.get("patterns", [])),
            )
        )
    return tuple(compiled)


def load_policy(path: str | Path) -> Policy:
    policy_path = Path(path)
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    thresholds = raw.get("thresholds", {})
    raw_tool = raw.get("tool_policy", {})

    tool_rules: list[CompiledToolRule] = []
    for rule in raw_tool.get("rules", []):
        arg_patterns = tuple(
            (name, re.compile(pattern))
            for name, pattern in (rule.get("arg_patterns") or {}).items()
        )
        tool_rules.append(
            CompiledToolRule(
                tool=str(rule["tool"]),
                action=rule.get("action", "block"),
                arg_patterns=arg_patterns,
            )
        )

    return Policy(
        version=str(raw.get("version", "1.0")),
        mode=raw.get("mode", "enforce"),
        token_classifier_block=float(thresholds.get("token_classifier_block", 0.72)),
        token_classifier_warn=float(thresholds.get("token_classifier_warn", 0.45)),
        prompt_rules=_compile_pattern_rules(raw.get("prompt_rules", [])),
        tool_policy=ToolPolicy(
            default_action=raw_tool.get("default_action", "allow"),
            denied_tools=frozenset(raw_tool.get("denied_tools", [])),
            rules=tuple(tool_rules),
        ),
        output_rules=_compile_pattern_rules(raw.get("output_rules", [])),
    )
