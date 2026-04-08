export type Decision = "allow" | "warn" | "block" | "redact";

export interface Violation {
  rule_id: string;
  category: "prompt_injection" | "tool_policy" | "output_safety" | "token_classifier";
  severity: "low" | "medium" | "high" | "critical";
  action: Decision;
  description: string;
  evidence?: string | null;
}

export interface GuardDecision {
  request_id: string;
  stage: "pre" | "tool_call" | "post";
  decision: Decision;
  allowed: boolean;
  latency_ms: number;
  classifier_score?: number | null;
  sanitized_text?: string | null;
  violations: Violation[];
}

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string;
}

export interface ProxyChatResponse {
  request_id: string;
  decision: Decision;
  allowed: boolean;
  model: string;
  content: string | null;
  pre_check: GuardDecision;
  post_check: GuardDecision | null;
}

export interface HealthResponse {
  status: string;
  policy_version: string;
  mode: string;
}

export interface ShieldClientOptions {
  baseUrl: string;
  timeoutMs?: number;
  headers?: Record<string, string>;
}
