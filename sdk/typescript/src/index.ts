import type {
  ChatMessage,
  GuardDecision,
  HealthResponse,
  ProxyChatResponse,
  ShieldClientOptions
} from "./types.js";

export * from "./types.js";

export class ShieldClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly headers: Record<string, string>;

  constructor(options: ShieldClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.headers = {
      "Content-Type": "application/json",
      ...options.headers
    };
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<{ status: number; data: T }> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: this.headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(this.timeoutMs)
    });
    const data = (await res.json()) as T;
    return { status: res.status, data };
  }

  async health(): Promise<HealthResponse> {
    const { status, data } = await this.request<HealthResponse>("GET", "/health");
    if (status >= 400) {
      throw new Error(`agent-shield health check failed (${status})`);
    }
    return data;
  }

  async checkPrompt(text: string, requestId?: string, metadata?: Record<string, unknown>): Promise<GuardDecision> {
    const { status, data } = await this.request<GuardDecision>("POST", "/v1/guard/pre", {
      text,
      request_id: requestId,
      metadata: metadata ?? {}
    });
    if (status >= 400) {
      throw new Error(`checkPrompt failed (${status})`);
    }
    return data;
  }

  async checkToolCall(
    toolName: string,
    args: Record<string, unknown>,
    requestId?: string,
    metadata?: Record<string, unknown>
  ): Promise<GuardDecision> {
    const { status, data } = await this.request<GuardDecision>("POST", "/v1/guard/tool-call", {
      tool_name: toolName,
      arguments: args,
      request_id: requestId,
      metadata: metadata ?? {}
    });
    if (status >= 400) {
      throw new Error(`checkToolCall failed (${status})`);
    }
    return data;
  }

  async checkOutput(text: string, requestId?: string, metadata?: Record<string, unknown>): Promise<GuardDecision> {
    const { status, data } = await this.request<GuardDecision>("POST", "/v1/guard/post", {
      text,
      request_id: requestId,
      metadata: metadata ?? {}
    });
    if (status >= 400) {
      throw new Error(`checkOutput failed (${status})`);
    }
    return data;
  }

  async proxyChat(
    messages: ChatMessage[],
    options: { model?: string; requestId?: string; metadata?: Record<string, unknown> } = {}
  ): Promise<{ status: number; response: ProxyChatResponse }> {
    const { status, data } = await this.request<ProxyChatResponse>("POST", "/v1/proxy/chat", {
      model: options.model ?? "demo-echo",
      messages,
      request_id: options.requestId,
      metadata: options.metadata ?? {}
    });
    return { status, response: data };
  }
}
