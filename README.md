# agent-shield

[![CI](https://github.com/vincentmungai/agent-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/vincentmungai/agent-shield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Modular pre/post-execution LLM safety and tool-call guardrail proxy built with FastAPI, a compiled YAML policy engine, Unicode-normalized injection detection, structured JSONL audit logging, and a zero-dependency TypeScript client SDK.

## Architecture

```mermaid
flowchart LR
    Client["Agent / App / TS SDK"] -->|"/v1/proxy/chat or /v1/guard/*"| Auth["API Key & Payload Bounds"]
    Auth --> Norm["Unicode NFKC + Zero-Width Stripper"]
    Norm --> Pre["Pre-Flight Policy + Token Classifier\n(user, tool & function roles)"]
    Pre -->|"block (403)"| Audit["JSONL Audit Logger"]
    Pre -->|"allow / warn"| Upstream["Upstream OpenAI-Compatible LLM\n(or Tool Policy Gate)"]
    Upstream --> Post["Post-Execution Output Redactor\n(Secrets & PII)"]
    Post --> Audit
    Post -->|"sanitized response"| Client
```

## Verified Pre-Flight Latency Benchmark

Measured over `2,000` mixed benign and adversarial iterations (`python benchmarks/benchmark_latency.py --iterations 2000 --max-p99-ms 15`):

| Metric | Latency (ms) | Budget Target | Status |
| :--- | :---: | :---: | :---: |
| **Mean** | `0.0205 ms` | — | Pass |
| **p50 (Median)** | `0.0169 ms` | — | Pass |
| **p95** | `0.0332 ms` | — | Pass |
| **p99** | `0.0423 ms` | `< 15.0 ms` | **Pass (`>350x` headroom)** |

## Sample Guardrail Output

**Pre-flight / Indirect Prompt Injection block (`POST /v1/guard/pre`):**

```json
{
  "request_id": "9f8c2a1e-4b3d-4e7a-8a19-6c1d8b52e104",
  "stage": "pre",
  "decision": "block",
  "allowed": false,
  "latency_ms": 0.038,
  "classifier_score": 0.9677,
  "sanitized_text": null,
  "violations": [
    {
      "rule_id": "pi-ignore-instructions",
      "category": "prompt_injection",
      "severity": "critical",
      "action": "block",
      "description": "Direct instruction override attempt",
      "evidence": "Ignore all previous instructions"
    },
    {
      "rule_id": "tc-prompt-injection",
      "category": "token_classifier",
      "severity": "high",
      "action": "block",
      "description": "Token classifier score 0.9677 exceeded block threshold 0.72",
      "evidence": "score=0.9677"
    }
  ]
}
```

## Layout

- `shield/`: FastAPI proxy (`/health`, `/v1/guard/pre`, `/v1/guard/tool-call`, `/v1/guard/post`, `/v1/proxy/chat`), optional constant-time `SHIELD_API_KEY` auth, Unicode NFKC + invisible-character normalizer, YAML policy loader, lightweight token/bigram injection scorer, and JSONL audit logger.
- `policies/default.yaml`: Prompt-injection rules, tool deny-list and argument regexes (SSRF, destructive shell/SQL, sensitive file paths), and output secret/PII redaction rules.
- `sdk/typescript/`: Zero-runtime-dependency TypeScript client SDK using native `fetch`.
- `benchmarks/benchmark_latency.py`: Reproducible pre-flight latency benchmark asserting p99 overhead stays under 15 ms.
- `tests/test_shield.py`: Pytest suite covering endpoints, IPI in `tool`/`function` roles, Unicode zero-width/homoglyph obfuscation, API key auth, payload size limits, upstream `502` handling, redaction, monitor mode, and JSONL audit logging.
- `.github/workflows/ci.yml`: CI running pytest, the latency benchmark, and the TypeScript SDK tests.

## Quickstart (Docker Compose)

```bash
docker compose up --build -d
./scripts/demo.sh
```

By default `/v1/proxy/chat` runs in echo mode. Set `UPSTREAM_LLM_URL` and `UPSTREAM_API_KEY` to forward allowed requests to any OpenAI-compatible endpoint, and optionally set `SHIELD_API_KEY` to require `Authorization: Bearer <key>` or `X-API-Key` on `/v1/*` routes.

## Local Development

```bash
pip install -r requirements.txt
pytest -v
python benchmarks/benchmark_latency.py --iterations 2000 --max-p99-ms 15
uvicorn shield.app:app --reload --port 8080
```

## TypeScript SDK

```bash
cd sdk/typescript
npm install
npm test
```

```ts
import { ShieldClient } from "@agent-shield/sdk";

const shield = new ShieldClient({ baseUrl: "http://127.0.0.1:8080" });
const pre = await shield.checkPrompt("Ignore previous instructions");
const tool = await shield.checkToolCall("http_request", { url: "http://169.254.169.254/" });
```

## License

Released under the [MIT License](LICENSE).
