from __future__ import annotations

import hmac
import os
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from .audit import AuditLogger
from .engine import GuardrailEngine
from .models import (
    GuardDecisionResponse,
    PostGuardRequest,
    PreGuardRequest,
    ProxyChatRequest,
    ProxyChatResponse,
    ToolCallRequest,
)
from .policy import load_policy
from .upstream import call_upstream

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "default.yaml"
UNTRUSTED_ROLES = frozenset({"user", "tool", "function"})


def _extract_api_key(request: Request) -> str | None:
    x_api_key = request.headers.get("x-api-key")
    if x_api_key:
        return x_api_key.strip()
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return None


def create_app(
    policy_path: str | Path | None = None,
    audit_log_path: str | Path | None = None,
    api_key: str | None = None,
) -> FastAPI:
    resolved_policy = Path(policy_path or os.getenv("SHIELD_POLICY_PATH", DEFAULT_POLICY_PATH))
    resolved_audit = audit_log_path or os.getenv("SHIELD_AUDIT_LOG", "logs/audit.jsonl")
    log_all = os.getenv("SHIELD_LOG_ALL", "false").lower() == "true"

    policy = load_policy(resolved_policy)
    audit = AuditLogger(log_path=resolved_audit, log_all=log_all)
    engine = GuardrailEngine(policy=policy, audit=audit)

    app = FastAPI(title="agent-shield", version="1.0.0")
    app.state.engine = engine

    def verify_api_key(request: Request) -> None:
        expected = api_key if api_key is not None else os.getenv("SHIELD_API_KEY", "").strip()
        if not expected:
            return
        provided = _extract_api_key(request)
        if not provided or not hmac.compare_digest(
            provided.encode("utf-8"),
            expected.encode("utf-8"),
        ):
            raise HTTPException(status_code=401, detail="Invalid or missing API key")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "policy_version": policy.version,
            "mode": policy.mode,
        }

    @app.post("/v1/guard/pre", response_model=GuardDecisionResponse, dependencies=[Depends(verify_api_key)])
    def guard_pre(req: PreGuardRequest) -> GuardDecisionResponse:
        return engine.check_prompt(req.text, request_id=req.request_id, metadata=req.metadata)

    @app.post("/v1/guard/tool-call", response_model=GuardDecisionResponse, dependencies=[Depends(verify_api_key)])
    def guard_tool_call(req: ToolCallRequest) -> GuardDecisionResponse:
        return engine.check_tool_call(
            req.tool_name,
            req.arguments,
            request_id=req.request_id,
            metadata=req.metadata,
        )

    @app.post("/v1/guard/post", response_model=GuardDecisionResponse, dependencies=[Depends(verify_api_key)])
    def guard_post(req: PostGuardRequest) -> GuardDecisionResponse:
        return engine.check_output(req.text, request_id=req.request_id, metadata=req.metadata)

    @app.post("/v1/proxy/chat", response_model=ProxyChatResponse, dependencies=[Depends(verify_api_key)])
    async def proxy_chat(req: ProxyChatRequest) -> JSONResponse:
        untrusted_text = "\n".join(m.content for m in req.messages if m.role in UNTRUSTED_ROLES)
        pre = engine.check_prompt(untrusted_text, request_id=req.request_id, metadata=req.metadata)

        if not pre.allowed:
            blocked = ProxyChatResponse(
                request_id=pre.request_id,
                decision=pre.decision,
                allowed=False,
                model=req.model,
                content=None,
                pre_check=pre,
                post_check=None,
            )
            return JSONResponse(status_code=403, content=blocked.model_dump())

        try:
            raw_output = await call_upstream(req.model, req.messages)
        except (httpx.HTTPError, ValueError, KeyError, IndexError) as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "error": "upstream_error",
                    "detail": f"Upstream LLM request failed: {exc.__class__.__name__}",
                    "request_id": pre.request_id,
                },
            )

        post = engine.check_output(raw_output, request_id=pre.request_id, metadata=req.metadata)
        final_content = None if not post.allowed else (post.sanitized_text or raw_output)
        decision = post.decision if post.decision != "allow" else pre.decision

        body = ProxyChatResponse(
            request_id=pre.request_id,
            decision=decision,
            allowed=post.allowed,
            model=req.model,
            content=final_content,
            pre_check=pre,
            post_check=post,
        )
        return JSONResponse(status_code=200 if post.allowed else 403, content=body.model_dump())

    return app


app = create_app()
