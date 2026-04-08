from __future__ import annotations

import os

import httpx

from .models import ChatMessage


async def call_upstream(model: str, messages: list[ChatMessage]) -> str:
    base_url = os.getenv("UPSTREAM_LLM_URL", "").strip()
    api_key = os.getenv("UPSTREAM_API_KEY", "").strip()

    if not base_url:
        last_user = next((m.content for m in reversed(messages) if m.role == "user"), "")
        return f"[demo-echo:{model}] {last_user}"

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    payload = {
        "model": model,
        "messages": [m.model_dump() for m in messages],
    }
    async with httpx.AsyncClient(timeout=30.0) as client:
        res = await client.post(f"{base_url.rstrip('/')}/chat/completions", json=payload, headers=headers)
        res.raise_for_status()
        data = res.json()
        return str(data["choices"][0]["message"]["content"])
