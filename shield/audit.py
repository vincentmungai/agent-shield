from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import GuardDecisionResponse


class AuditLogger:
    def __init__(self, log_path: str | Path | None = None, log_all: bool = False) -> None:
        self._path = Path(log_path) if log_path else None
        self._log_all = log_all
        self._lock = threading.Lock()
        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def path(self) -> Path | None:
        return self._path

    def record(self, decision: GuardDecisionResponse, metadata: dict[str, Any] | None = None) -> None:
        if not self._path:
            return
        if not self._log_all and decision.decision == "allow":
            return

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "request_id": decision.request_id,
            "stage": decision.stage,
            "decision": decision.decision,
            "allowed": decision.allowed,
            "latency_ms": decision.latency_ms,
            "classifier_score": decision.classifier_score,
            "violations": [v.model_dump() for v in decision.violations],
            "metadata": metadata or {},
        }
        line = json.dumps(event, separators=(",", ":")) + "\n"
        with self._lock:
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(line)
