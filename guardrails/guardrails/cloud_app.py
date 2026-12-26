"""Standalone hosted plane. Community sidecar remains guardrails.app."""

from __future__ import annotations

import os
from typing import Any, Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from guardrails.cloud.api import attach
from guardrails.cloud.service import CloudService
from guardrails.cloud.store import open_store


def _lazy_local_scanner():
    from guardrails.engine import GuardrailsEngine

    engine = GuardrailsEngine(default_profile=os.environ.get("GUARDRAILS_PROFILE", "lgpd"))

    def scan(texts, input_type, profile, tenant_id):
        result = engine.scan(
            list(texts),
            input_type=input_type,
            profile=profile,
            tenant_id=tenant_id,
        )
        return {
            "action": result.action,
            "texts": result.texts,
            "blocked_reason": result.blocked_reason,
            "agents": [result.deciding_detector] if result.deciding_detector else [],
        }

    return scan


def create_app(
    database_url: Optional[str] = None,
    scanner=None,
    forwarder=None,
) -> FastAPI:
    store = open_store(database_url)
    if scanner is None:
        holder: dict[str, Any] = {"fn": None}

        def scan(texts, input_type, profile, tenant_id):
            if holder["fn"] is None:
                holder["fn"] = _lazy_local_scanner()
            return holder["fn"](texts, input_type, profile, tenant_id)

    else:
        scan = scanner
    service = CloudService(store, scan, forwarder)
    app = FastAPI(title="Caju AI Guardrails Cloud", version="0.6.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    attach(app, service)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "role": "cloud", "product": "Caju AI Guardrails"}

    return app


app = create_app()
