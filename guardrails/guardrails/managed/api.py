"""REST API for managed guardrails: CRUD, YAML words upload/export and playground test."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from guardrails.managed import patterns as pat
from guardrails.managed.apply import run_managed
from guardrails.managed.schemas import (
    MAX_WORDS,
    PII_ENTITIES,
    PROVIDERS,
    GuardrailIn,
    WordEntry,
)
from guardrails.managed.store import DuplicateName, NotFound, guardrail_store, public
from guardrails.tenancy.auth import AuthContext
from guardrails.tenancy.deps import manage_auth, scoped_tenant
from guardrails.tenancy.store import tenancy_store

MAX_YAML_BYTES = 1_000_000
MAX_TEST_CHARS = 50_000

router = APIRouter(prefix="/api/guardrails", tags=["guardrails"])


def _pii_engine():
    from guardrails.app import engine  # late import: app imports this router

    return engine._pii


def _audit(auth: AuthContext, action: str, resource_type: str, resource_id: str, tenant_id: str) -> None:
    tenancy_store.audit(
        tenant_id=tenant_id,
        key_prefix=auth.key_prefix,
        role=auth.role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
    )


class WordsUpload(BaseModel):
    content: str = Field(max_length=MAX_YAML_BYTES)


class TestRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    guardrails: List[str] = Field(min_length=1, max_length=50)
    text: Optional[str] = Field(default=None, max_length=MAX_TEST_CHARS)
    texts: Optional[List[str]] = None
    input_type: str = "request"


def _item_line(content: str, idx: int) -> Optional[int]:
    seen = 0
    for n, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("- ") or stripped == "-":
            seen += 1
            if seen == idx:
                return n
    return None


def _validation_detail(exc: ValidationError) -> List[Dict[str, Any]]:
    return [
        {"loc": [str(p) for p in e["loc"]], "msg": str(e["msg"]).removeprefix("Value error, ")}
        for e in exc.errors()
    ]


def _parse(body: Dict[str, Any]) -> GuardrailIn:
    try:
        return GuardrailIn.model_validate(body)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=_validation_detail(exc)) from exc


@router.get("")
def list_guardrails(scope: Tuple[AuthContext, str] = Depends(scoped_tenant)) -> Dict[str, Any]:
    _, tid = scope
    return {"guardrails": [public(g) for g in guardrail_store.list(tid)]}


managed_alias_router = APIRouter(prefix="/api/managed/guardrails", tags=["guardrails"])


@managed_alias_router.get("")
def list_managed_guardrails(
    scope: Tuple[AuthContext, str] = Depends(scoped_tenant),
) -> Dict[str, Any]:
    """Alias of GET /api/guardrails kept for portal clients."""
    _, tid = scope
    return {"guardrails": [public(g) for g in guardrail_store.list(tid)]}


@router.get("/meta")
def meta(_auth: AuthContext = Depends(manage_auth)) -> Dict[str, Any]:
    return {
        "providers": PROVIDERS,
        "modes": ["pre_call", "post_call", "during_call", "logging_only"],
        "patterns": pat.catalog(),
        "pii_entities": PII_ENTITIES,
    }


@router.get("/export")
def export_yaml(scope: Tuple[AuthContext, str] = Depends(scoped_tenant)) -> Response:
    auth, tid = scope
    doc = {
        "guardrails": [
            {
                "guardrail_name": g["name"],
                "id": g["id"],
                "provider": g["provider"],
                "mode": g["mode"],
                "always_on": g["always_on"],
                "config": g["config"],
            }
            for g in guardrail_store.list(tid)
        ]
    }
    text = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, default_flow_style=False)
    _audit(auth, "export", "guardrails", tid, tid)
    return Response(
        text,
        media_type="application/x-yaml; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="caju-guardrails.yaml"'},
    )


@router.post("/words/upload")
def upload_words(body: WordsUpload, _auth: AuthContext = Depends(manage_auth)) -> Dict[str, Any]:
    try:
        doc = yaml.safe_load(body.content)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark is not None else ""
        problem = getattr(exc, "problem", None) or "invalid syntax"
        raise HTTPException(status_code=422, detail=f"invalid YAML{where}: {problem}") from exc
    items = doc.get("blocked_words", doc.get("words")) if isinstance(doc, dict) else doc
    if not isinstance(items, list):
        raise HTTPException(
            status_code=422,
            detail="expected a list under 'blocked_words' (each item with keyword, action, and description)",
        )
    if len(items) > MAX_WORDS:
        raise HTTPException(status_code=422, detail=f"maximum of {MAX_WORDS} words per file")
    words: List[Dict[str, Any]] = []
    for idx, item in enumerate(items, start=1):
        if isinstance(item, str):
            item = {"keyword": item}
        if not isinstance(item, dict):
            raise HTTPException(status_code=422, detail=f"item {idx}: invalid format")
        raw_action = str(item.get("action", "BLOCK")).strip().upper()
        try:
            entry = WordEntry(
                word=str(item.get("keyword", item.get("word", ""))),
                action=raw_action,  # type: ignore[arg-type]
                description=item.get("description"),
            )
        except ValidationError as exc:
            msg = _validation_detail(exc)[0]["msg"]
            line = _item_line(body.content, idx)
            where = f", line {line}" if line else ""
            raise HTTPException(status_code=422, detail=f"item {idx}{where}: {msg}") from exc
        words.append(entry.model_dump())
    return {"words": words, "count": len(words)}


@router.post("/test")
def test_guardrails(
    body: TestRequest,
    scope: Tuple[AuthContext, str] = Depends(scoped_tenant),
) -> Dict[str, Any]:
    _, tid = scope
    if body.input_type not in ("request", "response"):
        raise HTTPException(status_code=422, detail="input_type must be request or response")
    texts = body.texts if body.texts is not None else [body.text or ""]
    try:
        selected = guardrail_store.resolve(tid, body.guardrails)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"guardrail not found: {exc.args[0]}") from exc
    started = time.perf_counter()
    selected = [g for g in selected if g["provider"] != "caju_limits"] or selected
    out = run_managed(selected, texts, body.input_type, _pii_engine(), tenant_id=tid)
    latency = (time.perf_counter() - started) * 1000
    result_texts = out.texts if out.action != "BLOCKED" else None
    payload: Dict[str, Any] = {
        "action": out.action,
        "blocked_reason": out.blocked_reason,
        "texts": result_texts,
        "masked_entity_count": out.entity_counts,
        "entity_actions": out.entity_actions,
        "data_regime": out.data_regime,
        "guardrail": (
            {"id": out.deciding.id, "name": out.deciding.name}
            if out.deciding and out.action != "NONE"
            else None
        ),
        "rule": out.deciding.rule if out.deciding and out.action == "BLOCKED" else None,
        "input_type": body.input_type,
        "chars": sum(len(t) for t in out.texts) if result_texts is not None else 0,
        "latency_ms": round(latency, 2),
        "results": [r.public() for r in out.runs],
    }
    return payload


@router.post("", status_code=201)
def create_guardrail(
    body: Dict[str, Any],
    scope: Tuple[AuthContext, str] = Depends(scoped_tenant),
) -> Dict[str, Any]:
    auth, tid = scope
    data = _parse(body)
    try:
        g = guardrail_store.create(tid, data.name, data.provider, data.mode, data.always_on, data.config)
    except DuplicateName as exc:
        raise HTTPException(status_code=409, detail=f"a guardrail named '{data.name}' already exists") from exc
    _audit(auth, "create", "guardrail", g["id"], tid)
    return public(g)


@router.get("/{gid}")
def get_guardrail(gid: str, scope: Tuple[AuthContext, str] = Depends(scoped_tenant)) -> Dict[str, Any]:
    _, tid = scope
    g = guardrail_store.get(tid, gid)
    if g is None:
        raise HTTPException(status_code=404, detail="guardrail not found")
    return public(g)


class AlwaysOnPatch(BaseModel):
    always_on: bool


@router.patch("/{gid}/always-on")
def patch_guardrail_always_on(
    gid: str,
    body: AlwaysOnPatch,
    scope: Tuple[AuthContext, str] = Depends(scoped_tenant),
) -> Dict[str, Any]:
    auth, tid = scope
    g = guardrail_store.get(tid, gid)
    if g is None:
        raise HTTPException(status_code=404, detail="guardrail not found")
    try:
        updated = guardrail_store.update(
            tid,
            gid,
            g["name"],
            g["provider"],
            g["mode"],
            body.always_on,
            g["config"],
        )
    except NotFound as exc:
        raise HTTPException(status_code=404, detail="guardrail not found") from exc
    _audit(auth, "update", "guardrail", gid, tid)
    return public(updated)


@router.put("/{gid}")
def update_guardrail(
    gid: str,
    body: Dict[str, Any],
    scope: Tuple[AuthContext, str] = Depends(scoped_tenant),
) -> Dict[str, Any]:
    auth, tid = scope
    data = _parse(body)
    try:
        g = guardrail_store.update(tid, gid, data.name, data.provider, data.mode, data.always_on, data.config)
    except NotFound as exc:
        raise HTTPException(status_code=404, detail="guardrail not found") from exc
    except DuplicateName as exc:
        raise HTTPException(status_code=409, detail=f"a guardrail named '{data.name}' already exists") from exc
    _audit(auth, "update", "guardrail", gid, tid)
    return public(g)


@router.delete("/{gid}")
def delete_guardrail(
    gid: str,
    scope: Tuple[AuthContext, str] = Depends(scoped_tenant),
) -> Dict[str, Any]:
    auth, tid = scope
    try:
        guardrail_store.delete(tid, gid)
    except NotFound as exc:
        raise HTTPException(status_code=404, detail="guardrail not found") from exc
    _audit(auth, "delete", "guardrail", gid, tid)
    return {"deleted": gid}