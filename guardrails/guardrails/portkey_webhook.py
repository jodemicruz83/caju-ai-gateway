"""Portkey Gateway (default.webhook) adapter for Caju Guardrails."""

from __future__ import annotations

import copy
from typing import Any, Literal, NamedTuple

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from guardrails.tenancy.auth import AuthContext, authenticate_api_key_request


def _api_key_auth(request: Request) -> AuthContext:
    return authenticate_api_key_request(request)

router = APIRouter(tags=["portkey"])


class _TextSlot(NamedTuple):
    """Mutable reference into a message/choice content tree."""

    kind: Literal["msg_str", "msg_part", "choice_str", "choice_part", "fallback"]
    container: dict[str, Any]
    key: str
    index: int | None = None


class PortkeyHookPayload(BaseModel):
    model_config = ConfigDict(extra="allow")

    eventType: Literal["beforeRequestHook", "afterRequestHook"]
    request: dict[str, Any] | None = None
    response: dict[str, Any] | None = None
    provider: str | None = None
    requestType: str | None = None
    metadata: dict[str, Any] | None = None


class PortkeyWebhookResponse(BaseModel):
    verdict: bool
    transformedData: dict[str, Any] | None = None
    data: dict[str, Any] = Field(default_factory=dict)


def _read_slot(slot: _TextSlot) -> str:
    if slot.kind == "fallback":
        val = slot.container.get(slot.key)
        return val if isinstance(val, str) else ""
    if slot.kind in ("msg_str", "choice_str"):
        val = slot.container.get("content")
        return val if isinstance(val, str) else ""
    if slot.kind in ("msg_part", "choice_part"):
        val = slot.container.get(slot.key)
        return val if isinstance(val, str) else ""
    return ""


def _write_slot(slot: _TextSlot, text: str) -> None:
    if slot.kind == "fallback":
        slot.container[slot.key] = text
        return
    if slot.kind in ("msg_str", "choice_str"):
        slot.container["content"] = text
        return
    if slot.kind in ("msg_part", "choice_part"):
        slot.container[slot.key] = text


def _extract_before_request(payload: PortkeyHookPayload) -> tuple[list[str], dict[str, Any] | None, list[_TextSlot]]:
    req = payload.request or {}
    root_json = req.get("json")
    if not isinstance(root_json, dict):
        root_json = None
    slots: list[_TextSlot] = []
    texts: list[str] = []

    messages = root_json.get("messages") if root_json else None
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                texts.append(content)
                slots.append(_TextSlot("msg_str", msg, "content"))
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        texts.append(str(part.get("text") or ""))
                        slots.append(_TextSlot("msg_part", part, "text"))

    if not texts and root_json is not None:
        inp = root_json.get("input")
        if isinstance(inp, str) and inp:
            texts.append(inp)
            slots.append(_TextSlot("fallback", root_json, "input"))

    if not texts:
        plain = req.get("text")
        if isinstance(plain, str) and plain:
            texts.append(plain)
            if root_json is None:
                root_json = {}
            if not root_json.get("input"):
                root_json["input"] = plain
            slots.append(_TextSlot("fallback", root_json, "input"))

    return texts, root_json, slots


def _extract_after_response(payload: PortkeyHookPayload) -> tuple[list[str], dict[str, Any] | None, list[_TextSlot]]:
    resp = payload.response or {}
    root_json = resp.get("json")
    if not isinstance(root_json, dict):
        root_json = None
    slots: list[_TextSlot] = []
    texts: list[str] = []

    choices = root_json.get("choices") if root_json else None
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue
            content = message.get("content")
            if isinstance(content, str):
                texts.append(content)
                slots.append(_TextSlot("choice_str", message, "content"))
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        texts.append(str(part.get("text") or ""))
                        slots.append(_TextSlot("choice_part", part, "text"))

    if not texts:
        plain = resp.get("text")
        if isinstance(plain, str) and plain:
            texts.append(plain)
            if root_json is None:
                root_json = {}
            slots.append(_TextSlot("fallback", root_json, "content"))

    return texts, root_json, slots


def _apply_masked_texts(root_json: dict[str, Any] | None, slots: list[_TextSlot], masked: list[str]) -> dict[str, Any]:
    out = copy.deepcopy(root_json) if root_json is not None else {}
    if not slots:
        return out
    rebuilt: list[_TextSlot] = []
    if out.get("messages") and isinstance(out["messages"], list):
        for msg in out["messages"]:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                rebuilt.append(_TextSlot("msg_str", msg, "content"))
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        rebuilt.append(_TextSlot("msg_part", part, "text"))
    elif out.get("choices") and isinstance(out["choices"], list):
        for choice in out["choices"]:
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue
            content = message.get("content")
            if isinstance(content, str):
                rebuilt.append(_TextSlot("choice_str", message, "content"))
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        rebuilt.append(_TextSlot("choice_part", part, "text"))
    else:
        rebuilt = slots

    use_slots = rebuilt if rebuilt else slots
    for idx, slot in enumerate(use_slots):
        if idx < len(masked):
            _write_slot(slot, masked[idx])
    return out


def _portkey_ok(action: str, **data: object) -> PortkeyWebhookResponse:
    payload = {"action": action, **data}
    return PortkeyWebhookResponse(verdict=True, data=payload)


def _portkey_rate_limited(exc: HTTPException) -> PortkeyWebhookResponse:
    detail = exc.detail if isinstance(exc.detail, dict) else {}
    limit_kind = str(detail.get("limit", "unknown"))
    blocked_reason = f"rate_limit:{limit_kind}"
    return PortkeyWebhookResponse(
        verdict=False,
        data={
            "action": "BLOCKED",
            "blocked_reason": blocked_reason,
            "reason": detail.get("reason", "excessive_consumption"),
            "findings": detail,
        },
    )


def _portkey_block(blocked_reason: str, findings: object) -> PortkeyWebhookResponse:
    return PortkeyWebhookResponse(
        verdict=False,
        data={
            "action": "BLOCKED",
            "blocked_reason": blocked_reason,
            "findings": findings,
        },
    )


def _outcome_to_portkey(
    outcome: Any,
    *,
    event_type: Literal["beforeRequestHook", "afterRequestHook"],
    root_json: dict[str, Any] | None,
    slots: list[_TextSlot],
) -> PortkeyWebhookResponse:
    action = outcome.action
    counts = outcome.masked_entity_count or {}
    findings = {"masked_entity_count": counts}

    if action == "BLOCKED":
        return _portkey_block(outcome.blocked_reason or "policy_violation", findings)

    if action == "GUARDRAIL_INTERVENED":
        masked_texts = outcome.texts or []
        masked_json = _apply_masked_texts(root_json, slots, masked_texts)
        transformed: dict[str, Any] = {}
        if event_type == "beforeRequestHook":
            transformed["request"] = {"json": masked_json}
        else:
            transformed["response"] = {"json": masked_json}
        return PortkeyWebhookResponse(
            verdict=True,
            transformedData=transformed,
            data={
                "action": "GUARDRAIL_INTERVENED",
                "masked_entity_count": counts,
                "findings": findings,
            },
        )

    return _portkey_ok("NONE", masked_entity_count=counts)


@router.post("/v1/portkey/webhook", response_model=PortkeyWebhookResponse)
def portkey_webhook(
    body: PortkeyHookPayload,
    request: Request,
    auth: AuthContext = Depends(_api_key_auth),
) -> PortkeyWebhookResponse:
    from guardrails.app import LiteLLMGuardrailRequest, _run_guardrail

    if body.eventType == "beforeRequestHook":
        texts, root_json, slots = _extract_before_request(body)
        input_type: Literal["request", "response"] = "request"
    else:
        texts, root_json, slots = _extract_after_response(body)
        input_type = "response"

    if not texts:
        return _portkey_ok("NONE")

    meta = body.metadata if isinstance(body.metadata, dict) else {}
    model = str(meta.get("model") or "portkey-gateway")
    gr_body = LiteLLMGuardrailRequest(
        texts=texts,
        input_type=input_type,
        model=model,
        additional_provider_specific_params={"app_id": "portkey-gateway", "model": model},
    )
    try:
        outcome = _run_guardrail(
            gr_body,
            endpoint="/v1/portkey/webhook",
            request=request,
            auth=auth,
        )
    except HTTPException as exc:
        if exc.status_code == 429:
            return _portkey_rate_limited(exc)
        raise
    return _outcome_to_portkey(
        outcome,
        event_type=body.eventType,
        root_json=root_json,
        slots=slots,
    )