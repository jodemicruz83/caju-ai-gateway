"""POST /v1/guardrail — Community contract (same handler as /v1/scan)."""

from tests.conftest import auth_headers, client


def test_v1_guardrail_masks_cpf_and_email(tenant_app_key: str) -> None:
    response = client.post(
        "/v1/guardrail",
        json={
            "texts": [
                "Olá, meu CPF é 529.982.247-25 e meu email é cliente@exemplo.com."
            ],
            "input_type": "request",
            "model": "fake-llm",
            "additional_provider_specific_params": {
                "tenant_id": "default",
                "app_id": "guardrail-route-test",
                "model": "fake-llm",
            },
        },
        headers=auth_headers(tenant_app_key),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["action"] == "GUARDRAIL_INTERVENED"
    texts = body.get("texts") or []
    assert texts
    joined = "\n".join(texts)
    assert "529.982.247-25" not in joined
    assert "cliente@exemplo.com" not in joined
    assert "<BR_CPF>" in joined or "<EMAIL_ADDRESS>" in joined