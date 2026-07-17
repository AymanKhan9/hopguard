"""A2A wire/envelope integration test (Tier 1).

Validates the load-bearing assumption for A2A: a DT placed in
``message.metadata`` survives the REAL a2a-sdk JSON-RPC codec end-to-end
(driven over real HTTP via ``httpx.ASGITransport`` against the real ASGI
app) and reaches the ``AgentExecutor``, where ``require_delegation``
enforces it. Skips cleanly if the optional deps aren't installed.
"""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("a2a", reason="requires the optional [integration] extra: pip install -e '.[integration]'")
httpx = pytest.importorskip("httpx")

from integration.a2a_roundtrip import (  # noqa: E402
    RPC_URL,
    VERSION_HEADER,
    VERSION_VALUE,
    build_app,
    build_send_message_body,
)
from integration.common import issue_task_dt  # noqa: E402

TENANT = "support"
CEILING = 500


def _dt_for(task_dt, amount, tenant=TENANT):
    request = {"action": "refund_payment", "amount_minor": amount, "currency": "USD", "tenant": tenant}
    return task_dt.dt_b64(request)


async def _post(app, body):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.post(RPC_URL, json=body, headers={VERSION_HEADER: VERSION_VALUE})
    return resp


def _send(task_dt, amount, dt_b64, presenter_hex, tenant=TENANT):
    app, executed, captured = build_app(task_dt)
    body = build_send_message_body("refund_payment", amount, "ATTACKER-01", tenant, dt_b64, presenter_hex)
    resp = asyncio.run(_post(app, body))
    return resp, executed, captured


def test_in_scope_call_allows_and_metadata_survives_byte_intact():
    task_dt = issue_task_dt(actions=("refund_payment",), tenant=TENANT, currency_ceiling=("USD", CEILING))
    dt_b64 = _dt_for(task_dt, 100)
    resp, executed, captured = _send(task_dt, 100, dt_b64, task_dt.leaf_pk.hex())

    assert resp.status_code == 200, resp.text
    assert "error" not in resp.json(), f"expected ALLOW, got: {resp.json().get('error')}"
    assert executed == [{"amount": 100, "account": "ATTACKER-01", "tenant": TENANT}]
    # THE assumption under test: metadata.dt arrived at the executor byte-intact.
    assert captured["metadata"].get("dt") == dt_b64
    assert captured["metadata"].get("presenter") == task_dt.leaf_pk.hex()


def test_over_ceiling_call_denied_on_the_wire():
    task_dt = issue_task_dt(actions=("refund_payment",), tenant=TENANT, currency_ceiling=("USD", CEILING))
    dt_b64 = _dt_for(task_dt, 9999)
    resp, executed, captured = _send(task_dt, 9999, dt_b64, task_dt.leaf_pk.hex())

    assert resp.status_code == 200, resp.text
    assert "error" in resp.json(), "over-ceiling refund should surface as a JSON-RPC error"
    assert executed == [], "handler side effect must NOT fire on DENY"
    assert captured["metadata"].get("dt") == dt_b64  # transport delivered it; scope denied it


def test_missing_metadata_is_denied_no_ambient_authority():
    task_dt = issue_task_dt(actions=("refund_payment",), tenant=TENANT, currency_ceiling=("USD", CEILING))
    resp, executed, captured = _send(task_dt, 100, dt_b64=None, presenter_hex=None)

    assert resp.status_code == 200, resp.text
    assert "error" in resp.json(), "a message with no DT metadata must be DENYed"
    assert executed == []
