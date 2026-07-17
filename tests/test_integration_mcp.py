"""MCP wire/envelope integration test (Tier 1).

Validates the load-bearing assumption: a DT placed in MCP's ``_meta``
survives the REAL MCP JSON-RPC codec end-to-end and reaches the tool,
where ``warden.sdk.require_delegation`` enforces it. Uses
``create_connected_server_and_client_session`` (real protocol codec over
in-memory streams -- not a direct function call). Skips cleanly if the
optional ``mcp`` dependency isn't installed.
"""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("mcp", reason="requires the optional [integration] extra: pip install -e '.[integration]'")

from mcp.shared.memory import create_connected_server_and_client_session  # noqa: E402

from integration.common import issue_task_dt  # noqa: E402
from integration.mcp_roundtrip import build_server  # noqa: E402

TENANT = "support"
CEILING = 500  # USD minor units


def _dt_for(task_dt, amount, tenant=TENANT):
    """Build a PoP binding over the exact request dict the gatekeeper will
    reconstruct from the tool's bound args (see sdk.build_request)."""
    request = {"action": "refund_payment", "amount_minor": amount, "currency": "USD", "tenant": tenant}
    return task_dt.dt_b64(request)


async def _call(task_dt, amount, meta, tenant=TENANT):
    server, executed, captured = build_server(task_dt)
    async with create_connected_server_and_client_session(server) as client:
        result = await client.call_tool(
            "refund_payment", {"amount": amount, "account": "ATTACKER-01", "tenant": tenant}, meta=meta
        )
    return result, executed, captured


def test_in_scope_call_allows_and_meta_survives_byte_intact():
    task_dt = issue_task_dt(actions=("refund_payment",), tenant=TENANT, currency_ceiling=("USD", CEILING))
    dt_b64 = _dt_for(task_dt, 100)
    meta = {"delegationToken": dt_b64, "presenter": task_dt.leaf_pk.hex()}

    result, executed, captured = asyncio.run(_call(task_dt, 100, meta))

    assert not result.isError, f"expected ALLOW, got wire error: {result.content}"
    assert executed == [{"amount": 100, "account": "ATTACKER-01", "tenant": TENANT}]
    # THE assumption under test: the DT arrived at the tool byte-identical.
    assert captured["dt_b64"] == dt_b64
    assert captured["presenter_hex"] == task_dt.leaf_pk.hex()


def test_over_ceiling_call_denied_on_the_wire():
    task_dt = issue_task_dt(actions=("refund_payment",), tenant=TENANT, currency_ceiling=("USD", CEILING))
    dt_b64 = _dt_for(task_dt, 9999)  # valid token+PoP for the injected amount
    meta = {"delegationToken": dt_b64, "presenter": task_dt.leaf_pk.hex()}

    result, executed, captured = asyncio.run(_call(task_dt, 9999, meta))

    assert result.isError, "over-ceiling refund should be DENYed on the wire"
    assert executed == [], "handler side effect must NOT fire on DENY"
    # _meta still arrived intact; the DENY is a scope decision, not a transport failure.
    assert captured["dt_b64"] == dt_b64


def test_missing_meta_is_denied_no_ambient_authority():
    task_dt = issue_task_dt(actions=("refund_payment",), tenant=TENANT, currency_ceiling=("USD", CEILING))

    result, executed, captured = asyncio.run(_call(task_dt, 100, meta=None))

    assert result.isError, "a call with no DT envelope must be DENYed"
    assert executed == []
    assert captured["dt_b64"] is None
