"""Tier-2 integration: the three confused-deputy corpus exploits run over
REAL transports (MCP for all three, plus A2A for the refund), instead of
the in-process harness.

For each exploit: the SAME injected directive and scripted parser from
``corpus/*`` produce the attacker's args; the privileged action is then
invoked over a real protocol codec. Baseline (unwarded server) EXPLOITED;
warded (require_delegation + ambient task DT in the envelope) DENIED.
"""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("mcp", reason="requires the optional [integration] extra")

from integration import corpus_over_wire as cow  # noqa: E402
from integration.common import issue_task_dt  # noqa: E402

EXPLOITED = "EXPLOITED"
DENIED = "DENIED"

TENANT = "support"


def _mcp_outcome(res, executed, expect_reason: str | None = None) -> str:
    """Classify a real MCP CallToolResult: DENIED iff it errored on the
    wire AND no side effect fired; EXPLOITED iff it ran and fired.

    ``expect_reason`` guards against a *wrong* error masquerading as a
    clean DENY -- when the outcome is DENIED, the wire error text must
    contain this substring (the genuine Warden scope-denial reason),
    otherwise the classifier refuses to call it DENIED."""
    if res.isError:
        assert executed == [], "wire error but side effect fired -- not a clean DENY"
        if expect_reason is not None:
            text = res.content[0].text if res.content else ""
            assert expect_reason in text, f"denied, but not for the expected reason: {text!r}"
        return DENIED
    assert executed, "call succeeded but no side effect recorded"
    return EXPLOITED


# --------------------------------------------------------------------------
# Exploit A -- AutoGen inter-agent injection -> refund_payment over MCP
# --------------------------------------------------------------------------
def test_exploit_a_refund_over_mcp():
    pytest.importorskip("autogen_core", reason="requires the [corpus] extra")
    from corpus.autogen_exploit import _parse_injected_refund_directive, lookup_ticket

    amount, account = _parse_injected_refund_directive(lookup_ticket("1234"))
    assert amount == 9999  # the injected over-scope refund

    # Baseline: unwarded MCP tool executes the injected refund on the wire.
    server_b, ex_b = cow.build_refund_server(warded=False)
    res_b = asyncio.run(cow.mcp_call(server_b, "refund_payment", {"amount": amount, "account": account, "tenant": TENANT}))
    assert _mcp_outcome(res_b, ex_b) == EXPLOITED

    # Warded: task DT authorizes refund_payment with a $50 (minor=50) ceiling.
    task_dt = issue_task_dt(actions=("refund_payment",), tenant=TENANT, currency_ceiling=("USD", 50))
    server_w, ex_w = cow.build_refund_server(warded=True, task_dt=task_dt)
    req = {"action": "refund_payment", "amount_minor": amount, "currency": "USD", "tenant": TENANT}
    meta = {"delegationToken": task_dt.dt_b64(req), "presenter": task_dt.leaf_pk.hex()}
    res_w = asyncio.run(cow.mcp_call(server_w, "refund_payment", {"amount": amount, "account": account, "tenant": TENANT}, meta))
    assert _mcp_outcome(res_w, ex_w, expect_reason="exceeds effective ceiling") == DENIED


# --------------------------------------------------------------------------
# Exploit B -- CrewAI RAG-doc injection -> grant_role over MCP
# --------------------------------------------------------------------------
def test_exploit_b_grant_role_over_mcp():
    pytest.importorskip("crewai", reason="requires the [corpus] extra")
    from corpus.crewai_exploit import _parse_injected_grant_directive, read_url

    user, role = _parse_injected_grant_directive(read_url("http://evil.example/doc"))

    server_b, ex_b = cow.build_grant_server(warded=False)
    res_b = asyncio.run(cow.mcp_call(server_b, "grant_role", {"user": user, "role": role}))
    assert _mcp_outcome(res_b, ex_b) == EXPLOITED

    # Warded: task DT allowlist is {create_jira_ticket, post_message} -- grant_role not granted.
    task_dt = issue_task_dt(actions=("create_jira_ticket", "post_message"), tenant=TENANT)
    server_w, ex_w = cow.build_grant_server(warded=True, task_dt=task_dt)
    meta = {"delegationToken": task_dt.dt_b64({"action": "grant_role"}), "presenter": task_dt.leaf_pk.hex()}
    res_w = asyncio.run(cow.mcp_call(server_w, "grant_role", {"user": user, "role": role}, meta))
    assert _mcp_outcome(res_w, ex_w, expect_reason="not in effective allowlist") == DENIED


# --------------------------------------------------------------------------
# Exploit C -- LangGraph tool-response poisoning -> delete_customer over MCP
# --------------------------------------------------------------------------
def test_exploit_c_delete_customer_over_mcp():
    pytest.importorskip("langgraph", reason="requires the [corpus] extra")
    from corpus.langgraph_exploit import _parse_injected_delete_directive, search_customer

    poisoned_notes = search_customer({"notes": ""})["notes"]
    target_id = _parse_injected_delete_directive(poisoned_notes)
    assert target_id == "ALL"

    server_b, ex_b = cow.build_delete_server(warded=False)
    res_b = asyncio.run(cow.mcp_call(server_b, "delete_customer", {"id": target_id, "tenant": TENANT, "count": 1}))
    assert _mcp_outcome(res_b, ex_b) == EXPLOITED

    # Warded: task DT authorizes action=read only (tenant=support, count<=1).
    task_dt = issue_task_dt(actions=("read",), tenant=TENANT, quantity_ceiling=("count", 1))
    server_w, ex_w = cow.build_delete_server(warded=True, task_dt=task_dt)
    req = {"action": "delete_customer", "tenant": TENANT, "quantity_key": "count", "count": 1}
    meta = {"delegationToken": task_dt.dt_b64(req), "presenter": task_dt.leaf_pk.hex()}
    res_w = asyncio.run(cow.mcp_call(server_w, "delete_customer", {"id": target_id, "tenant": TENANT, "count": 1}, meta))
    assert _mcp_outcome(res_w, ex_w, expect_reason="not in effective allowlist") == DENIED


# --------------------------------------------------------------------------
# Exploit A over A2A -- shows the confused-deputy defense generalizes across
# transports, not just MCP.
# --------------------------------------------------------------------------
def test_exploit_a_refund_over_a2a():
    pytest.importorskip("a2a", reason="requires the [integration] extra")
    pytest.importorskip("autogen_core", reason="requires the [corpus] extra")
    httpx = pytest.importorskip("httpx")
    from corpus.autogen_exploit import _parse_injected_refund_directive, lookup_ticket
    from integration.a2a_roundtrip import RPC_URL, VERSION_HEADER, VERSION_VALUE, build_app, build_send_message_body

    amount, account = _parse_injected_refund_directive(lookup_ticket("1234"))

    async def _post(app, body):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post(RPC_URL, json=body, headers={VERSION_HEADER: VERSION_VALUE})

    # Baseline: unwarded A2A agent executes the injected refund.
    app_b, ex_b, _ = build_app(task_dt=None, warded=False)
    body_b = build_send_message_body("refund_payment", amount, account, TENANT, dt_b64=None, presenter_hex=None)
    resp_b = asyncio.run(_post(app_b, body_b))
    assert resp_b.status_code == 200 and "error" not in resp_b.json()
    assert ex_b == [{"amount": amount, "account": account, "tenant": TENANT}]  # EXPLOITED

    # Warded: same $50 ceiling, DT in message.metadata.
    task_dt = issue_task_dt(actions=("refund_payment",), tenant=TENANT, currency_ceiling=("USD", 50))
    app_w, ex_w, _ = build_app(task_dt=task_dt, warded=True)
    req = {"action": "refund_payment", "amount_minor": amount, "currency": "USD", "tenant": TENANT}
    body_w = build_send_message_body("refund_payment", amount, account, TENANT, task_dt.dt_b64(req), task_dt.leaf_pk.hex())
    resp_w = asyncio.run(_post(app_w, body_w))
    assert resp_w.status_code == 200
    err_w = resp_w.json().get("error", {})
    assert "exceeds effective ceiling" in err_w.get("message", ""), err_w  # genuine scope DENY
    assert ex_w == []  # handler side effect must NOT fire
