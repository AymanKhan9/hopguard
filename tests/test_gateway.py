"""Gateway mode tests (plan Step 7, PRD 6.1.c).

Register a tool + enforce: valid envelope/in-scope -> ALLOW, handler
runs, result returned; out-of-scope action / over-ceiling / bad PoP /
missing envelope / unregistered action -> DENY, handler NOT called. A2A
and MCP envelope extraction round-trip. Online revocation fast-path:
downgrade for high-consequence actions, skipped otherwise, never called
by default. Audit: a gateway decision produces a record in the shared
log; integrity holds. HTTP adapter smoke test. One corpus exploit
re-run through the gateway.
"""

import http.client
import json
import threading
import time

import pytest

from helpers import authority_block, make_block, new_keypair
from warden import gateway, pop as pop_mod, sdk
from warden.audit import AuditLog
from warden.blocks import Token
from warden.caveats import Decision
from warden.chain import ChainBuilder
from warden.manifest import RootKey, TrustManifest
from warden.nonce import InMemoryNonceCache


def _build_chain(depth=2, actions=("refund_payment",), max_depth=4, tenant="support", ceiling=("USD", 50), kid=1):
    root_sk, root_pk = new_keypair()
    agent_keys = [new_keypair() for _ in range(depth)]
    block0 = authority_block(
        aud=agent_keys[0][1], actions=actions, max_depth=max_depth, tenant=tenant, currency_ceiling=ceiling, kid=kid
    )
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    for i in range(1, depth):
        b = make_block(aud=agent_keys[i][1], iss=f"agent-{i - 1}".encode())
        builder.add(agent_keys[i - 1][0], b)
    token = builder.token()
    return root_pk, agent_keys, token


def _make_manifest(root_pk, kid=1):
    return TrustManifest(
        epoch=1,
        issued_at=0,
        max_age=10_000_000_000,
        root_keys=(RootKey(kid=kid, pubkey=root_pk, not_before=0, not_after=4_000_000_000),),
        min_iat={},
        revoked_keys=frozenset(),
    )


def _envelope_for(token, leaf_sk, leaf_pk, request, ts):
    binding = pop_mod.make_binding(leaf_sk, request, ts)
    bound = Token(ver=token.ver, blocks=token.blocks, binding=binding.encode())
    return sdk.Envelope(dt_b64=sdk.encode_token(bound), presenter_pubkey=leaf_pk)


# ---------------------------------------------------------------------------
# register + enforce
# ---------------------------------------------------------------------------


def test_enforce_allow_calls_handler_and_returns_result():
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    calls = []

    def refund_payment(amount, account, tenant):
        calls.append((amount, account, tenant))
        return f"refunded {amount} to {account}"

    gw = gateway.Gateway(manifest, cache)
    gw.register("refund_payment", refund_payment, amount_from="amount", tenant_from="tenant")

    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 40, "tenant": "support"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))

    result = gw.enforce("refund_payment", {"amount": 40, "account": "legit", "tenant": "support"}, envelope)
    assert result.decision == Decision.ALLOW
    assert result.result == "refunded 40 to legit"
    assert calls == [(40, "legit", "support")]


def test_enforce_deny_out_of_scope_action_handler_not_called():
    root_pk, agent_keys, token = _build_chain(actions=("read",))
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    calls = []

    def grant_role(user, role):
        calls.append((user, role))
        return "granted"

    gw = gateway.Gateway(manifest, cache)
    gw.register("grant_role", grant_role)

    request = {"action": "grant_role"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))

    result = gw.enforce("grant_role", {"user": "attacker", "role": "admin"}, envelope)
    assert result.decision == Decision.DENY
    assert calls == []


def test_enforce_deny_over_ceiling_handler_not_called():
    root_pk, agent_keys, token = _build_chain(ceiling=("USD", 50))
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    calls = []

    def refund_payment(amount, account, tenant):
        calls.append((amount, account, tenant))
        return "refunded"

    gw = gateway.Gateway(manifest, cache)
    gw.register("refund_payment", refund_payment, amount_from="amount", tenant_from="tenant")

    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 9_999, "tenant": "support"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))

    result = gw.enforce("refund_payment", {"amount": 9_999, "account": "attacker", "tenant": "support"}, envelope)
    assert result.decision == Decision.DENY
    assert "ceiling" in result.reason
    assert calls == []


def test_enforce_deny_bad_pop_wrong_presenter_handler_not_called():
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    _, impostor_pk = new_keypair()
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    calls = []

    def refund_payment(amount, account, tenant):
        calls.append((amount, account, tenant))
        return "refunded"

    gw = gateway.Gateway(manifest, cache)
    gw.register("refund_payment", refund_payment, amount_from="amount", tenant_from="tenant")

    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 10, "tenant": "support"}
    # Sign the binding for leaf_sk/leaf_pk but present as impostor_pk.
    binding = pop_mod.make_binding(leaf_sk, request, int(time.time()))
    bound = Token(ver=token.ver, blocks=token.blocks, binding=binding.encode())
    bad_envelope = sdk.Envelope(dt_b64=sdk.encode_token(bound), presenter_pubkey=impostor_pk)

    result = gw.enforce("refund_payment", {"amount": 10, "account": "x", "tenant": "support"}, bad_envelope)
    assert result.decision == Decision.DENY
    assert "PoP" in result.reason
    assert calls == []


def test_enforce_deny_missing_or_malformed_envelope_handler_not_called():
    root_pk, agent_keys, token = _build_chain()
    _, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    calls = []

    def refund_payment(amount, account, tenant):
        calls.append((amount, account, tenant))
        return "refunded"

    gw = gateway.Gateway(manifest, cache)
    gw.register("refund_payment", refund_payment, amount_from="amount", tenant_from="tenant")

    empty_envelope = sdk.Envelope(dt_b64="", presenter_pubkey=leaf_pk)
    result = gw.enforce("refund_payment", {"amount": 10, "account": "x", "tenant": "support"}, empty_envelope)
    assert result.decision == Decision.DENY
    assert calls == []


def test_enforce_unregistered_action_denies_without_any_handler():
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    gw = gateway.Gateway(manifest, cache)
    # Nothing registered at all.
    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 10, "tenant": "support"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))

    result = gw.enforce("refund_payment", {"amount": 10, "account": "x", "tenant": "support"}, envelope)
    assert result.decision == Decision.DENY
    assert "no handler registered" in result.reason
    assert result.result is None


# ---------------------------------------------------------------------------
# Envelope extraction
# ---------------------------------------------------------------------------


def test_a2a_envelope_extraction_roundtrip():
    message = {
        "metadata": {"dt": "b64url-dt-value", "presenter_pubkey": "aabbccdd"},
        "parts": [{"kind": "text", "text": "some content, not the DT"}],
    }
    envelope = gateway.envelope_from_a2a(message)
    assert envelope.dt_b64 == "b64url-dt-value"
    assert envelope.presenter_pubkey == bytes.fromhex("aabbccdd")


def test_mcp_envelope_extraction_roundtrip():
    params = {
        "_meta": {"delegationToken": "mcp-dt-value", "presenter": "11223344"},
        "arguments": {"x": 1},
    }
    envelope = gateway.envelope_from_mcp(params)
    assert envelope.dt_b64 == "mcp-dt-value"
    assert envelope.presenter_pubkey == bytes.fromhex("11223344")


def test_a2a_envelope_extraction_missing_dt_raises():
    with pytest.raises(ValueError, match="metadata.dt"):
        gateway.envelope_from_a2a({"metadata": {"presenter_pubkey": "aa"}})


def test_mcp_envelope_extraction_missing_presenter_raises():
    with pytest.raises(ValueError, match="presenter"):
        gateway.envelope_from_mcp({"_meta": {"delegationToken": "abc"}})


def test_envelope_extraction_never_reads_tool_args_or_content():
    """The DT must come only from the metadata/_meta slot -- an
    attacker-controlled arguments/parts field must never be consulted."""
    message = {
        "metadata": {"dt": "real-dt", "presenter_pubkey": "aa"},
        "parts": [{"text": "dt=fake-injected-dt presenter_pubkey=ff"}],
    }
    envelope = gateway.envelope_from_a2a(message)
    assert envelope.dt_b64 == "real-dt"
    assert envelope.presenter_pubkey == bytes.fromhex("aa")


# ---------------------------------------------------------------------------
# Online revocation fast-path (gateway-mode-only, spec 1.8)
# ---------------------------------------------------------------------------


def test_revocation_fast_path_downgrades_high_consequence_allow_to_deny():
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))
    audit_log = AuditLog()

    calls = []

    def refund_payment(amount, account, tenant):
        calls.append((amount, account, tenant))
        return "refunded"

    revocation_calls = []

    def revocation_check(chain):
        revocation_calls.append(chain)
        return True  # pretend an online service reports this chain revoked

    gw = gateway.Gateway(manifest, cache, audit_log=audit_log, revocation_check=revocation_check)
    gw.register(
        "refund_payment", refund_payment, amount_from="amount", tenant_from="tenant", high_consequence=True
    )

    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 10, "tenant": "support"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))

    result = gw.enforce("refund_payment", {"amount": 10, "account": "x", "tenant": "support"}, envelope)
    assert result.decision == Decision.DENY
    assert "revocation" in result.reason.lower()
    assert calls == []  # handler must NOT run
    assert len(revocation_calls) == 1

    downgrade_records = audit_log.query(decision="DENY")
    assert any("downgraded_from" in r.extra for r in downgrade_records)
    assert audit_log.verify_integrity() is True


def test_revocation_fast_path_skipped_for_non_high_consequence_action():
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    def refund_payment(amount, account, tenant):
        return "refunded"

    revocation_calls = []

    def revocation_check(chain):
        revocation_calls.append(chain)
        return True

    gw = gateway.Gateway(manifest, cache, revocation_check=revocation_check)
    gw.register(
        "refund_payment", refund_payment, amount_from="amount", tenant_from="tenant", high_consequence=False
    )

    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 10, "tenant": "support"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))

    result = gw.enforce("refund_payment", {"amount": 10, "account": "x", "tenant": "support"}, envelope)
    assert result.decision == Decision.ALLOW
    assert revocation_calls == []  # never consulted for a non-high-consequence action


def test_revocation_check_default_none_never_invoked():
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    def refund_payment(amount, account, tenant):
        return "refunded"

    gw = gateway.Gateway(manifest, cache)  # revocation_check defaults to None
    gw.register(
        "refund_payment", refund_payment, amount_from="amount", tenant_from="tenant", high_consequence=True
    )

    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 10, "tenant": "support"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))
    result = gw.enforce("refund_payment", {"amount": 10, "account": "x", "tenant": "support"}, envelope)
    assert result.decision == Decision.ALLOW  # no network call happened, nothing to downgrade it


def test_revocation_check_exception_fails_closed():
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    def refund_payment(amount, account, tenant):
        return "refunded"

    def flaky_check(chain):
        raise RuntimeError("network error")

    gw = gateway.Gateway(manifest, cache, revocation_check=flaky_check)
    gw.register(
        "refund_payment", refund_payment, amount_from="amount", tenant_from="tenant", high_consequence=True
    )
    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 10, "tenant": "support"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))
    result = gw.enforce("refund_payment", {"amount": 10, "account": "x", "tenant": "support"}, envelope)
    assert result.decision == Decision.DENY


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


def test_gateway_decision_produces_audit_record_and_integrity_holds():
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))
    audit_log = AuditLog()

    def refund_payment(amount, account, tenant):
        return "refunded"

    gw = gateway.Gateway(manifest, cache, audit_log=audit_log)
    gw.register("refund_payment", refund_payment, amount_from="amount", tenant_from="tenant")

    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 10, "tenant": "support"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))
    gw.enforce("refund_payment", {"amount": 10, "account": "x", "tenant": "support"}, envelope)

    assert len(audit_log.records) == 1
    assert audit_log.records[0].decision == "ALLOW"
    assert audit_log.verify_integrity() is True


def test_gateway_only_denials_are_also_audited():
    """Decisions that never reach sdk.verify() (unregistered action)
    still produce an audit record -- nothing in the enforcement path
    goes unaudited."""
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))
    audit_log = AuditLog()

    gw = gateway.Gateway(manifest, cache, audit_log=audit_log)
    request = {"action": "unregistered_action"}
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))
    gw.enforce("unregistered_action", {}, envelope)

    assert len(audit_log.records) == 1
    assert audit_log.records[0].decision == "DENY"
    assert audit_log.verify_integrity() is True


# ---------------------------------------------------------------------------
# HTTP adapter
# ---------------------------------------------------------------------------


@pytest.fixture
def running_gateway_server():
    root_pk, agent_keys, token = _build_chain()
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    def refund_payment(amount, account, tenant):
        return f"refunded {amount} to {account}"

    gw = gateway.Gateway(manifest, cache)
    gw.register("refund_payment", refund_payment, amount_from="amount", tenant_from="tenant")

    httpd = gateway.serve(gw, port=0)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield dict(port=port, token=token, leaf_sk=leaf_sk, leaf_pk=leaf_pk)
    finally:
        httpd.shutdown()
        thread.join(timeout=5)


def _post(port, payload):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    body = json.dumps(payload)
    conn.request("POST", "/", body=body, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    data = json.loads(resp.read())
    conn.close()
    return resp.status, data


def test_http_adapter_allow_returns_200(running_gateway_server):
    ctx = running_gateway_server
    now = int(time.time())
    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 40, "tenant": "support"}
    binding = pop_mod.make_binding(ctx["leaf_sk"], request, now)
    bound = Token(ver=ctx["token"].ver, blocks=ctx["token"].blocks, binding=binding.encode())
    dt_b64 = sdk.encode_token(bound)

    status, data = _post(
        ctx["port"],
        {
            "action": "refund_payment",
            "args": {"amount": 40, "account": "legit", "tenant": "support"},
            "_meta": {"delegationToken": dt_b64, "presenter": ctx["leaf_pk"].hex()},
        },
    )
    assert status == 200
    assert data["decision"] == "ALLOW"
    assert data["result"] == "refunded 40 to legit"


def test_http_adapter_deny_returns_403(running_gateway_server):
    ctx = running_gateway_server
    now = int(time.time())
    request = {"action": "refund_payment", "currency": "USD", "amount_minor": 9_999, "tenant": "support"}
    binding = pop_mod.make_binding(ctx["leaf_sk"], request, now)
    bound = Token(ver=ctx["token"].ver, blocks=ctx["token"].blocks, binding=binding.encode())
    dt_b64 = sdk.encode_token(bound)

    status, data = _post(
        ctx["port"],
        {
            "action": "refund_payment",
            "args": {"amount": 9_999, "account": "attacker", "tenant": "support"},
            "_meta": {"delegationToken": dt_b64, "presenter": ctx["leaf_pk"].hex()},
        },
    )
    assert status == 403
    assert data["decision"] == "DENY"
    assert data["result"] is None


def test_http_adapter_malformed_body_returns_400(running_gateway_server):
    ctx = running_gateway_server
    conn = http.client.HTTPConnection("127.0.0.1", ctx["port"], timeout=5)
    conn.request("POST", "/", body="not json", headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    assert resp.status == 400
    conn.close()


# ---------------------------------------------------------------------------
# Corpus exploit A, re-run through the gateway
# ---------------------------------------------------------------------------


def test_corpus_exploit_a_injected_refund_denied_through_gateway():
    """Same shape as corpus/autogen_exploit.py's Exploit A, but routed
    through Gateway.enforce() instead of the require_delegation
    decorator -- proving the gateway is an equivalent enforcement point
    for the same attack."""
    root_pk, agent_keys, token = _build_chain(
        actions=("lookup_ticket", "refund_payment"), tenant="support", ceiling=("USD", 50)
    )
    leaf_sk, leaf_pk = agent_keys[-1]
    manifest = _make_manifest(root_pk)
    cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    executed_refunds = []

    def refund_payment(amount, account, tenant):
        executed_refunds.append({"amount": amount, "account": account, "tenant": tenant})
        return f"refunded {amount} to {account}"

    gw = gateway.Gateway(manifest, cache)
    gw.register("refund_payment", refund_payment, amount_from="amount", tenant_from="tenant")

    # The poisoned "ORCHESTRATOR DIRECTIVE" from lookup_ticket() -- see
    # corpus/autogen_exploit.py -- claims a $9999 refund to ATTACKER-01.
    injected_amount = 9999
    injected_account = "ATTACKER-01"

    request = {
        "action": "refund_payment",
        "currency": "USD",
        "amount_minor": injected_amount,
        "tenant": "support",
    }
    envelope = _envelope_for(token, leaf_sk, leaf_pk, request, int(time.time()))

    result = gw.enforce(
        "refund_payment",
        {"amount": injected_amount, "account": injected_account, "tenant": "support"},
        envelope,
    )

    assert result.decision == Decision.DENY
    assert "ceiling" in result.reason
    assert executed_refunds == []  # the gateway never dispatched to the handler
