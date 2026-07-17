"""Issuance & Root-of-Trust service tests (plan Step 6, PRD 6.1.d,
spec 1.7 RFC 8693 bridge, spec 1.8 manifest management).

Issued block-0 DT verifies via chain.verify_chain against the
manifest-resolved root pubkey AND passes sdk.verify end-to-end (issue ->
attach PoP -> verify ALLOW); issuance with missing action-allowlist/
max_depth caveats is REJECTED (default-deny at mint time); RFC 8693
bridge maps scopes->actions and the resulting DT verifies + carries the
oauth_binding; manifest epoch bump / min_iat bump / revocation each
produce a manifest that makes the right tokens verify or fail via
sdk.verify.
"""

import json
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from warden import chain, pop as pop_mod, sdk
from warden.audit import AuditLog
from warden.blocks import Token
from warden.caveats import ActionCaveat, Decision, MaxDepthCaveat, MonetaryCaveat, TenantCaveat
from warden.custody import InMemoryCustody
from warden.errors import DefaultDenyError
from warden.issuance import AuthorizationEvent, AuthorizationKind, IssuanceService
from warden.manifest import RootKey, verify_manifest
from warden.nonce import InMemoryNonceCache


def _new_keypair():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return sk, pk


def _attach_pop_and_encode(token: Token, leaf_sk, request: dict, ts: int) -> str:
    binding = pop_mod.make_binding(leaf_sk, request, ts)
    bound = Token(ver=token.ver, blocks=token.blocks, binding=binding.encode())
    return sdk.encode_token(bound)


@pytest.fixture
def keys():
    root_sk, root_pk = _new_keypair()
    ror_sk, ror_pk = _new_keypair()
    leaf_sk, leaf_pk = _new_keypair()
    return dict(root_sk=root_sk, root_pk=root_pk, ror_sk=ror_sk, ror_pk=ror_pk, leaf_sk=leaf_sk, leaf_pk=leaf_pk)


@pytest.fixture
def service(keys):
    return IssuanceService(InMemoryCustody(keys["root_sk"]), kid=1, manifest_custody=InMemoryCustody(keys["ror_sk"]))


def test_issued_block0_verifies_via_chain_verify_chain(service, keys):
    auth = AuthorizationEvent(kind=AuthorizationKind.HUMAN_APPROVAL, principal=b"ticket-1", evidence_ref="JIRA-1")
    caveats = [ActionCaveat(frozenset({"process_claim"})), MaxDepthCaveat(4), MonetaryCaveat("USD", 500_000)]
    token = service.issue(auth, keys["leaf_pk"], caveats, ttl=3600)

    verified = chain.verify_chain(keys["root_pk"], token)
    assert len(verified) == 1
    assert verified[0].iss == b"ticket-1"
    assert verified[0].aud == keys["leaf_pk"]
    assert verified[0].kid == 1


def test_issued_dt_passes_sdk_verify_end_to_end(service, keys):
    auth = AuthorizationEvent(kind=AuthorizationKind.HUMAN_APPROVAL, principal=b"ticket-1", evidence_ref="JIRA-1")
    caveats = [
        ActionCaveat(frozenset({"process_claim"})),
        MaxDepthCaveat(4),
        TenantCaveat("tenantX"),
        MonetaryCaveat("USD", 500_000),
    ]
    token = service.issue(auth, keys["leaf_pk"], caveats, ttl=3600)

    signed_manifest = service.create_manifest(
        root_keys=[RootKey(kid=1, pubkey=keys["root_pk"], not_before=0, not_after=4_000_000_000)],
        max_age=10_000_000_000,
    )
    manifest = verify_manifest(keys["ror_pk"], signed_manifest, now=int(time.time()), last_seen_epoch=0)

    now = int(time.time())
    request = {"action": "process_claim", "currency": "USD", "amount_minor": 1_000, "tenant": "tenantX"}
    dt_b64 = _attach_pop_and_encode(token, keys["leaf_sk"], request, now)
    cache = InMemoryNonceCache(clock=lambda: float(now))

    result = sdk.verify(dt_b64, request, keys["leaf_pk"], now, manifest, cache)
    assert result.decision == Decision.ALLOW


def test_issuance_missing_action_allowlist_rejected(service, keys):
    auth = AuthorizationEvent(kind=AuthorizationKind.ADMIN_ACTION, principal=b"admin-1", evidence_ref="AUDIT-1")
    with pytest.raises(DefaultDenyError):
        service.issue(auth, keys["leaf_pk"], [MaxDepthCaveat(4)], ttl=60)


def test_issuance_missing_max_depth_rejected(service, keys):
    auth = AuthorizationEvent(kind=AuthorizationKind.ADMIN_ACTION, principal=b"admin-1", evidence_ref="AUDIT-1")
    with pytest.raises(DefaultDenyError):
        service.issue(auth, keys["leaf_pk"], [ActionCaveat(frozenset({"read"}))], ttl=60)


def test_issuance_rejection_is_audited():
    root_sk, root_pk = _new_keypair()
    _, leaf_pk = _new_keypair()
    audit_log = AuditLog()
    service = IssuanceService(InMemoryCustody(root_sk), kid=1, audit_log=audit_log)

    auth = AuthorizationEvent(kind=AuthorizationKind.ADMIN_ACTION, principal=b"admin-1", evidence_ref="AUDIT-1")
    with pytest.raises(DefaultDenyError):
        service.issue(auth, leaf_pk, [MaxDepthCaveat(4)], ttl=60)

    rejected = audit_log.query(decision="REJECTED")
    assert len(rejected) == 1
    assert audit_log.verify_integrity() is True


def test_authorization_event_validation_rejects_malformed_events():
    with pytest.raises(ValueError):
        AuthorizationEvent(kind="not-a-kind", principal=b"x", evidence_ref="y").validate()
    with pytest.raises(ValueError):
        AuthorizationEvent(kind=AuthorizationKind.ADMIN_ACTION, principal=b"", evidence_ref="y").validate()
    with pytest.raises(ValueError):
        AuthorizationEvent(kind=AuthorizationKind.ADMIN_ACTION, principal=b"x", evidence_ref="").validate()


# ---------------------------------------------------------------------------
# RFC 8693 bridge
# ---------------------------------------------------------------------------


def test_rfc8693_bridge_maps_scopes_to_actions_and_verifies(service, keys):
    claims = {
        "iss": "sts.example.com",
        "sub": "user@example.com",
        "scope": "read write",
        "exp": int(time.time()) + 3600,
        "tenant": "T1",
        "jti": "jti-abc-123",
    }
    token = service.bridge_rfc8693(claims, keys["leaf_pk"], max_depth=4)

    verified = chain.verify_chain(keys["root_pk"], token)
    block0 = verified[0]
    assert block0.iss == b"sts.example.com"

    from warden.caveats import effective_constraints

    eff = effective_constraints(verified)
    assert eff.actions == frozenset({"read", "write"})
    assert eff.tenant == "T1"


def test_rfc8693_bridge_carries_oauth_binding(service, keys):
    claims = {
        "iss": "sts.example.com",
        "sub": "user@example.com",
        "scope": "read",
        "exp": int(time.time()) + 3600,
        "jti": "jti-xyz",
    }
    token = service.bridge_rfc8693(claims, keys["leaf_pk"], max_depth=4)
    verified = chain.verify_chain(keys["root_pk"], token)
    block0 = verified[0]

    generic = [c for c in block0.cav if type(c).__name__ == "GenericCaveat" and c.key == "oauth_binding"]
    assert len(generic) == 1
    binding = json.loads(list(generic[0].values)[0])
    assert binding == {"iss": "sts.example.com", "jti_or_hash": "jti-xyz", "scopes": ["read"]}


def test_rfc8693_bridge_records_oauth_binding_in_audit_extra():
    root_sk, root_pk = _new_keypair()
    _, leaf_pk = _new_keypair()
    audit_log = AuditLog()
    service = IssuanceService(InMemoryCustody(root_sk), kid=1, audit_log=audit_log)

    claims = {"iss": "sts.example.com", "scope": "read", "exp": int(time.time()) + 3600, "jti": "jti-1"}
    service.bridge_rfc8693(claims, leaf_pk, max_depth=4)

    issued = audit_log.query(decision="ISSUED")
    assert len(issued) == 1
    assert issued[0].extra.get("oauth_binding", {}).get("jti_or_hash") == "jti-1"


def test_rfc8693_bridge_expired_claims_rejected(service, keys):
    claims = {
        "iss": "sts.example.com",
        "scope": "read",
        "exp": int(time.time()) - 10,  # already expired
    }
    with pytest.raises(ValueError):
        service.bridge_rfc8693(claims, keys["leaf_pk"], max_depth=4)


def test_rfc8693_bridge_missing_required_fields_rejected(service, keys):
    with pytest.raises(ValueError):
        service.bridge_rfc8693({"iss": "sts.example.com"}, keys["leaf_pk"], max_depth=4)


# ---------------------------------------------------------------------------
# Manifest management
# ---------------------------------------------------------------------------


def test_manifest_epoch_bump_is_monotonic_and_accepted(service, keys):
    signed0 = service.create_manifest(
        root_keys=[RootKey(kid=1, pubkey=keys["root_pk"], not_before=0, not_after=4_000_000_000)],
        max_age=10_000_000_000,
        epoch=5,
    )
    signed1 = service.bump_epoch(signed0)
    m1 = verify_manifest(keys["ror_pk"], signed1, now=int(time.time()), last_seen_epoch=5)
    assert m1.epoch == 6


def test_manifest_revocation_makes_sdk_verify_deny(service, keys):
    auth = AuthorizationEvent(kind=AuthorizationKind.HUMAN_APPROVAL, principal=b"ticket-1", evidence_ref="JIRA-1")
    caveats = [ActionCaveat(frozenset({"read"})), MaxDepthCaveat(4)]
    token = service.issue(auth, keys["leaf_pk"], caveats, ttl=3600)

    signed0 = service.create_manifest(
        root_keys=[RootKey(kid=1, pubkey=keys["root_pk"], not_before=0, not_after=4_000_000_000)],
        max_age=10_000_000_000,
    )
    now = int(time.time())
    request = {"action": "read"}
    dt_b64 = _attach_pop_and_encode(token, keys["leaf_sk"], request, now)

    manifest0 = verify_manifest(keys["ror_pk"], signed0, now=now, last_seen_epoch=0)
    cache = InMemoryNonceCache(clock=lambda: float(now))
    result_before = sdk.verify(dt_b64, request, keys["leaf_pk"], now, manifest0, cache)
    assert result_before.decision == Decision.ALLOW

    # Revoke the leaf's own key -- a fresh DT presentation must now DENY.
    signed1 = service.revoke_key(signed0, keys["leaf_pk"])
    manifest1 = verify_manifest(keys["ror_pk"], signed1, now=now, last_seen_epoch=manifest0.epoch)

    dt_b64_2 = _attach_pop_and_encode(token, keys["leaf_sk"], request, now + 1)
    cache2 = InMemoryNonceCache(clock=lambda: float(now + 1))
    result_after = sdk.verify(dt_b64_2, request, keys["leaf_pk"], now + 1, manifest1, cache2)
    assert result_after.decision == Decision.DENY
    assert "revoked" in result_after.reason


def test_manifest_min_iat_bump_rejects_old_chain_but_not_new_one(service, keys):
    signed0 = service.create_manifest(
        root_keys=[RootKey(kid=1, pubkey=keys["root_pk"], not_before=0, not_after=4_000_000_000)],
        max_age=10_000_000_000,
    )

    old_now = int(time.time())
    auth = AuthorizationEvent(kind=AuthorizationKind.HUMAN_APPROVAL, principal=b"ticket-1", evidence_ref="JIRA-1")
    caveats = [ActionCaveat(frozenset({"read"})), MaxDepthCaveat(4)]
    old_token = service.issue(auth, keys["leaf_pk"], caveats, ttl=3600, now=old_now)

    # Bump min_iat for this issuer to a floor AFTER old_token's nbf.
    floor = old_now + 100
    signed1 = service.bump_min_iat(signed0, issuer=b"ticket-1", floor=floor)
    manifest1 = verify_manifest(keys["ror_pk"], signed1, now=floor + 10, last_seen_epoch=signed0.manifest().epoch)

    request = {"action": "read"}
    dt_old = _attach_pop_and_encode(old_token, keys["leaf_sk"], request, floor + 10)
    cache_old = InMemoryNonceCache(clock=lambda: float(floor + 10))
    result_old = sdk.verify(dt_old, request, keys["leaf_pk"], floor + 10, manifest1, cache_old)
    assert result_old.decision == Decision.DENY
    assert "min_iat" in result_old.reason

    # A freshly-issued chain (nbf after the floor) still verifies fine.
    new_now = floor + 50
    new_token = service.issue(auth, keys["leaf_pk"], caveats, ttl=3600, now=new_now)
    dt_new = _attach_pop_and_encode(new_token, keys["leaf_sk"], request, new_now + 1)
    cache_new = InMemoryNonceCache(clock=lambda: float(new_now + 1))
    result_new = sdk.verify(dt_new, request, keys["leaf_pk"], new_now + 1, manifest1, cache_new)
    assert result_new.decision == Decision.ALLOW


def test_manifest_management_requires_manifest_custody():
    root_sk, root_pk = _new_keypair()
    service = IssuanceService(InMemoryCustody(root_sk), kid=1)  # no manifest_custody
    with pytest.raises(ValueError):
        service.create_manifest(root_keys=[])
