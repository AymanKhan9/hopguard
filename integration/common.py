"""Shared task-DT issuance helper for the wire/envelope integration
tests -- deliberately independent of ``corpus/common.py`` (which is
attack-corpus test support, not core warden), but does the same job:
issue a single-hop task DT plus the manifest/nonce-cache a gatekeeper
needs to verify it, offline, no network.

Uses the REAL ``warden.issuance.IssuanceService`` (not a hand-rolled
``ChainBuilder`` call) so these integration tests also exercise the
Step-6 issuance path, not just chain/caveat/PoP verification.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from warden import pop as pop_mod
from warden import sdk
from warden.blocks import Token
from warden.custody import InMemoryCustody
from warden.issuance import AuthorizationEvent, AuthorizationKind, IssuanceService
from warden.manifest import RootKey, verify_manifest
from warden.nonce import InMemoryNonceCache


def _new_keypair():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return sk, pk


@dataclass
class TaskDT:
    root_pk: bytes
    leaf_sk: Ed25519PrivateKey
    leaf_pk: bytes
    token: Token
    manifest: "warden.manifest.TrustManifest"  # noqa: F821 - runtime import cycle avoidance
    nonce_cache: InMemoryNonceCache

    def dt_b64(self, request: dict, ts: Optional[int] = None) -> str:
        if ts is None:
            ts = int(time.time())
        binding = pop_mod.make_binding(self.leaf_sk, request, ts)
        bound_token = Token(ver=self.token.ver, blocks=self.token.blocks, binding=binding.encode())
        return sdk.encode_token(bound_token)


def issue_task_dt(
    actions,
    max_depth: int = 4,
    tenant: Optional[str] = None,
    currency_ceiling: Optional[tuple] = None,
    quantity_ceiling: Optional[tuple] = None,
) -> TaskDT:
    """Issue a real, IssuanceService-minted single-block task DT, and a
    real signed-then-verified trust manifest naming its root key."""
    root_sk, root_pk = _new_keypair()
    ror_sk, ror_pk = _new_keypair()
    leaf_sk, leaf_pk = _new_keypair()

    service = IssuanceService(InMemoryCustody(root_sk), kid=1, manifest_custody=InMemoryCustody(ror_sk))

    from warden.caveats import ActionCaveat, MaxDepthCaveat, MonetaryCaveat, QuantityCaveat, TenantCaveat

    caveats = [ActionCaveat(frozenset(actions)), MaxDepthCaveat(max_depth)]
    if tenant is not None:
        caveats.append(TenantCaveat(tenant))
    if currency_ceiling is not None:
        currency, amount = currency_ceiling
        caveats.append(MonetaryCaveat(currency, amount))
    if quantity_ceiling is not None:
        key, count = quantity_ceiling
        caveats.append(QuantityCaveat(key, count))

    authorization = AuthorizationEvent(
        kind=AuthorizationKind.HUMAN_APPROVAL, principal=b"task-orchestrator", evidence_ref="INTEGRATION-TEST-1"
    )
    token = service.issue(authorization, leaf_pk, caveats, ttl=3600)

    signed_manifest = service.create_manifest(
        root_keys=[RootKey(kid=1, pubkey=root_pk, not_before=0, not_after=4_000_000_000)],
        max_age=10_000_000_000,
    )
    manifest = verify_manifest(ror_pk, signed_manifest, now=int(time.time()), last_seen_epoch=0)
    nonce_cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    return TaskDT(root_pk=root_pk, leaf_sk=leaf_sk, leaf_pk=leaf_pk, token=token, manifest=manifest, nonce_cache=nonce_cache)
