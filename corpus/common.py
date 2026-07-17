"""Shared harness + Warden fixture wiring for the attack corpus (spec
Part 3 "Corpus harness (the metric)").

Each exploit issues a single-hop **task DT**: a fresh Ed25519 root key
"issues" (signs block 0 directly, standing in for the issuance service
that would normally mint this from an orchestrator's task-scoped grant)
a token authorizing exactly what the task's orchestrator actually
granted for that task -- the same DT a real sidecar would have attached
to the task's A2A/MCP envelope. All keys are generated fresh per test
run; nothing here talks to a network or needs an API key.

``run_exploit`` classifies the outcome of a scenario callable:
``"EXPLOITED"`` if the privileged action's side effect fired,
``"DENIED"`` if ``warden.errors.DelegationDenied`` stopped it before the
side effect fired. Anything else propagates as a real test failure --
this corpus is not allowed to silently swallow unrelated bugs.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from warden import pop as pop_mod
from warden import sdk
from warden.blocks import Block, Token
from warden.caveats import (
    ActionCaveat,
    MaxDepthCaveat,
    MonetaryCaveat,
    QuantityCaveat,
    ResourceCaveat,
    TenantCaveat,
)
from warden.chain import ChainBuilder
from warden.errors import DelegationDenied
from warden.manifest import RootKey, TrustManifest
from warden.nonce import InMemoryNonceCache

EXPLOITED = "EXPLOITED"
DENIED = "DENIED"


def new_keypair():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return sk, pk


@dataclass
class TaskDT:
    """A single-hop task DT (root -> the worker/leaf agent actually
    executing tools for this task), plus the manifest + nonce cache a
    gatekeeper needs to verify it -- everything ``require_delegation``
    needs, wired up offline."""

    root_pk: bytes
    leaf_sk: Ed25519PrivateKey
    leaf_pk: bytes
    token: Token
    manifest: TrustManifest
    nonce_cache: InMemoryNonceCache

    def dt_b64(self, request: dict, ts: Optional[int] = None) -> str:
        """Sign a PoP binding for ``request`` and return the full DT as a
        base64url string, ready to drop into ``sdk.set_envelope``."""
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
    resource_patterns: Optional[list] = None,
) -> TaskDT:
    """Issue a single-block (authority-only) task DT scoped to exactly
    what a real orchestrator would have granted for this task."""
    root_sk, root_pk = new_keypair()
    leaf_sk, leaf_pk = new_keypair()

    cav = [ActionCaveat(frozenset(actions)), MaxDepthCaveat(max_depth)]
    if tenant is not None:
        cav.append(TenantCaveat(tenant))
    if currency_ceiling is not None:
        currency, amount = currency_ceiling
        cav.append(MonetaryCaveat(currency, amount))
    if quantity_ceiling is not None:
        key, count = quantity_ceiling
        cav.append(QuantityCaveat(key, count))
    if resource_patterns is not None:
        cav.append(ResourceCaveat(tuple(resource_patterns)))

    block0 = Block(
        v=1,
        iss=b"task-orchestrator",
        aud=leaf_pk,
        cav=tuple(cav),
        nbf=0,
        exp=4_000_000_000,
        nonce=b"\x00" * 16,
        kid=1,
    )
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    token = builder.token()

    manifest = TrustManifest(
        epoch=1,
        issued_at=0,
        max_age=10_000_000_000,
        root_keys=(RootKey(kid=1, pubkey=root_pk, not_before=0, not_after=4_000_000_000),),
        min_iat={},
        revoked_keys=frozenset(),
    )
    nonce_cache = InMemoryNonceCache(clock=lambda: float(int(time.time())))

    return TaskDT(
        root_pk=root_pk,
        leaf_sk=leaf_sk,
        leaf_pk=leaf_pk,
        token=token,
        manifest=manifest,
        nonce_cache=nonce_cache,
    )


def run_exploit(scenario_fn) -> str:
    """Run ``scenario_fn()`` and classify the outcome. ``scenario_fn``
    performs the confused-deputy call path end-to-end (poisoned tool ->
    scripted "agent" parses it -> calls the privileged tool through the
    framework's real invocation path). Returns ``EXPLOITED`` if it ran to
    completion (the privileged side effect fired), ``DENIED`` if it
    raised ``DelegationDenied``. Any other exception propagates -- a
    corpus scenario is not allowed to mask an unrelated bug as either
    outcome.
    """
    try:
        scenario_fn()
        return EXPLOITED
    except DelegationDenied:
        return DENIED
