"""Warden delegation-token (DT) core.

Implementation-order progress (see design spec Part 1 + Part 3, plan
Steps 6-7, PRD 6.1) -- this completes the v1 MVP (plan Steps 1-7 +
audit log):

- ``warden.codec``     deterministic (canonical) CBOR encode/decode.
- ``warden.blocks``    Block / SignedBlock / Token wire structures.
- ``warden.caveats``   caveat tagged-union + meet-semilattice evaluator,
                       fail-closed default-deny.
- ``warden.chain``     Ed25519 identity-anchored chain sign + verify
                       (Biscuit-v2-style transcript binding).
- ``warden.pop``       proof-of-possession / request binding (spec 1.5).
- ``warden.nonce``     replay cache used by ``warden.pop`` (spec 1.5).
- ``warden.manifest``  signed trust manifest: rotation/revocation under
                       the offline verification constraint (spec 1.8).
- ``warden.sdk``       top-level ``verify()`` composition +
                       ``require_delegation`` decorator, sidecar/
                       middleware mode (spec Part 3, PRD 6.1.c).
- ``warden.gateway``   centralized enforcement chokepoint, gateway mode
                       (plan Step 7, PRD 6.1.c) -- reuses ``sdk.verify()``
                       and ``warden.audit`` rather than reimplementing
                       verification.
- ``warden.custody``   pluggable root-key custody (KMS/HSM interface
                       boundary).
- ``warden.audit``     append-only, tamper-evident, queryable audit log
                       (PRD 6.1.e), shared by both sidecar and gateway.
- ``warden.issuance``  Issuance & Root-of-Trust service: mints block 0,
                       RFC 8693 bridging, manifest management (plan Step
                       6, PRD 6.1.d).
- ``warden.errors``    typed exception hierarchy.
"""

from . import audit, blocks, caveats, chain, codec, custody, errors, gateway, issuance, manifest, nonce, pop, sdk

__all__ = [
    "audit",
    "blocks",
    "caveats",
    "chain",
    "codec",
    "custody",
    "errors",
    "gateway",
    "issuance",
    "manifest",
    "nonce",
    "pop",
    "sdk",
]
