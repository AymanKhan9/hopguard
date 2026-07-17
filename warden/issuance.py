"""Issuance & Root-of-Trust service (plan Step 6 "implementation order";
PRD 6.1.d "Issuance & Root of Trust service").

Mints the FIRST Delegation Token in a chain (block 0), rooted in a real
authorization event (human ticket approval, an OAuth/RFC 8693 grant, an
admin action -- PRD 6.1.d), and manages the signed trust manifest
(spec 1.8: rotation, mass revocation via ``min_iat``, per-key revocation
via the CRL). Deliberately thin, per PRD 6.1.d ("this is not a full IAM
platform") -- it does exactly two jobs: mint block 0 correctly (with the
default-deny floor enforced at mint time, not just at verify time), and
publish signed manifests.

*** Security-critical seam (plan pushback #8), stated explicitly ***
``AuthorizationEvent`` models the PRD's "human approval / OAuth grant /
admin action" input. ``IssuanceService.issue()`` validates that the event
is *well-formed* (a known kind, a non-empty principal, a non-empty
evidence reference) -- it does NOT and structurally CANNOT verify that
the referenced evidence is real (that the ticket was actually approved by
an authorized human, that an OAuth token asserting this grant actually
validated, that the admin action was actually logged by a legitimate
admin). That verification is the caller's integration responsibility,
performed BEFORE calling ``issue()`` -- e.g. actually calling the
ticketing system's API, actually validating an RFC 8693 token exchange
online at the STS (see ``bridge_rfc8693`` below). This class only
guarantees that whatever authorization claim it is given gets encoded
into block 0 faithfully and signed correctly; it is not itself an
authentication system. Document this boundary at every integration site.

*** RFC 8693 bridging (spec 1.7) ***
``bridge_rfc8693`` takes ALREADY-PARSED, ALREADY-VALIDATED token-exchange
claims (the plan is explicit: "The issuance service validates the 8693
token ONCE, online, at issuance; downstream hops verify the DT offline
against root_pk and never re-validate the 8693 token per hop"). This
function does not perform that online validation itself -- it assumes
the caller already did it (this is the same "input-authentication is the
caller's job" boundary as above, just spelled out again because it's
easy to miss with a bridge function that only looks at a claims dict).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Union

from . import chain
from . import manifest as manifest_mod
from .audit import AuditLog, EventKind, summarize_chain
from .blocks import Block, SignedBlock, Token
from .caveats import (
    ActionCaveat,
    GenericCaveat,
    MaxDepthCaveat,
    ResourceCaveat,
    TenantCaveat,
)
from .custody import KeyCustody
from .errors import DefaultDenyError
from .manifest import RootKey, SignedManifest, TrustManifest

PUBKEY_LEN = 32
NONCE_LEN = 16


class AuthorizationKind(Enum):
    HUMAN_APPROVAL = "human_approval"  # e.g. a ticketing-system approval
    OAUTH_GRANT = "oauth_grant"  # e.g. an RFC 8693 token exchange
    ADMIN_ACTION = "admin_action"


@dataclass(frozen=True)
class AuthorizationEvent:
    """The PRD's "human or system-of-record authorization event" (6.1.d).

    ``principal`` becomes block 0's ``iss`` (bytes) -- who is authorizing
    this delegation. ``evidence_ref`` is a REFERENCE to the evidence (a
    ticket id, an OAuth ``jti``/hash, an admin-action audit-log id) --
    deliberately never the raw evidence itself, so this event (and any
    audit record derived from it) never becomes a place that leaks
    sensitive approval payloads.
    """

    kind: AuthorizationKind
    principal: bytes
    evidence_ref: str

    def validate(self) -> None:
        """Structural well-formedness only -- see module docstring for
        why this is NOT the same as verifying the evidence is real."""
        if not isinstance(self.kind, AuthorizationKind):
            raise ValueError(f"AuthorizationEvent.kind must be an AuthorizationKind, got {self.kind!r}")
        if not isinstance(self.principal, (bytes, bytearray)) or len(self.principal) == 0:
            raise ValueError("AuthorizationEvent.principal must be non-empty bytes")
        if not isinstance(self.evidence_ref, str) or not self.evidence_ref:
            raise ValueError("AuthorizationEvent.evidence_ref must be a non-empty string reference")


class IssuanceService:
    """Mints block 0 (authority block) from a root authorization event,
    and manages the signed trust manifest. Root secrets never touch this
    class directly -- everything goes through ``KeyCustody``.
    """

    def __init__(
        self,
        root_custody: KeyCustody,
        kid,
        manifest_custody: Optional[KeyCustody] = None,
        audit_log: Optional[AuditLog] = None,
    ):
        self.root_custody = root_custody
        self.kid = kid
        self.manifest_custody = manifest_custody
        self.audit_log = audit_log

    # ------------------------------------------------------------------
    # Block-0 issuance
    # ------------------------------------------------------------------

    def issue(
        self,
        authorization: AuthorizationEvent,
        aud_pubkey: bytes,
        caveats: list,
        ttl: int,
        now: Optional[int] = None,
        nonce: Optional[bytes] = None,
        extra_audit: Optional[dict] = None,
    ) -> Token:
        """Mint and sign block 0, authorizing ``aud_pubkey`` (the first
        agent's identity public key) under ``caveats`` for ``ttl``
        seconds from ``now``.

        Enforces the spec 1.4 default-deny MUST at mint time: refuses to
        issue (raises ``DefaultDenyError``) if ``caveats`` lacks an
        action allowlist (type 0) or a ``max_depth`` (type 5) -- issuance
        is "the one place block 0 is built" the caveats module's own
        docstring refers to; this is that enforcement point.
        """
        authorization.validate()
        if len(aud_pubkey) != PUBKEY_LEN:
            raise ValueError(f"aud_pubkey must be {PUBKEY_LEN} bytes")
        if ttl <= 0:
            raise ValueError("ttl must be positive")

        has_action = any(isinstance(c, ActionCaveat) for c in caveats)
        has_depth = any(isinstance(c, MaxDepthCaveat) for c in caveats)
        if not has_action or not has_depth:
            missing = []
            if not has_action:
                missing.append("action allowlist (caveat type 0)")
            if not has_depth:
                missing.append("max_depth (caveat type 5)")
            reason = (
                "refusing to issue: authority block would be missing required "
                f"floor caveat(s): {', '.join(missing)} -- fail closed at mint time (spec 1.4)"
            )
            self._audit(
                EventKind.ISSUANCE,
                decision="REJECTED",
                action=None,
                reason=reason,
                presenter_key_hex=aud_pubkey.hex(),
                extra={"authorization_kind": authorization.kind.value, "evidence_ref": authorization.evidence_ref},
            )
            raise DefaultDenyError(reason)

        if now is None:
            now = int(time.time())
        if nonce is None:
            nonce = os.urandom(NONCE_LEN)
        elif len(nonce) != NONCE_LEN:
            raise ValueError(f"nonce must be {NONCE_LEN} bytes")

        block0 = Block(
            v=1,
            iss=authorization.principal,
            aud=aud_pubkey,
            cav=tuple(caveats),
            nbf=now,
            exp=now + ttl,
            nonce=nonce,
            kid=self.kid,
        )
        root_pk = self.root_custody.public_key()
        payload = block0.encode()
        msg = chain.block0_signing_message(root_pk, payload)
        sig = self.root_custody.sign(msg)
        signed_block0 = SignedBlock(block_bytes=payload, sig=sig)
        token = Token(ver=1, blocks=(signed_block0,), binding=b"")

        record_extra = {"authorization_kind": authorization.kind.value, "evidence_ref": authorization.evidence_ref}
        if extra_audit:
            record_extra.update(extra_audit)
        self._audit(
            EventKind.ISSUANCE,
            decision="ISSUED",
            action=None,
            reason="authority block (block 0) minted",
            presenter_key_hex=aud_pubkey.hex(),
            chain=summarize_chain([block0]),
            extra=record_extra,
        )
        return token

    # ------------------------------------------------------------------
    # RFC 8693 bridge (spec 1.7)
    # ------------------------------------------------------------------

    def bridge_rfc8693(
        self,
        token_exchange_claims: dict,
        aud_pubkey: bytes,
        max_depth: int,
        extra_caveats: Optional[list] = None,
        now: Optional[int] = None,
        nonce: Optional[bytes] = None,
    ) -> Token:
        """Map an already-validated RFC 8693 token exchange onto block 0.

        ``token_exchange_claims`` is a PARSED, ALREADY-VALIDATED claims
        dict from a successful 8693 exchange (this function assumes the
        STS token was checked online, once, by the caller -- see module
        docstring). Required keys: ``iss`` (subject/actor principal),
        ``scope`` (space-separated string or list of action-class
        strings -- becomes the action allowlist), ``exp`` (epoch seconds
        -- becomes the DT's expiry / TTL). Optional: ``tenant``,
        ``resource_patterns`` (list of glob patterns), ``jti`` (used
        for the ``oauth_binding`` reference; if absent, a hash of the
        claims is used instead).

        Block 0's wire format (spec 1.2) is a fixed, conformance-vector
        -pinned 8-key CBOR map with no ``oauth_binding`` field of its
        own. Rather than extend that already-committed schema, the
        binding claim spec 1.7.2 calls for ("block 0 carries
        oauth_binding = {iss, jti_or_hash, scopes}") is carried via the
        EXISTING type-6 generic-extensibility caveat (spec 1.4) -- a
        ``GenericCaveat(key="oauth_binding", values=(json_blob,))`` --
        which is exactly what that caveat type exists for, is
        chain-verified along with everything else in block 0, and is
        inert with respect to the meet/effective-constraint evaluator
        (nothing ever gates on the ``"oauth_binding"`` generic key unless
        a caller explicitly checks it). The same binding dict is ALSO
        written into the issuance ``AuditRecord``'s ``extra`` field, so
        the audit trail links back to the OAuth grant without requiring
        anyone to decode the token to find it.
        """
        required = {"iss", "scope", "exp"}
        missing = required - set(token_exchange_claims.keys())
        if missing:
            raise ValueError(f"token_exchange_claims missing required fields: {sorted(missing)}")

        iss = token_exchange_claims["iss"]
        scope = token_exchange_claims["scope"]
        actions = tuple(scope.split()) if isinstance(scope, str) else tuple(scope)
        if not actions:
            raise ValueError("token_exchange_claims['scope'] yielded no actions")
        exp = token_exchange_claims["exp"]

        if now is None:
            now = int(time.time())
        ttl = exp - now
        if ttl <= 0:
            raise ValueError(f"token_exchange_claims['exp']={exp} is already expired relative to now={now}")

        jti_or_hash = token_exchange_claims.get("jti")
        if not jti_or_hash:
            jti_or_hash = hashlib.sha256(_canonical_claims_bytes(token_exchange_claims)).hexdigest()

        cav = [ActionCaveat(frozenset(actions)), MaxDepthCaveat(max_depth)]
        tenant = token_exchange_claims.get("tenant")
        if tenant is not None:
            cav.append(TenantCaveat(tenant))
        resource_patterns = token_exchange_claims.get("resource_patterns")
        if resource_patterns:
            cav.append(ResourceCaveat(tuple(resource_patterns)))
        if extra_caveats:
            cav.extend(extra_caveats)

        oauth_binding = {"iss": iss, "jti_or_hash": jti_or_hash, "scopes": list(actions)}
        cav.append(GenericCaveat(key="oauth_binding", values=(json.dumps(oauth_binding, sort_keys=True),)))

        principal = iss.encode("utf-8") if isinstance(iss, str) else bytes(iss)
        authorization = AuthorizationEvent(
            kind=AuthorizationKind.OAUTH_GRANT,
            principal=principal,
            evidence_ref=f"rfc8693:{jti_or_hash}",
        )

        return self.issue(
            authorization,
            aud_pubkey,
            cav,
            ttl,
            now=now,
            nonce=nonce,
            extra_audit={"oauth_binding": oauth_binding},
        )

    # ------------------------------------------------------------------
    # Manifest management (spec 1.8)
    # ------------------------------------------------------------------

    def _require_manifest_custody(self) -> None:
        if self.manifest_custody is None:
            raise ValueError(
                "this IssuanceService has no manifest_custody configured; "
                "manifest management requires a root-of-roots KeyCustody"
            )

    def _sign_manifest(self, manifest: TrustManifest) -> SignedManifest:
        self._require_manifest_custody()
        payload = manifest.encode()
        msg = manifest_mod.DST_MANIFEST + payload
        sig = self.manifest_custody.sign(msg)
        return SignedManifest(manifest_bytes=payload, sig=sig)

    def create_manifest(
        self,
        root_keys: list,
        min_iat: Optional[dict] = None,
        revoked_keys: Optional[set] = None,
        max_age: int = 3600,
        epoch: int = 0,
        issued_at: Optional[int] = None,
    ) -> SignedManifest:
        """Create and sign a brand-new trust manifest."""
        manifest = TrustManifest(
            epoch=epoch,
            issued_at=issued_at if issued_at is not None else int(time.time()),
            max_age=max_age,
            root_keys=tuple(root_keys),
            min_iat=dict(min_iat or {}),
            revoked_keys=frozenset(revoked_keys or set()),
        )
        signed = self._sign_manifest(manifest)
        self._audit(
            EventKind.ISSUANCE,
            decision="MANIFEST_CREATED",
            action=None,
            reason=f"manifest created at epoch {manifest.epoch}",
            extra={"epoch": manifest.epoch},
        )
        return signed

    def bump_epoch(self, signed: SignedManifest, issued_at: Optional[int] = None) -> SignedManifest:
        """Republish the same manifest content under a higher epoch --
        e.g. to force verifiers to pick up a manifest during a root
        rotation overlap window without any other content change."""
        manifest = signed.manifest()
        new_manifest = TrustManifest(
            epoch=manifest.epoch + 1,
            issued_at=issued_at if issued_at is not None else int(time.time()),
            max_age=manifest.max_age,
            root_keys=manifest.root_keys,
            min_iat=manifest.min_iat,
            revoked_keys=manifest.revoked_keys,
        )
        signed_new = self._sign_manifest(new_manifest)
        self._audit(
            EventKind.ISSUANCE,
            decision="MANIFEST_EPOCH_BUMPED",
            action=None,
            reason=f"epoch {manifest.epoch} -> {new_manifest.epoch}",
            extra={"old_epoch": manifest.epoch, "new_epoch": new_manifest.epoch},
        )
        return signed_new

    def bump_min_iat(
        self, signed: SignedManifest, issuer: bytes, floor: int, issued_at: Optional[int] = None
    ) -> SignedManifest:
        """Mass-revocation: bump the ``min_iat`` floor for ``issuer`` --
        any chain issued before ``floor`` is rejected by
        ``sdk.verify()`` after the next manifest refresh (spec 1.8)."""
        manifest = signed.manifest()
        new_min_iat = dict(manifest.min_iat)
        new_min_iat[issuer] = floor
        new_manifest = TrustManifest(
            epoch=manifest.epoch + 1,
            issued_at=issued_at if issued_at is not None else int(time.time()),
            max_age=manifest.max_age,
            root_keys=manifest.root_keys,
            min_iat=new_min_iat,
            revoked_keys=manifest.revoked_keys,
        )
        signed_new = self._sign_manifest(new_manifest)
        self._audit(
            EventKind.ISSUANCE,
            decision="MANIFEST_MIN_IAT_BUMPED",
            action=None,
            reason=f"min_iat[{issuer!r}] = {floor}",
            extra={"issuer_hex": issuer.hex() if isinstance(issuer, (bytes, bytearray)) else str(issuer), "floor": floor},
        )
        return signed_new

    def revoke_key(self, signed: SignedManifest, pubkey: bytes, issued_at: Optional[int] = None) -> SignedManifest:
        """Per-key revocation: add ``pubkey`` to the manifest's CRL. Any
        chain touching this key is rejected by ``sdk.verify()`` after
        the next manifest refresh (spec 1.8)."""
        manifest = signed.manifest()
        new_revoked = set(manifest.revoked_keys)
        new_revoked.add(pubkey)
        new_manifest = TrustManifest(
            epoch=manifest.epoch + 1,
            issued_at=issued_at if issued_at is not None else int(time.time()),
            max_age=manifest.max_age,
            root_keys=manifest.root_keys,
            min_iat=manifest.min_iat,
            revoked_keys=frozenset(new_revoked),
        )
        signed_new = self._sign_manifest(new_manifest)
        self._audit(
            EventKind.ISSUANCE,
            decision="MANIFEST_KEY_REVOKED",
            action=None,
            reason=f"revoked key {pubkey.hex()[:16]}...",
            presenter_key_hex=pubkey.hex(),
            extra={"revoked_pubkey_hex": pubkey.hex()},
        )
        return signed_new

    # ------------------------------------------------------------------
    # Audit helper
    # ------------------------------------------------------------------

    def _audit(
        self,
        event_kind: EventKind,
        decision: str,
        action: Optional[str],
        reason: str,
        presenter_key_hex: Optional[str] = None,
        chain: Optional[list] = None,
        extra: Optional[dict] = None,
    ) -> None:
        if self.audit_log is None:
            return
        try:
            self.audit_log.append(
                event_kind=event_kind,
                decision=decision,
                action=action,
                reason=reason,
                presenter_key_hex=presenter_key_hex,
                chain=chain or [],
                extra=extra or {},
            )
        except Exception:
            # Audit logging must never block issuance itself.
            pass


def _canonical_claims_bytes(claims: dict) -> bytes:
    return json.dumps(claims, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
