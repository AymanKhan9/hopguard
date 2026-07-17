"""Signed trust manifest: key rotation & revocation under the offline
verification constraint (spec 1.8).

The tension: offline per-hop verification vs. rotating/revoking trust.
Resolution -- a signed trust manifest (JWKS-like), refreshed on a
background cadence (never per hop), signed by a rarely-used
**root-of-roots** key (HSM / air-gap held). Verifiers cache the manifest
and refresh it in the background; verification of any given token stays
100% offline against the cached manifest -- only the async refresh
itself ever touches the network, and that is out of scope for this
module (this module only signs/verifies/queries the manifest structure
itself).

Manifest shape (spec 1.8, integer-keyed canonical CBOR map, same
convention as Block/Token)::

    0: epoch        uint    monotonic; a verifier rejects any manifest
                            with epoch < the last epoch it has seen
                            (rollback/downgrade defense)
    1: issued_at    uint    epoch seconds
    2: max_age      uint    seconds; manifest is stale if
                            now - issued_at > max_age
    3: root_keys    [[kid, pubkey(32B), not_before, not_after], ...]
    4: min_iat      {issuer_bytes: uint}   coarse mass-revocation floor
                                           per issuer ("reject anything
                                           issued before T")
    5: revoked_keys [pubkey(32B), ...]     small CRL of compromised
                                           identity/root keys (encoded
                                           as a sorted list for
                                           determinism; exposed as a
                                           Python ``set`` for O(1)
                                           lookup via ``is_revoked``)

*** Filled-in design gap (spec 1.8 does not give an exact byte formula
for the manifest signature, unlike blocks (1.3) and PoP (1.5)) ***
This implementation signs over ``DST_MANIFEST || canonical_manifest_bytes``
-- extending the same "DST || exact canonical bytes" pattern already used
for blocks and PoP, for consistency and so the domain separation
guarantee (a manifest signature can never be replayed as a block or PoP
signature, or vice versa) holds here too.

``verify_manifest`` performs exactly the checks spec 1.8 calls for:
(a) signature over the canonical manifest bytes verifies against the
root-of-roots public key; (b) monotonic epoch -- reject if
``epoch < last_seen_epoch``; (c) staleness -- reject if
``now - issued_at > max_age``. Resolver helpers on ``TrustManifest``
(``root_pk_for``, ``is_revoked``, ``min_iat_for``) are what a future
top-level ``verify()`` will call; none of them touch the network --
verification is pure/offline given an already-fetched-and-verified
manifest.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import codec
from .errors import (
    ManifestRollbackError,
    ManifestSignatureError,
    ManifestStaleError,
    MalformedTokenError,
    UnknownRootKeyError,
)

DST_MANIFEST = b"warden-dt-v1-manifest"

MANIFEST_KEY_EPOCH = 0
MANIFEST_KEY_ISSUED_AT = 1
MANIFEST_KEY_MAX_AGE = 2
MANIFEST_KEY_ROOT_KEYS = 3
MANIFEST_KEY_MIN_IAT = 4
MANIFEST_KEY_REVOKED_KEYS = 5

PUBKEY_LEN = 32
SIG_LEN = 64


@dataclass(frozen=True)
class RootKey:
    kid: object  # uint or bstr, per spec 1.2's kid typing
    pubkey: bytes
    not_before: int
    not_after: int

    def to_list(self):
        return [self.kid, self.pubkey, self.not_before, self.not_after]

    @staticmethod
    def from_list(lst) -> "RootKey":
        if not (isinstance(lst, list) and len(lst) == 4):
            raise MalformedTokenError("root_key entry must be [kid, pubkey, not_before, not_after]")
        kid, pubkey, not_before, not_after = lst
        if not isinstance(pubkey, bytes) or len(pubkey) != PUBKEY_LEN:
            raise MalformedTokenError(f"root_key pubkey must be {PUBKEY_LEN} bytes")
        return RootKey(kid=kid, pubkey=pubkey, not_before=not_before, not_after=not_after)


@dataclass(frozen=True)
class TrustManifest:
    epoch: int
    issued_at: int
    max_age: int
    root_keys: tuple  # tuple[RootKey, ...]
    min_iat: dict  # issuer_bytes -> uint
    revoked_keys: frozenset  # frozenset[bytes]

    def to_map(self) -> dict:
        return {
            MANIFEST_KEY_EPOCH: self.epoch,
            MANIFEST_KEY_ISSUED_AT: self.issued_at,
            MANIFEST_KEY_MAX_AGE: self.max_age,
            MANIFEST_KEY_ROOT_KEYS: [rk.to_list() for rk in self.root_keys],
            MANIFEST_KEY_MIN_IAT: dict(self.min_iat),
            MANIFEST_KEY_REVOKED_KEYS: sorted(self.revoked_keys),
        }

    def encode(self) -> bytes:
        return codec.dumps(self.to_map())

    @staticmethod
    def from_map(m) -> "TrustManifest":
        if not isinstance(m, dict):
            raise MalformedTokenError(f"manifest must decode to a CBOR map, got {type(m)}")
        required = {
            MANIFEST_KEY_EPOCH,
            MANIFEST_KEY_ISSUED_AT,
            MANIFEST_KEY_MAX_AGE,
            MANIFEST_KEY_ROOT_KEYS,
            MANIFEST_KEY_MIN_IAT,
            MANIFEST_KEY_REVOKED_KEYS,
        }
        missing = required - set(m.keys())
        if missing:
            raise MalformedTokenError(f"manifest missing required keys: {sorted(missing)}")
        root_keys = tuple(RootKey.from_list(rk) for rk in m[MANIFEST_KEY_ROOT_KEYS])
        revoked_keys = frozenset(m[MANIFEST_KEY_REVOKED_KEYS])
        return TrustManifest(
            epoch=m[MANIFEST_KEY_EPOCH],
            issued_at=m[MANIFEST_KEY_ISSUED_AT],
            max_age=m[MANIFEST_KEY_MAX_AGE],
            root_keys=root_keys,
            min_iat=dict(m[MANIFEST_KEY_MIN_IAT]),
            revoked_keys=revoked_keys,
        )

    @staticmethod
    def decode(data: bytes) -> "TrustManifest":
        return TrustManifest.from_map(codec.loads(data))

    # --- resolver helpers (pure/offline; no network) ------------------

    def root_pk_for(self, kid, now: int) -> bytes:
        """Return the root public key for ``kid`` if it is currently
        within its [not_before, not_after] validity window, else raise
        ``UnknownRootKeyError``."""
        for rk in self.root_keys:
            if rk.kid == kid:
                if rk.not_before <= now <= rk.not_after:
                    return rk.pubkey
                raise UnknownRootKeyError(
                    f"root key kid={kid!r} exists but is not valid at now={now} "
                    f"(window {rk.not_before}-{rk.not_after})"
                )
        raise UnknownRootKeyError(f"unknown root key kid={kid!r}")

    def is_revoked(self, pubkey: bytes) -> bool:
        return pubkey in self.revoked_keys

    def min_iat_for(self, issuer: bytes) -> Optional[int]:
        return self.min_iat.get(issuer)


@dataclass(frozen=True)
class SignedManifest:
    manifest_bytes: bytes
    sig: bytes

    def manifest(self) -> TrustManifest:
        return TrustManifest.decode(self.manifest_bytes)

    def to_cbor_obj(self):
        return [self.manifest_bytes, self.sig]

    def encode(self) -> bytes:
        return codec.dumps(self.to_cbor_obj())

    @staticmethod
    def from_cbor_obj(obj) -> "SignedManifest":
        if not (isinstance(obj, list) and len(obj) == 2):
            raise MalformedTokenError("signed manifest must be [manifest_bytes, sig]")
        manifest_bytes, sig = obj
        if not isinstance(manifest_bytes, bytes):
            raise MalformedTokenError("signed manifest[0] must be bytes")
        if not isinstance(sig, bytes) or len(sig) != SIG_LEN:
            raise MalformedTokenError(f"signed manifest[1] (sig) must be {SIG_LEN} bytes")
        return SignedManifest(manifest_bytes=manifest_bytes, sig=sig)

    @staticmethod
    def decode(data: bytes) -> "SignedManifest":
        return SignedManifest.from_cbor_obj(codec.loads(data))


def sign_manifest(root_of_roots_sk: Ed25519PrivateKey, manifest: TrustManifest) -> SignedManifest:
    payload = manifest.encode()
    msg = DST_MANIFEST + payload
    sig = root_of_roots_sk.sign(msg)
    return SignedManifest(manifest_bytes=payload, sig=sig)


def verify_manifest(
    root_of_roots_pk: bytes,
    signed: SignedManifest,
    now: int,
    last_seen_epoch: int = 0,
) -> TrustManifest:
    """Verify ``signed`` against the root-of-roots public key and the
    rollback/staleness policy, returning the decoded ``TrustManifest`` on
    success.

    Raises ``ManifestSignatureError``, ``ManifestRollbackError``, or
    ``ManifestStaleError`` on failure (all subclasses of
    ``ManifestError`` / ``VerificationError`` -- fail closed).
    """
    if len(root_of_roots_pk) != PUBKEY_LEN:
        raise ManifestSignatureError(f"root_of_roots_pk must be {PUBKEY_LEN} bytes")

    msg = DST_MANIFEST + signed.manifest_bytes
    try:
        Ed25519PublicKey.from_public_bytes(root_of_roots_pk).verify(signed.sig, msg)
    except InvalidSignature:
        raise ManifestSignatureError("manifest signature verification failed") from None
    except ValueError as exc:
        raise ManifestSignatureError(f"invalid root-of-roots key: {exc}") from exc

    manifest = signed.manifest()

    if manifest.epoch < last_seen_epoch:
        raise ManifestRollbackError(
            f"manifest epoch {manifest.epoch} is older than last seen epoch {last_seen_epoch}"
        )

    if now - manifest.issued_at > manifest.max_age:
        raise ManifestStaleError(
            f"manifest is stale: now={now} issued_at={manifest.issued_at} max_age={manifest.max_age}"
        )

    return manifest
