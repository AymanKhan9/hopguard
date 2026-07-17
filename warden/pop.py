"""Proof-of-possession (PoP) / request binding (spec 1.5).

Chain integrity alone does not stop replay of a captured-but-valid
token. The token's ``binding`` field (spec 1.2's placeholder, filled in
here) ties a specific presentation to a specific request and proves the
presenter is the legitimate last-hop agent.

**Domain separation is critical.** ``DST_POP = b"warden-dt-v1-pop"`` is
deliberately distinct from the chain's ``DST = b"warden-dt-v1"``
(warden.chain), and the message shapes are structurally different too
(fixed-width nonce/ts/digest vs index/verify_key/prev_sig/cbor(block)).
This means a PoP signature can never be replayed as a block signature,
or vice versa, even though both are produced by the same agent identity
key -- see ``test_dst_separation_pop_sig_is_not_a_valid_block_sig`` and
its converse in tests/test_pop.py.

Request digest::

    req_digest = SHA-256(canonical_request_bytes)

``canonical_request_bytes`` is the existing deterministic-CBOR encoder
(``warden.codec``) applied to a normalized, FIXED integer-keyed map::

    0: method
    1: resource
    2: tenant
    3: args
    4: amount

A field that is absent (or explicitly ``None``) from the logical request
is OMITTED from the map entirely -- not encoded as CBOR null -- so both
sides must derive presence/absence identically from the same logical
request dict for the digests to match. Reusing ``warden.codec`` here
means this canonicalization is covered by the same conformance-vector
discipline as blocks/tokens (spec 1.6).

Binding wire structure (small CBOR struct, integer-keyed for the same
reason blocks are)::

    0: nonce   bstr(16)
    1: ts      uint          epoch seconds
    2: sig     bstr(64)

    sig = Ed25519_Sign(agent_last_sk,
                        DST_POP || nonce || ts_be(8 bytes) || req_digest(32 bytes))

Fixed-width fields (nonce 16B, ts 8B big-endian, req_digest 32B) mean no
delimiters are needed in the signed message -- there is only one way to
parse it back apart.

Gatekeeper checks (``check_pop``), in order:
1. ``presenter_pubkey`` MUST equal ``blocks[-1].aud`` -- proves the
   presenter is the legitimate last-hop agent; this is also what defeats
   *truncation* (an attacker holding only an earlier hop's key cannot
   produce a valid presentation for a truncated/shorter chain, because
   they are not the key named by the (fraudulent) new last block).
2. The binding ``sig`` verifies against ``blocks[-1].aud`` over the
   reconstructed message, recomputing ``req_digest`` from the *actual*
   request being authorized -- a mismatched request (different
   action/amount/resource/etc) produces a different digest, so the
   signature no longer matches and this check fails closed.
3. Freshness: ``abs(now - ts) <= freshness_secs``.
4. Replay: ``nonce_cache.check_and_add(nonce, expiry=ts+freshness_secs)``
   must return True (unseen); False means a verbatim replay within the
   window -- see warden.nonce for the accepted multi-replica gap.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import codec
from .blocks import Token
from .errors import (
    MalformedTokenError,
    PoPSignatureError,
    PresenterMismatchError,
    ReplayError,
    StalenessError,
)
from .nonce import NonceCache

DST_POP = b"warden-dt-v1-pop"

NONCE_LEN = 16
TS_LEN = 8
DIGEST_LEN = 32
SIG_LEN = 64

REQ_KEY_METHOD = 0
REQ_KEY_RESOURCE = 1
REQ_KEY_TENANT = 2
REQ_KEY_ARGS = 3
REQ_KEY_AMOUNT = 4

_REQUEST_FIELD_KEYS = {
    "method": REQ_KEY_METHOD,
    "resource": REQ_KEY_RESOURCE,
    "tenant": REQ_KEY_TENANT,
    "args": REQ_KEY_ARGS,
    "amount": REQ_KEY_AMOUNT,
}


def normalize_request(request: dict) -> dict:
    """Project a logical request dict (keys: method/resource/tenant/args/
    amount, any subset) onto the fixed integer-keyed canonical map used
    for digesting. A field that is missing or explicitly ``None`` is
    OMITTED (canonical absence), never encoded as CBOR null -- this must
    be done identically on the signer and verifier side.
    """
    canonical: dict = {}
    for name, key in _REQUEST_FIELD_KEYS.items():
        if request.get(name) is not None:
            canonical[key] = request[name]
    return canonical


def compute_req_digest(request: dict) -> bytes:
    canonical_bytes = codec.dumps(normalize_request(request))
    return hashlib.sha256(canonical_bytes).digest()


def _ts_bytes(ts: int) -> bytes:
    return ts.to_bytes(TS_LEN, "big", signed=False)


def _pop_signing_message(nonce: bytes, ts: int, req_digest: bytes) -> bytes:
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")
    if len(req_digest) != DIGEST_LEN:
        raise ValueError(f"req_digest must be {DIGEST_LEN} bytes")
    return DST_POP + nonce + _ts_bytes(ts) + req_digest


@dataclass(frozen=True)
class Binding:
    nonce: bytes
    ts: int
    sig: bytes

    def to_map(self) -> dict:
        return {0: self.nonce, 1: self.ts, 2: self.sig}

    def encode(self) -> bytes:
        return codec.dumps(self.to_map())

    @staticmethod
    def from_map(m) -> "Binding":
        if not isinstance(m, dict):
            raise MalformedTokenError(f"binding must decode to a CBOR map, got {type(m)}")
        required = {0, 1, 2}
        missing = required - set(m.keys())
        if missing:
            raise MalformedTokenError(f"binding missing required keys: {sorted(missing)}")
        nonce = m[0]
        ts = m[1]
        sig = m[2]
        if not isinstance(nonce, bytes) or len(nonce) != NONCE_LEN:
            raise MalformedTokenError(f"binding nonce must be {NONCE_LEN} bytes")
        if not isinstance(ts, int):
            raise MalformedTokenError("binding ts must be an integer")
        if not isinstance(sig, bytes) or len(sig) != SIG_LEN:
            raise MalformedTokenError(f"binding sig must be {SIG_LEN} bytes")
        return Binding(nonce=nonce, ts=ts, sig=sig)

    @staticmethod
    def decode(data: bytes) -> "Binding":
        if not data:
            raise MalformedTokenError("token has no PoP binding (empty placeholder)")
        obj = codec.loads(data)
        return Binding.from_map(obj)


def make_binding(
    agent_last_sk: Ed25519PrivateKey,
    request: dict,
    ts: int,
    nonce: Optional[bytes] = None,
) -> Binding:
    """Build and sign a ``Binding`` for ``request`` at time ``ts`` (epoch
    seconds), using the last-hop agent's identity secret key.

    ``nonce`` defaults to 16 fresh random bytes if not supplied.
    """
    if nonce is None:
        nonce = os.urandom(NONCE_LEN)
    elif len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")
    req_digest = compute_req_digest(request)
    msg = _pop_signing_message(nonce, ts, req_digest)
    sig = agent_last_sk.sign(msg)
    return Binding(nonce=nonce, ts=ts, sig=sig)


def check_pop(
    token: Token,
    request: dict,
    presenter_pubkey: bytes,
    now: int,
    nonce_cache: NonceCache,
    freshness_secs: int = 60,
) -> None:
    """Verify PoP / request binding for ``token`` against ``request``.

    Raises a ``PoPError`` subclass on any failure (fail-closed); returns
    ``None`` on success. Assumes ``token``'s Ed25519 chain has already
    been verified by ``warden.chain.verify_chain`` -- this function does
    not re-verify chain integrity, only the request-binding layer on top
    of it.
    """
    if not token.blocks:
        raise MalformedTokenError("token has no blocks; cannot determine last-hop aud")

    last_aud = token.blocks[-1].block().aud

    # 1. presenter must be the legitimate last-hop agent.
    if presenter_pubkey != last_aud:
        raise PresenterMismatchError(
            "presenter_pubkey does not match blocks[-1].aud -- not the legitimate last-hop agent"
        )

    binding = Binding.decode(token.binding)

    # 2. signature must verify over the reconstructed message, using the
    #    digest of the ACTUAL request being authorized.
    req_digest = compute_req_digest(request)
    msg = _pop_signing_message(binding.nonce, binding.ts, req_digest)
    try:
        Ed25519PublicKey.from_public_bytes(last_aud).verify(binding.sig, msg)
    except InvalidSignature:
        raise PoPSignatureError(
            "PoP binding signature verification failed (wrong key, tampered binding, "
            "or request does not match the digest that was signed)"
        ) from None
    except ValueError as exc:
        raise PoPSignatureError(f"invalid last-hop verification key: {exc}") from exc

    # 3. freshness window.
    if abs(now - binding.ts) > freshness_secs:
        raise StalenessError(
            f"binding timestamp {binding.ts} outside freshness window of {freshness_secs}s from now={now}"
        )

    # 4. replay: nonce must be unseen.
    expiry = binding.ts + freshness_secs
    if not nonce_cache.check_and_add(binding.nonce, expiry):
        raise ReplayError("nonce has already been seen (verbatim replay within freshness window)")
