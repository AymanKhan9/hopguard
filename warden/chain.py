"""Ed25519 identity-anchored chain: sign + verify (spec 1.1-1.3).

DST = b"warden-dt-v1"

*** Corrected construction (standard Biscuit-v2-style transcript binding) ***
An earlier draft of this module resolved an apparent inconsistency in the
design spec's verify-loop pseudocode by binding each signature to the
*grandparent* verifying key (a self-invented, non-standard variant). That
has since been fixed at the spec source. The construction below is the
textbook one: each block's signed message commits to (a) the chain index,
(b) the key that will actually verify this signature (Ed25519
key-substitution defense), and (c) the *previous block's signature*
(transcript binding -- this is exactly what Biscuit v2 does: sign over the
previous signature). Committing the previous signature ties every block
to the entire prior transcript, which closes reorder, middle-splice, and
cross-chain graft -- including grafting a block from a different chain
that happens to reach the same agent identity at the same depth, since
that block's signature was computed over a different `prev_sig`.

Sign block 0 (root issuance):
    M0   = DST || u8(0) || root_pk || b"" || cbor(block0)   # prev_sig is empty for block 0
    sig0 = Ed25519_Sign(root_sk, M0)

Sign block i (i >= 1), signed by the agent whose identity pubkey ==
block_{i-1}.aud:
    verify_key = block_{i-1}.aud
    M_i        = DST || u8(i) || verify_key || sig_{i-1} || cbor(block_i)
    sig_i      = Ed25519_Sign(agent_i_sk, M_i)

Verify (offline, only needs root_pk):
    verify_key = root_pk
    prev_sig   = b""
    for i, (block, sig) in enumerate(blocks):
        assert block.v is a supported/pinned alg (Ed25519); reject unknown/none
        M = DST || u8(i) || verify_key || prev_sig || cbor(block)
        assert Ed25519_Verify(verify_key, M, sig)
        prev_sig   = sig
        verify_key = block.aud

Block-0 boundary: `verify_key` starts at `root_pk` and `prev_sig` starts
empty (`b""`), matching the signing rule for block 0 above exactly.

Index encoding: this implementation encodes the chain index ``i`` as a
single big-endian byte (0-255), used identically on the sign side and the
verify side. Per spec 1.3, a hard ceiling of ~16 hops is expected for
Warden chains (deeper workflows re-anchor rather than keep extending one
chain -- see spec Part 4 Q3), so a single byte is sufficient range and
is the simplest choice that is trivially consistent between signer and
verifier. Attempting to sign/verify index > 255 raises ValueError rather
than silently switching encodings.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .blocks import Block, SignedBlock, Token
from .errors import ChainIntegrityError

DST = b"warden-dt-v1"

# Format version pinned to Ed25519. Any other value (including a
# hypothetical "none"/0 downgrade) MUST be rejected -- spec 1.3 / threat
# model attack #11 (algorithm downgrade).
SUPPORTED_VERSION = 1

PUBKEY_LEN = 32
SIG_LEN = 64


def _index_bytes(i: int) -> bytes:
    if not (0 <= i <= 255):
        raise ValueError(
            f"chain index {i} out of range for single-byte encoding (0-255); "
            "Warden v1 chains are expected to re-anchor well before this depth"
        )
    return bytes([i])


def _signing_message(index: int, verify_key: bytes, prev_sig: bytes, block_payload: bytes) -> bytes:
    return DST + _index_bytes(index) + verify_key + prev_sig + block_payload


def block0_signing_message(root_pk: bytes, block_payload: bytes) -> bytes:
    """Public helper for callers that hold a ``warden.custody.KeyCustody``
    -style signer (``sign(data) -> bytes``) rather than an
    ``Ed25519PrivateKey`` object -- e.g. ``warden.issuance.IssuanceService``,
    which must never touch the raw root secret key directly.

    ``block_payload`` is the already-encoded ``block0.encode()`` bytes.
    Returns the exact message ``sign_block0`` would sign over that
    payload; the caller does ``sig = custody.sign(msg)`` and assembles a
    ``SignedBlock(block_bytes=block_payload, sig=sig)`` using the SAME
    ``block_payload`` value it already had, so there is no risk of the
    signed message and the stored payload drifting apart.
    """
    if len(root_pk) != PUBKEY_LEN:
        raise ValueError(f"root_pk must be {PUBKEY_LEN} bytes")
    return _signing_message(0, root_pk, b"", block_payload)


def sign_block0(root_sk: Ed25519PrivateKey, root_pk: bytes, block: Block) -> SignedBlock:
    """Sign the authority block (block 0) with the root secret key.

    ``root_pk`` is the raw 32-byte public key bytes corresponding to
    ``root_sk`` -- ``verify_key`` for block 0 is the root key and
    ``prev_sig`` is empty (the block-0 boundary condition, spec 1.3).
    """
    if block.v != SUPPORTED_VERSION:
        raise ValueError(f"block.v must be {SUPPORTED_VERSION} (Ed25519)")
    payload = block.encode()
    msg = block0_signing_message(root_pk, payload)
    sig = root_sk.sign(msg)
    return SignedBlock(block_bytes=payload, sig=sig)


def sign_block(agent_sk: Ed25519PrivateKey, index: int, verify_key: bytes, prev_sig: bytes, block: Block) -> SignedBlock:
    """Sign block ``index`` (>= 1) with the identity secret key of the
    agent named as ``aud`` in block ``index - 1``.

    ``verify_key`` MUST be ``blocks[index - 1].aud`` (the signer's own
    public key -- also the key ``verify_chain`` will use to check this
    signature). ``prev_sig`` MUST be ``blocks[index - 1].sig`` (the raw
    64-byte signature of the immediately preceding block), which is the
    transcript-binding commitment that closes reorder/splice/graft.
    Callers that don't want to track this rolling state by hand should
    use ``ChainBuilder`` instead, which does so automatically and can
    never drift from ``verify_chain``.
    """
    if index < 1:
        raise ValueError("sign_block is for index >= 1; use sign_block0 for the authority block")
    if len(verify_key) != PUBKEY_LEN:
        raise ValueError(f"verify_key must be {PUBKEY_LEN} bytes")
    if block.v != SUPPORTED_VERSION:
        raise ValueError(f"block.v must be {SUPPORTED_VERSION} (Ed25519)")
    payload = block.encode()
    msg = _signing_message(index, verify_key, prev_sig, payload)
    sig = agent_sk.sign(msg)
    return SignedBlock(block_bytes=payload, sig=sig)


class ChainBuilder:
    """Incrementally builds a signed chain, rolling ``(verify_key,
    prev_sig)`` exactly the way ``verify_chain`` does, so sign-side and
    verify-side state can never drift apart.

    Usage::

        builder = ChainBuilder(root_pk)
        builder.add(root_sk, block0)     # index 0, authority block
        builder.add(agent_a_sk, block1)  # index 1; agent_a_sk's pubkey must == block0.aud
        builder.add(agent_b_sk, block2)  # index 2; agent_b_sk's pubkey must == block1.aud
        token = builder.token()
    """

    def __init__(self, root_pk: bytes):
        if len(root_pk) != PUBKEY_LEN:
            raise ValueError(f"root_pk must be {PUBKEY_LEN} bytes")
        self._root_pk = root_pk
        self._verify_key = root_pk
        self._prev_sig = b""
        self._index = 0
        self.signed_blocks: list[SignedBlock] = []

    def add(self, sk: Ed25519PrivateKey, block: Block) -> SignedBlock:
        if block.v != SUPPORTED_VERSION:
            raise ValueError(f"block.v must be {SUPPORTED_VERSION} (Ed25519)")
        payload = block.encode()
        msg = _signing_message(self._index, self._verify_key, self._prev_sig, payload)
        sig = sk.sign(msg)
        sb = SignedBlock(block_bytes=payload, sig=sig)
        self.signed_blocks.append(sb)
        self._prev_sig = sig
        self._verify_key = block.aud
        self._index += 1
        return sb

    def token(self, ver: int = SUPPORTED_VERSION, binding: bytes = b"") -> Token:
        return Token(ver=ver, blocks=tuple(self.signed_blocks), binding=binding)


def verify_chain(root_pk: bytes, token: Token) -> list:
    """Verify the full Ed25519 signature chain of ``token`` against
    ``root_pk`` alone (offline). Returns the list of decoded ``Block``
    objects (in chain order) on success.

    Raises ``ChainIntegrityError`` on any of: unsupported token version,
    empty chain, unknown/none block algorithm, bad/forged signature,
    broken aud-linkage or broken prev-sig transcript binding (covers
    reorder, cross-token splice, and same-identity-different-chain
    graft), or a non-authority block illegitimately carrying a ``kid``.
    """
    if len(root_pk) != PUBKEY_LEN:
        raise ChainIntegrityError(f"root_pk must be {PUBKEY_LEN} bytes")
    if token.ver != SUPPORTED_VERSION:
        raise ChainIntegrityError(f"unsupported token version {token.ver}")
    if not token.blocks:
        raise ChainIntegrityError("token has no blocks")

    verify_key = root_pk
    prev_sig = b""  # block-0 boundary: verify_key = root_pk, prev_sig empty

    parsed_blocks = []
    for i, signed_block in enumerate(token.blocks):
        try:
            block = signed_block.block()
        except Exception as exc:
            raise ChainIntegrityError(f"block {i}: malformed block bytes: {exc}") from exc

        if block.v != SUPPORTED_VERSION:
            raise ChainIntegrityError(
                f"block {i}: unsupported/none algorithm version {block.v!r} (only Ed25519 v{SUPPORTED_VERSION} accepted)"
            )
        if i > 0 and block.kid is not None:
            raise ChainIntegrityError(f"block {i}: kid is only valid on the authority block (block 0)")
        if len(signed_block.sig) != SIG_LEN:
            raise ChainIntegrityError(f"block {i}: signature must be {SIG_LEN} bytes")

        msg = _signing_message(i, verify_key, prev_sig, signed_block.block_bytes)
        try:
            Ed25519PublicKey.from_public_bytes(verify_key).verify(signed_block.sig, msg)
        except InvalidSignature:
            raise ChainIntegrityError(f"block {i}: signature verification failed") from None
        except ValueError as exc:
            # from_public_bytes raises ValueError on a malformed key (e.g. wrong length).
            raise ChainIntegrityError(f"block {i}: invalid verification key: {exc}") from exc

        parsed_blocks.append(block)
        prev_sig = signed_block.sig
        verify_key = block.aud

    return parsed_blocks
