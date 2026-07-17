"""Wire structures: Block, SignedBlock, Token (spec 1.2).

Integer-keyed CBOR map for Block:
    0: v        uint         format version (pins alg = Ed25519)
    1: iss      bstr         delegator agent id
    2: aud      bstr(32)     delegatee identity Ed25519 public key ("next key")
    3: cav      [Caveat]     caveats added at this hop
    4: nbf      uint         not-before (epoch seconds)
    5: exp      uint         expiry (epoch seconds)
    6: nonce    bstr(16)     per-block random
    7: kid      uint/bstr    (authority block only) root key id

SignedBlock = [ block_bytes, sig(64) ]
Token       = [ ver, [SignedBlock...], binding ]

Critical invariant: ``SignedBlock.block_bytes`` is the EXACT canonical CBOR
bytes that were signed / received. We never re-encode a decoded Block and
assume it reproduces those bytes -- verification always operates on
``block_bytes`` directly.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from . import codec
from .caveats import Caveat, decode_caveat, encode_caveat
from .errors import MalformedBlockError

BLOCK_KEY_V = 0
BLOCK_KEY_ISS = 1
BLOCK_KEY_AUD = 2
BLOCK_KEY_CAV = 3
BLOCK_KEY_NBF = 4
BLOCK_KEY_EXP = 5
BLOCK_KEY_NONCE = 6
BLOCK_KEY_KID = 7

_REQUIRED_KEYS = {
    BLOCK_KEY_V,
    BLOCK_KEY_ISS,
    BLOCK_KEY_AUD,
    BLOCK_KEY_CAV,
    BLOCK_KEY_NBF,
    BLOCK_KEY_EXP,
    BLOCK_KEY_NONCE,
}

AUD_LEN = 32
NONCE_LEN = 16
SIG_LEN = 64


@dataclass(frozen=True)
class Block:
    v: int
    iss: bytes
    aud: bytes
    cav: tuple  # tuple[Caveat, ...]
    nbf: int
    exp: int
    nonce: bytes
    kid: Optional[Any] = None  # authority block (block 0) only

    def to_map(self) -> dict:
        m = {
            BLOCK_KEY_V: self.v,
            BLOCK_KEY_ISS: self.iss,
            BLOCK_KEY_AUD: self.aud,
            BLOCK_KEY_CAV: [encode_caveat(c) for c in self.cav],
            BLOCK_KEY_NBF: self.nbf,
            BLOCK_KEY_EXP: self.exp,
            BLOCK_KEY_NONCE: self.nonce,
        }
        if self.kid is not None:
            m[BLOCK_KEY_KID] = self.kid
        return m

    def encode(self) -> bytes:
        """Canonical CBOR bytes for this block. This is the payload that
        gets signed -- callers that need the signed bytes for a specific
        SignedBlock should prefer ``SignedBlock.block_bytes`` (the actual
        bytes that were signed/received) over re-calling this method."""
        return codec.dumps(self.to_map())

    @staticmethod
    def from_map(m: dict) -> "Block":
        if not isinstance(m, dict):
            raise MalformedBlockError(f"block must decode to a CBOR map, got {type(m)}")
        missing = _REQUIRED_KEYS - set(m.keys())
        if missing:
            raise MalformedBlockError(f"block missing required keys: {sorted(missing)}")
        aud = m[BLOCK_KEY_AUD]
        if not isinstance(aud, bytes) or len(aud) != AUD_LEN:
            raise MalformedBlockError(f"aud must be a {AUD_LEN}-byte Ed25519 public key")
        nonce = m[BLOCK_KEY_NONCE]
        if not isinstance(nonce, bytes) or len(nonce) != NONCE_LEN:
            raise MalformedBlockError(f"nonce must be {NONCE_LEN} bytes")
        cav_raw = m[BLOCK_KEY_CAV]
        if not isinstance(cav_raw, list):
            raise MalformedBlockError("cav must be a list of caveats")
        return Block(
            v=m[BLOCK_KEY_V],
            iss=m[BLOCK_KEY_ISS],
            aud=aud,
            cav=tuple(decode_caveat(c) for c in cav_raw),
            nbf=m[BLOCK_KEY_NBF],
            exp=m[BLOCK_KEY_EXP],
            nonce=nonce,
            kid=m.get(BLOCK_KEY_KID),
        )

    @staticmethod
    def decode(data: bytes) -> "Block":
        obj = codec.loads(data)
        return Block.from_map(obj)


@dataclass(frozen=True)
class SignedBlock:
    block_bytes: bytes  # exact canonical CBOR bytes that were signed/received
    sig: bytes  # 64-byte Ed25519 signature

    def block(self) -> Block:
        return Block.decode(self.block_bytes)

    def to_cbor_obj(self):
        return [self.block_bytes, self.sig]

    @staticmethod
    def from_cbor_obj(obj) -> "SignedBlock":
        if not (isinstance(obj, list) and len(obj) == 2):
            raise MalformedBlockError("signed block must be a 2-element array [block_bytes, sig]")
        block_bytes, sig = obj
        if not isinstance(block_bytes, bytes):
            raise MalformedBlockError("signed block[0] (block_bytes) must be a byte string")
        if not isinstance(sig, bytes) or len(sig) != SIG_LEN:
            raise MalformedBlockError(f"signed block[1] (sig) must be a {SIG_LEN}-byte string")
        return SignedBlock(block_bytes=block_bytes, sig=sig)


@dataclass(frozen=True)
class Token:
    ver: int
    blocks: tuple  # tuple[SignedBlock, ...]
    # PoP binding is out of scope for Step 1 (spec 1.5); placeholder only.
    binding: bytes = b""

    def to_cbor_obj(self):
        return [self.ver, [sb.to_cbor_obj() for sb in self.blocks], self.binding]

    def encode(self) -> bytes:
        return codec.dumps(self.to_cbor_obj())

    @staticmethod
    def from_cbor_obj(obj) -> "Token":
        if not (isinstance(obj, list) and len(obj) == 3):
            raise MalformedBlockError("token must be a 3-element array [ver, blocks, binding]")
        ver, raw_blocks, binding = obj
        if not isinstance(ver, int):
            raise MalformedBlockError("token ver must be an integer")
        if not isinstance(raw_blocks, list):
            raise MalformedBlockError("token blocks field must be a list")
        parsed_blocks = tuple(SignedBlock.from_cbor_obj(b) for b in raw_blocks)
        if binding is None:
            binding = b""
        if not isinstance(binding, bytes):
            raise MalformedBlockError("token binding must be bytes or null")
        return Token(ver=ver, blocks=parsed_blocks, binding=binding)

    @staticmethod
    def decode(data: bytes) -> "Token":
        obj = codec.loads(data)
        return Token.from_cbor_obj(obj)
