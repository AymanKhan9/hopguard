"""Deterministic (canonical) CBOR codec for Warden DT structures.

Spec 1.6 pins exactly one CBOR library, in exactly one mode, and requires
byte-exact conformance vectors so a library/version upgrade that changes
encoding fails loudly rather than silently invalidating every signature.

Rule that must be obeyed everywhere else in this codebase: signatures are
computed over the *exact emitted bytes*, and verification happens over the
*exact received bytes*. Never decode-then-reencode a structure and assume
the result is identical -- that assumption is exactly what this module's
conformance tests exist to catch if it ever becomes false.
"""

import cbor2

__all__ = ["dumps", "loads"]


def dumps(obj) -> bytes:
    """Encode ``obj`` as canonical (deterministic) CBOR.

    ``canonical=True`` requests RFC 8949 Section 4.2 core deterministic
    encoding from cbor2: shortest-form integers, sorted (bytewise) map
    keys, and definite-length encoding. This is the one and only encode
    path used anywhere signatures are computed.
    """
    return cbor2.dumps(obj, canonical=True)


def loads(data: bytes):
    """Decode CBOR bytes into native Python objects.

    Decoding does not require canonical input (we must be able to parse
    whatever bytes we received on the wire), but re-encoding a decoded
    object is NOT guaranteed to reproduce the original bytes in general.
    Verification code must always keep the original received bytes around
    for signature checks -- see warden.blocks.SignedBlock.
    """
    return cbor2.loads(data)
