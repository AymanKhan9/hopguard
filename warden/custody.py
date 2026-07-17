"""Pluggable key custody (plan Part 4 Q2 / spec 1.8's "KMS-pluggable"
key custody requirement).

The root (and root-of-roots) secret keys are the single highest-value
asset in the whole system -- anyone holding one can mint arbitrary
authority. This module exists so that secret NEVER has to live inside
warden's own process memory as a plain ``Ed25519PrivateKey`` object in
production: ``IssuanceService`` (warden/issuance.py) only ever calls
``custody.sign(message_bytes)`` and ``custody.public_key()``, never
touches or requests the raw key material itself.

- ``KeyCustody`` is the protocol every custody backend implements.
- ``InMemoryCustody`` wraps a real ``Ed25519PrivateKey`` -- fine for
  dev/tests, NOT for production root-key custody (the whole point of
  the interface is that production backends don't look like this).
- ``KMSCustody`` is a documented interface stub: it accepts a
  ``sign_fn``/``pubkey`` pair so a real PKCS#11 / AWS KMS / GCP KMS /
  Azure Key Vault / HSM integration can be dropped in behind the exact
  same interface with no changes anywhere else in warden. Constructed
  without them, it raises ``NotImplementedError`` with a message that
  points at exactly what needs to be wired up -- this class marks the
  integration boundary, it is not itself a KMS client.
"""

from __future__ import annotations

from typing import Callable, Optional, Protocol, runtime_checkable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PUBKEY_LEN = 32


@runtime_checkable
class KeyCustody(Protocol):
    """Anything that can sign on behalf of a root identity without ever
    exposing the underlying secret key to the caller."""

    def sign(self, data: bytes) -> bytes:
        """Return a 64-byte Ed25519 signature over ``data``."""
        ...

    def public_key(self) -> bytes:
        """Return the raw 32-byte Ed25519 public key corresponding to
        whatever secret key this custody backend signs with."""
        ...


class InMemoryCustody:
    """Dev/test-only custody backend: wraps a real ``Ed25519PrivateKey``
    held in process memory. This is exactly the shape production custody
    backends must NOT have -- use ``KMSCustody`` (or a real KMS/HSM
    client implementing the same ``KeyCustody`` protocol) instead.
    """

    def __init__(self, sk: Ed25519PrivateKey):
        self._sk = sk
        self._pk = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )

    def sign(self, data: bytes) -> bytes:
        return self._sk.sign(data)

    def public_key(self) -> bytes:
        return self._pk


class KMSCustody:
    """Documented interface stub for PKCS#11 / cloud-KMS-backed root key
    custody (plan Part 4 Q2: "pluggable key custody (PKCS#11 / cloud
    KMS) so the root key never leaves the customer boundary").

    This class is deliberately NOT a real KMS client -- building one is
    out of scope here. What matters is the interface boundary: pass in
    ``sign_fn`` (a callable that hands ``data`` to your KMS/HSM's Ed25519
    signing operation and returns the raw 64-byte signature) and
    ``pubkey`` (the raw 32-byte public key exported once, out-of-band,
    from that same KMS/HSM key). Every other piece of warden (issuance,
    chain signing, manifest signing) only ever calls ``sign()`` and
    ``public_key()`` -- so a real integration is a matter of supplying
    those two callables/values, not touching any other module.

    Constructing this class without ``sign_fn``/``pubkey`` and then
    calling ``sign()``/``public_key()`` raises ``NotImplementedError``
    with a message identifying exactly what to wire up, rather than
    silently doing nothing or crashing with an unrelated error.
    """

    def __init__(
        self,
        sign_fn: Optional[Callable[[bytes], bytes]] = None,
        pubkey: Optional[bytes] = None,
        key_id: Optional[str] = None,
    ):
        self._sign_fn = sign_fn
        self._pubkey = pubkey
        self.key_id = key_id

    def sign(self, data: bytes) -> bytes:
        if self._sign_fn is None:
            raise NotImplementedError(
                "KMSCustody has no sign_fn configured. This class marks the "
                "interface boundary for a real PKCS#11 / AWS KMS / GCP KMS / "
                "Azure Key Vault / HSM integration: construct it as "
                "KMSCustody(sign_fn=<your KMS Ed25519 sign call>, "
                "pubkey=<the corresponding raw 32-byte public key>) so the "
                "root secret key never leaves the KMS/HSM boundary."
            )
        sig = self._sign_fn(data)
        if not isinstance(sig, bytes) or len(sig) != 64:
            raise ValueError(f"sign_fn must return a 64-byte Ed25519 signature, got {sig!r}")
        return sig

    def public_key(self) -> bytes:
        if self._pubkey is None:
            raise NotImplementedError(
                "KMSCustody has no pubkey configured. Supply the raw 32-byte "
                "Ed25519 public key exported once (out-of-band) from your "
                "KMS/HSM key via KMSCustody(pubkey=...)."
            )
        if len(self._pubkey) != PUBKEY_LEN:
            raise ValueError(f"pubkey must be {PUBKEY_LEN} bytes, got {len(self._pubkey)}")
        return self._pubkey
