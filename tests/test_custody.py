"""Key custody tests (plan Part 4 Q2 "KMS-pluggable" custody).

InMemoryCustody signs such that the pubkey verifies; the KMSCustody
interface stub raises a clear error when unconfigured and works when a
sign_fn/pubkey pair is supplied; issuance never touches the raw secret
key directly (only ``sign()``/``public_key()``).
"""

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from warden.caveats import ActionCaveat, MaxDepthCaveat
from warden.custody import InMemoryCustody, KeyCustody, KMSCustody
from warden.issuance import AuthorizationEvent, AuthorizationKind, IssuanceService


def _new_keypair():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return sk, pk


def test_in_memory_custody_signs_and_pubkey_verifies():
    sk, pk = _new_keypair()
    custody = InMemoryCustody(sk)
    assert custody.public_key() == pk

    msg = b"hello warden"
    sig = custody.sign(msg)
    assert len(sig) == 64
    Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)  # must not raise


def test_in_memory_custody_isinstance_of_protocol():
    sk, pk = _new_keypair()
    custody = InMemoryCustody(sk)
    assert isinstance(custody, KeyCustody)


def test_kms_custody_unconfigured_sign_raises_clear_error():
    custody = KMSCustody()
    with pytest.raises(NotImplementedError, match="sign_fn"):
        custody.sign(b"data")


def test_kms_custody_unconfigured_pubkey_raises_clear_error():
    custody = KMSCustody()
    with pytest.raises(NotImplementedError, match="pubkey"):
        custody.public_key()


def test_kms_custody_with_sign_fn_and_pubkey_works():
    # Simulate a KMS/HSM: sk never leaves this closure, only a sign
    # callable and the exported pubkey are handed to KMSCustody.
    sk, pk = _new_keypair()

    def kms_sign(data: bytes) -> bytes:
        return sk.sign(data)

    custody = KMSCustody(sign_fn=kms_sign, pubkey=pk, key_id="projects/x/keys/root")
    assert custody.public_key() == pk
    msg = b"issued by the kms-backed root"
    sig = custody.sign(msg)
    Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)  # must not raise
    assert custody.key_id == "projects/x/keys/root"


def test_kms_custody_sign_fn_returning_wrong_length_rejected():
    custody = KMSCustody(sign_fn=lambda data: b"too-short", pubkey=b"\x00" * 32)
    with pytest.raises(ValueError):
        custody.sign(b"data")


class _StrictCustody:
    """A custody double that implements ONLY sign()/public_key() (the
    KeyCustody protocol) and nothing else -- no attribute exposes the
    raw secret key, and any access beyond these two methods is
    impossible by construction. Used to prove IssuanceService only ever
    calls through this interface."""

    __slots__ = ("_sk", "_pk", "sign_calls", "public_key_calls")

    def __init__(self, sk: Ed25519PrivateKey):
        self._sk = sk
        self._pk = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        self.sign_calls = 0
        self.public_key_calls = 0

    def sign(self, data: bytes) -> bytes:
        self.sign_calls += 1
        return self._sk.sign(data)

    def public_key(self) -> bytes:
        self.public_key_calls += 1
        return self._pk


def test_issuance_never_touches_raw_secret_key_directly():
    root_sk, root_pk = _new_keypair()
    custody = _StrictCustody(root_sk)
    svc = IssuanceService(custody, kid=1)

    _, leaf_pk = _new_keypair()
    auth = AuthorizationEvent(kind=AuthorizationKind.ADMIN_ACTION, principal=b"admin", evidence_ref="AUDIT-1")
    caveats = [ActionCaveat(frozenset({"read"})), MaxDepthCaveat(4)]

    token = svc.issue(auth, leaf_pk, caveats, ttl=60)

    # IssuanceService went through sign()/public_key() -- never reached
    # for `_sk` directly (impossible via this class's public interface
    # anyway, but the call counts confirm the expected interaction shape).
    assert custody.sign_calls == 1
    assert custody.public_key_calls == 1

    from warden import chain

    verified = chain.verify_chain(root_pk, token)
    assert len(verified) == 1
