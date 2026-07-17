"""Trust manifest tests (spec 1.8).

Valid verify; bad root-of-roots sig -> reject; epoch rollback -> reject;
stale manifest -> reject; kid outside not_before/not_after -> reject;
revoked-key lookup; min_iat lookup.
"""

import pytest

from helpers import new_keypair
from warden.errors import ManifestRollbackError, ManifestSignatureError, ManifestStaleError, UnknownRootKeyError
from warden.manifest import RootKey, SignedManifest, TrustManifest, sign_manifest, verify_manifest


def _make_manifest(epoch=5, issued_at=1_000, max_age=120, root_pk=None, kid=1, not_before=0, not_after=2_000_000_000):
    if root_pk is None:
        _, root_pk = new_keypair()
    return TrustManifest(
        epoch=epoch,
        issued_at=issued_at,
        max_age=max_age,
        root_keys=(RootKey(kid=kid, pubkey=root_pk, not_before=not_before, not_after=not_after),),
        min_iat={b"issuer-a": 500},
        revoked_keys=frozenset({b"\xaa" * 32}),
    )


def test_valid_manifest_verifies():
    ror_sk, ror_pk = new_keypair()
    root_sk, root_pk = new_keypair()
    manifest = _make_manifest(root_pk=root_pk)
    signed = sign_manifest(ror_sk, manifest)

    verified = verify_manifest(ror_pk, signed, now=1_010, last_seen_epoch=4)
    assert verified.epoch == 5
    assert verified.root_pk_for(1, now=1_010) == root_pk


def test_roundtrip_through_wire_bytes():
    ror_sk, ror_pk = new_keypair()
    root_sk, root_pk = new_keypair()
    manifest = _make_manifest(root_pk=root_pk)
    signed = sign_manifest(ror_sk, manifest)
    data = signed.encode()
    signed2 = SignedManifest.decode(data)
    verified = verify_manifest(ror_pk, signed2, now=1_010, last_seen_epoch=0)
    assert verified == manifest


def test_bad_root_of_roots_signature_rejected():
    ror_sk, ror_pk = new_keypair()
    _, wrong_pk = new_keypair()
    manifest = _make_manifest()
    signed = sign_manifest(ror_sk, manifest)

    with pytest.raises(ManifestSignatureError):
        verify_manifest(wrong_pk, signed, now=1_010, last_seen_epoch=0)


def test_tampered_manifest_bytes_rejected():
    ror_sk, ror_pk = new_keypair()
    manifest = _make_manifest()
    signed = sign_manifest(ror_sk, manifest)
    tampered_bytes = bytes([signed.manifest_bytes[0] ^ 0x01]) + signed.manifest_bytes[1:]
    tampered = SignedManifest(manifest_bytes=tampered_bytes, sig=signed.sig)

    with pytest.raises(ManifestSignatureError):
        verify_manifest(ror_pk, tampered, now=1_010, last_seen_epoch=0)


def test_epoch_rollback_rejected():
    ror_sk, ror_pk = new_keypair()
    manifest = _make_manifest(epoch=5)
    signed = sign_manifest(ror_sk, manifest)

    with pytest.raises(ManifestRollbackError):
        verify_manifest(ror_pk, signed, now=1_010, last_seen_epoch=6)


def test_epoch_equal_to_last_seen_is_accepted():
    """Rollback is defined as strictly older; re-presenting the same
    epoch (e.g. a cached refresh returning the same manifest) is fine."""
    ror_sk, ror_pk = new_keypair()
    manifest = _make_manifest(epoch=5)
    signed = sign_manifest(ror_sk, manifest)
    verified = verify_manifest(ror_pk, signed, now=1_010, last_seen_epoch=5)
    assert verified.epoch == 5


def test_stale_manifest_rejected():
    ror_sk, ror_pk = new_keypair()
    manifest = _make_manifest(issued_at=1_000, max_age=120)
    signed = sign_manifest(ror_sk, manifest)

    with pytest.raises(ManifestStaleError):
        verify_manifest(ror_pk, signed, now=1_000 + 121, last_seen_epoch=0)


def test_manifest_within_max_age_accepted():
    ror_sk, ror_pk = new_keypair()
    manifest = _make_manifest(issued_at=1_000, max_age=120)
    signed = sign_manifest(ror_sk, manifest)
    verified = verify_manifest(ror_pk, signed, now=1_000 + 120, last_seen_epoch=0)
    assert verified.epoch == manifest.epoch


def test_root_pk_for_outside_validity_window_rejected():
    _, root_pk = new_keypair()
    manifest = _make_manifest(root_pk=root_pk, kid=1, not_before=2_000, not_after=3_000)
    with pytest.raises(UnknownRootKeyError):
        manifest.root_pk_for(1, now=1_000)  # before not_before
    with pytest.raises(UnknownRootKeyError):
        manifest.root_pk_for(1, now=4_000)  # after not_after
    assert manifest.root_pk_for(1, now=2_500) == root_pk


def test_root_pk_for_unknown_kid_rejected():
    manifest = _make_manifest(kid=1)
    with pytest.raises(UnknownRootKeyError):
        manifest.root_pk_for(999, now=1_010)


def test_revoked_key_lookup():
    manifest = _make_manifest()
    assert manifest.is_revoked(b"\xaa" * 32) is True
    assert manifest.is_revoked(b"\xbb" * 32) is False


def test_min_iat_lookup():
    manifest = _make_manifest()
    assert manifest.min_iat_for(b"issuer-a") == 500
    assert manifest.min_iat_for(b"issuer-unknown") is None
