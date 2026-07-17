"""PoP / request-binding tests (spec 1.5).

Happy path ALLOW; wrong presenter key -> reject; tampered request
(different amount/resource) -> reject (digest mismatch); stale timestamp
-> reject; replayed nonce -> reject on 2nd call; DST separation -- a
block signature must NOT validate as a PoP signature and vice versa.
"""

import pytest

from helpers import build_simple_chain, new_keypair
from warden import pop
from warden.blocks import Token
from warden.chain import _signing_message as chain_signing_message
from warden.errors import PoPSignatureError, PresenterMismatchError, ReplayError, StalenessError
from warden.nonce import InMemoryNonceCache


def _token_with_binding(token, last_sk, request, ts, nonce=None):
    binding = pop.make_binding(last_sk, request, ts, nonce=nonce)
    return Token(ver=token.ver, blocks=token.blocks, binding=binding.encode()), binding


def test_happy_path_allows():
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    last_sk, last_pk = agent_keys[-1]
    request = {"method": "refund_payment", "resource": "orders/1", "tenant": "t1", "amount": 50}
    ts = 1_000
    token2, binding = _token_with_binding(token, last_sk, request, ts)

    cache = InMemoryNonceCache(clock=lambda: 1_000.0)
    # Should not raise.
    pop.check_pop(token2, request, last_pk, now=1_000, nonce_cache=cache, freshness_secs=60)


def test_wrong_presenter_key_rejected():
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    last_sk, last_pk = agent_keys[-1]
    _, impostor_pk = new_keypair()
    request = {"method": "read", "resource": "orders/1"}
    ts = 1_000
    token2, binding = _token_with_binding(token, last_sk, request, ts)

    cache = InMemoryNonceCache(clock=lambda: 1_000.0)
    with pytest.raises(PresenterMismatchError):
        pop.check_pop(token2, request, impostor_pk, now=1_000, nonce_cache=cache, freshness_secs=60)


def test_tampered_request_amount_rejected():
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    last_sk, last_pk = agent_keys[-1]
    request = {"method": "refund_payment", "resource": "orders/1", "amount": 50}
    ts = 1_000
    token2, binding = _token_with_binding(token, last_sk, request, ts)

    tampered_request = {**request, "amount": 999_999}
    cache = InMemoryNonceCache(clock=lambda: 1_000.0)
    with pytest.raises(PoPSignatureError):
        pop.check_pop(token2, tampered_request, last_pk, now=1_000, nonce_cache=cache, freshness_secs=60)


def test_tampered_request_resource_rejected():
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    last_sk, last_pk = agent_keys[-1]
    request = {"method": "read", "resource": "orders/1"}
    ts = 1_000
    token2, binding = _token_with_binding(token, last_sk, request, ts)

    tampered_request = {**request, "resource": "orders/2"}
    cache = InMemoryNonceCache(clock=lambda: 1_000.0)
    with pytest.raises(PoPSignatureError):
        pop.check_pop(token2, tampered_request, last_pk, now=1_000, nonce_cache=cache, freshness_secs=60)


def test_stale_timestamp_rejected():
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    last_sk, last_pk = agent_keys[-1]
    request = {"method": "read", "resource": "orders/1"}
    ts = 1_000
    token2, binding = _token_with_binding(token, last_sk, request, ts)

    cache = InMemoryNonceCache(clock=lambda: 1_500.0)
    with pytest.raises(StalenessError):
        # now is 500s after ts, freshness window is 60s.
        pop.check_pop(token2, request, last_pk, now=1_500, nonce_cache=cache, freshness_secs=60)


def test_replayed_nonce_rejected_on_second_call():
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    last_sk, last_pk = agent_keys[-1]
    request = {"method": "read", "resource": "orders/1"}
    ts = 1_000
    token2, binding = _token_with_binding(token, last_sk, request, ts)

    cache = InMemoryNonceCache(clock=lambda: 1_000.0)
    pop.check_pop(token2, request, last_pk, now=1_000, nonce_cache=cache, freshness_secs=60)  # first: OK
    with pytest.raises(ReplayError):
        pop.check_pop(token2, request, last_pk, now=1_000, nonce_cache=cache, freshness_secs=60)  # replay


def test_different_nonce_same_request_not_treated_as_replay():
    """Sanity: a fresh nonce for the same logical request is not a
    replay -- only the (nonce) itself is tracked."""
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    last_sk, last_pk = agent_keys[-1]
    request = {"method": "read", "resource": "orders/1"}

    cache = InMemoryNonceCache(clock=lambda: 1_000.0)
    token_a, _ = _token_with_binding(token, last_sk, request, 1_000, nonce=b"\x01" * 16)
    token_b, _ = _token_with_binding(token, last_sk, request, 1_000, nonce=b"\x02" * 16)
    pop.check_pop(token_a, request, last_pk, now=1_000, nonce_cache=cache, freshness_secs=60)
    pop.check_pop(token_b, request, last_pk, now=1_000, nonce_cache=cache, freshness_secs=60)


def test_dst_separation_pop_sig_is_not_a_valid_block_sig():
    """A PoP binding signature must not verify as a block signature, even
    though both are produced by the same agent identity key."""
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=2)
    last_sk, last_pk = agent_keys[-1]
    request = {"method": "read", "resource": "orders/1"}
    binding = pop.make_binding(last_sk, request, ts=1_000)

    # Attempt to reinterpret the PoP sig as if it were block signature #1
    # (verify_key = last_pk, arbitrary prev_sig/index/payload combination
    # -- domain separation means this must never succeed regardless).
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    fake_block_msg = chain_signing_message(1, last_pk, token.blocks[0].sig, blocks[1].encode())
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(last_pk).verify(binding.sig, fake_block_msg)


def test_dst_separation_block_sig_is_not_a_valid_pop_sig():
    """Conversely, a real block signature must not verify as a PoP
    signature over any (nonce, ts, req_digest) message."""
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=2)
    last_sk, last_pk = agent_keys[-1]

    block_sig = token.blocks[1].sig  # signed by agent_keys[0][0], verifies under agent_keys[0][1]...
    signer_pk = agent_keys[0][1]

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    req_digest = pop.compute_req_digest({"method": "read"})
    fake_pop_msg = pop._pop_signing_message(b"\x00" * 16, 1_000, req_digest)
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(signer_pk).verify(block_sig, fake_pop_msg)


def test_normalize_request_omits_missing_fields_deterministically():
    a = pop.normalize_request({"method": "read"})
    b = pop.normalize_request({"method": "read", "resource": None})
    assert a == b == {0: "read"}


def test_digest_differs_for_different_amount():
    d1 = pop.compute_req_digest({"amount": 50})
    d2 = pop.compute_req_digest({"amount": 51})
    assert d1 != d2


def test_empty_binding_placeholder_rejected():
    """A token whose binding is still the Step-1 placeholder (b"") cannot
    be used for PoP checking -- must fail closed, not silently pass."""
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=2)
    last_sk, last_pk = agent_keys[-1]
    cache = InMemoryNonceCache(clock=lambda: 1_000.0)
    with pytest.raises(Exception):
        pop.check_pop(token, {"method": "read"}, last_pk, now=1_000, nonce_cache=cache, freshness_secs=60)
