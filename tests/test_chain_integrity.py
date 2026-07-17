"""Chain-integrity tests (spec 1.3, Verification section).

Happy path multi-hop verify succeeds; then each of forge (bad sig),
reorder blocks (including a middle-block reorder), splice a block from a
second token, graft a block from a chain that reaches the same agent
identity at the same depth, and truncate the trailing block must all FAIL
verification against root_pk. Also confirms the block-0 boundary
(verify_key = root_pk, prev_sig = b"") with both a positive and a
tampered vector.

Construction under test (Biscuit-v2-style transcript binding): each
block's signed message commits to (index, verify_key, prev_sig,
cbor(block)) -- see warden/chain.py module docstring for the full
rationale, in particular why binding to the *previous signature*
(prev_sig), not just the previous aud, is what closes reorder/splice/
graft attacks even when the same agent identity is reused across chains.
"""

import pytest

from helpers import authority_block, build_simple_chain, make_block, new_keypair
from warden.blocks import SignedBlock, Token
from warden.chain import ChainBuilder, _signing_message, verify_chain
from warden.errors import ChainIntegrityError


def test_happy_path_multi_hop_verify_succeeds():
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=4)
    verified = verify_chain(root_pk, token)
    assert len(verified) == 4
    for got, expected in zip(verified, blocks):
        assert got == expected


def test_happy_path_single_block_authority_only():
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    block0 = authority_block(aud=agent_pk, actions=("read",), max_depth=1)
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    token = builder.token()
    verified = verify_chain(root_pk, token)
    assert len(verified) == 1
    assert verified[0] == block0


def test_forged_signature_rejected():
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    # Tamper the last block's signature bytes.
    bad_sig = bytes([token.blocks[-1].sig[0] ^ 0xFF]) + token.blocks[-1].sig[1:]
    tampered_blocks = list(token.blocks[:-1]) + [
        SignedBlock(block_bytes=token.blocks[-1].block_bytes, sig=bad_sig)
    ]
    tampered_token = Token(ver=token.ver, blocks=tuple(tampered_blocks), binding=token.binding)
    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, tampered_token)


def test_tampered_block_bytes_rejected():
    """Flipping a bit in the signed block payload (not just the sig) must
    also break verification -- the signature covers the exact bytes."""
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    original = token.blocks[-1].block_bytes
    tampered_bytes = bytes([original[0] ^ 0x01]) + original[1:]
    tampered_blocks = list(token.blocks[:-1]) + [
        SignedBlock(block_bytes=tampered_bytes, sig=token.blocks[-1].sig)
    ]
    tampered_token = Token(ver=token.ver, blocks=tuple(tampered_blocks), binding=token.binding)
    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, tampered_token)


def test_reorder_blocks_rejected():
    """Swapping two middle blocks breaks both the aud-linkage (verify_key)
    AND the prev_sig transcript binding at every position from the swap
    onward."""
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=4)
    reordered = (token.blocks[0], token.blocks[2], token.blocks[1], token.blocks[3])
    reordered_token = Token(ver=token.ver, blocks=reordered, binding=token.binding)
    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, reordered_token)


def test_middle_block_reorder_rejected_in_longer_chain():
    """Explicitly exercise a reorder that happens strictly in the middle
    of a longer (5-block) chain, leaving the first and last blocks in
    place, to isolate the transcript-binding break from any edge effects
    at the chain boundaries."""
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=5)
    b = list(token.blocks)
    b[2], b[3] = b[3], b[2]  # swap blocks at index 2 and 3 only
    reordered_token = Token(ver=token.ver, blocks=tuple(b), binding=token.binding)
    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, reordered_token)


def test_splice_block_from_second_token_rejected():
    """A block signed as part of a *different* chain (different root,
    different prev_sig transcript) cannot be spliced into this one, even
    if by construction its signer happens to be a valid agent in this
    chain's aud-linkage at that position."""
    root_pk_a, root_sk_a, agent_keys_a, token_a, blocks_a = build_simple_chain(depth=4)
    root_pk_b, root_sk_b, agent_keys_b, token_b, blocks_b = build_simple_chain(depth=4)

    # Splice token_b's block 2 into token_a's chain at position 2.
    spliced_blocks = (
        token_a.blocks[0],
        token_a.blocks[1],
        token_b.blocks[2],
        token_a.blocks[3],
    )
    spliced_token = Token(ver=token_a.ver, blocks=spliced_blocks, binding=token_a.binding)
    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk_a, spliced_token)


def test_splice_same_agent_identity_across_two_chains_rejected():
    """Even when the SAME agent identity key signs a hop at the same
    depth in two different chains (e.g. an agent that legitimately serves
    two different delegation chains), a block from chain B cannot be
    grafted into chain A: verify_key at that position is identical in
    both chains (shared_agent_pk), but prev_sig differs (chain A's
    block-1 signature vs chain B's), so the transcript-binding commitment
    in chain B's block 2 signature does not match chain A's expected
    message."""
    shared_agent_sk, shared_agent_pk = new_keypair()
    root_sk_a, root_pk_a = new_keypair()
    root_sk_b, root_pk_b = new_keypair()
    leaf_a_sk, leaf_a_pk = new_keypair()
    leaf_b_sk, leaf_b_pk = new_keypair()

    mid_sk_a, mid_pk_a = new_keypair()
    mid_sk_b, mid_pk_b = new_keypair()

    # Chain A: root_a -> mid_a -> shared_agent -> leaf_a
    block0_a = authority_block(aud=mid_pk_a, actions=("read",), max_depth=8)
    block1_a = make_block(aud=shared_agent_pk, iss=b"mid_a")
    block2_a = make_block(aud=leaf_a_pk, iss=b"shared")
    builder_a = ChainBuilder(root_pk_a)
    builder_a.add(root_sk_a, block0_a)
    builder_a.add(mid_sk_a, block1_a)
    builder_a.add(shared_agent_sk, block2_a)
    token_a = builder_a.token()
    assert len(verify_chain(root_pk_a, token_a)) == 3

    # Chain B: root_b -> mid_b -> shared_agent -> leaf_b
    block0_b = authority_block(aud=mid_pk_b, actions=("read",), max_depth=8)
    block1_b = make_block(aud=shared_agent_pk, iss=b"mid_b")
    block2_b = make_block(aud=leaf_b_pk, iss=b"shared")
    builder_b = ChainBuilder(root_pk_b)
    builder_b.add(root_sk_b, block0_b)
    builder_b.add(mid_sk_b, block1_b)
    builder_b.add(shared_agent_sk, block2_b)
    token_b = builder_b.token()
    assert len(verify_chain(root_pk_b, token_b)) == 3

    # Attempt: splice chain B's block 2 (signed by shared_agent_sk, a
    # signature that IS valid under shared_agent_pk) into chain A in place
    # of chain A's own block 2. verify_key at position 2 is the same
    # (shared_agent_pk) in both chains, so this specifically tests that
    # the embedded prev_sig (chain A's block-1 sig vs chain B's block-1
    # sig -- necessarily different values) still catches the graft.
    assert token_a.blocks[1].sig != token_b.blocks[1].sig
    spliced = (token_a.blocks[0], token_a.blocks[1], token_b.blocks[2])
    spliced_token = Token(ver=token_a.ver, blocks=spliced, binding=b"")
    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk_a, spliced_token)


def test_truncate_trailing_block_changes_chain_but_verifies_shorter_chain():
    """Chain-integrity verification of a truncated chain (drop the last
    block) succeeds on its own terms -- the chain up to that point is
    still validly signed. Truncation-as-widening-attack is closed by PoP
    binding to the LAST block's aud key (spec 1.5, out of scope for Step
    1) -- an attacker who only holds an earlier hop's key cannot prove
    possession of the final aud. This test documents that chain-integrity
    alone does not detect truncation; it only confirms the truncated
    prefix still verifies (as expected) and that it is a *different,
    shorter* chain (fewer blocks) rather than the original."""
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=4)
    truncated_token = Token(ver=token.ver, blocks=token.blocks[:-1], binding=token.binding)
    verified = verify_chain(root_pk, truncated_token)
    assert len(verified) == 3
    assert len(token.blocks) == 4


def test_truncate_then_append_forged_block_rejected():
    """A more realistic truncation attack: drop the last (real) block and
    append a forged one trying to claim broader aud/caveats. Must fail
    because the attacker does not hold the secret key named by the new
    prior block's aud."""
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=3)
    attacker_sk, attacker_pk = new_keypair()
    forged_leaf_sk, forged_leaf_pk = new_keypair()

    forged_block = make_block(aud=forged_leaf_pk, iss=b"attacker")

    prev_blocks = token.blocks[:-1]
    prefix_token = Token(ver=token.ver, blocks=prev_blocks, binding=b"")
    verify_chain(root_pk, prefix_token)  # sanity: prefix is valid on its own

    index = len(prev_blocks)
    # Replay the rolling (verify_key, prev_sig) state through the valid prefix.
    verify_key = root_pk
    prev_sig = b""
    for sb in prev_blocks:
        prev_sig = sb.sig
        verify_key = sb.block().aud
    msg = _signing_message(index, verify_key, prev_sig, forged_block.encode())
    forged_sig = attacker_sk.sign(msg)  # signed by attacker, not the real signer (verify_key)
    forged_signed_block = SignedBlock(block_bytes=forged_block.encode(), sig=forged_sig)

    attack_token = Token(ver=token.ver, blocks=prev_blocks + (forged_signed_block,), binding=b"")
    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, attack_token)


def test_algorithm_downgrade_unsupported_version_rejected():
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    block0 = make_block(aud=agent_pk, iss=b"root")
    object.__setattr__(block0, "v", 0)  # simulate a "none"/downgraded version
    builder = ChainBuilder(root_pk)
    with pytest.raises(ValueError):
        builder.add(root_sk, block0)


def test_algorithm_downgrade_detected_at_verify_time():
    """Even if a block with v != 1 somehow got signed (e.g. by a future
    buggy issuer), verify_chain must still reject it -- defense in depth
    at the verification boundary, not just at sign time."""
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    good_block = authority_block(aud=agent_pk, actions=("read",), max_depth=2)

    # Hand-craft a "v=2" variant of the same block's CBOR map and sign
    # that instead, bypassing sign_block0's own version guard to simulate
    # a compromised/buggy issuer.
    from warden import codec

    bad_map = good_block.to_map()
    bad_map[0] = 2
    bad_bytes = codec.dumps(bad_map)
    msg = _signing_message(0, root_pk, b"", bad_bytes)
    sig = root_sk.sign(msg)
    bad_signed_block = SignedBlock(block_bytes=bad_bytes, sig=sig)
    bad_token = Token(ver=1, blocks=(bad_signed_block,), binding=b"")

    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, bad_token)


def test_block0_boundary_positive_vector():
    """Positive vector: block 0's signed message uses verify_key=root_pk
    and prev_sig=b"", exactly as sign_block0 / ChainBuilder produce."""
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    block0 = authority_block(aud=agent_pk, actions=("read",), max_depth=2)
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    token = builder.token()
    verified = verify_chain(root_pk, token)
    assert verified == [block0]


def test_block0_boundary_tampered_vector_wrong_verify_key_rejected():
    """Tampered vector: if block 0 were (incorrectly) signed with a
    verify_key other than root_pk, verification against root_pk must
    fail -- this pins the block-0 boundary condition (verify_key
    initialized to root_pk) as load-bearing, not incidental."""
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    _, wrong_pk = new_keypair()
    block0 = authority_block(aud=agent_pk, actions=("read",), max_depth=2)

    payload = block0.encode()
    msg = _signing_message(0, wrong_pk, b"", payload)  # WRONG: should be root_pk
    sig = root_sk.sign(msg)
    signed_block = SignedBlock(block_bytes=payload, sig=sig)
    token = Token(ver=1, blocks=(signed_block,), binding=b"")

    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, token)


def test_block0_boundary_tampered_vector_nonempty_prev_sig_rejected():
    """Tampered vector: if block 0 were (incorrectly) signed with a
    non-empty prev_sig, verification must fail -- pins prev_sig=b"" as
    the other half of the block-0 boundary condition."""
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    block0 = authority_block(aud=agent_pk, actions=("read",), max_depth=2)

    payload = block0.encode()
    fake_prev_sig = b"\x01" * 64
    msg = _signing_message(0, root_pk, fake_prev_sig, payload)  # WRONG: should be b""
    sig = root_sk.sign(msg)
    signed_block = SignedBlock(block_bytes=payload, sig=sig)
    token = Token(ver=1, blocks=(signed_block,), binding=b"")

    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, token)


def test_empty_chain_rejected():
    root_sk, root_pk = new_keypair()
    token = Token(ver=1, blocks=(), binding=b"")
    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, token)


def test_non_authority_block_with_kid_rejected():
    root_pk, root_sk, agent_keys, token, blocks = build_simple_chain(depth=2)
    # Sneak a kid onto block 1 (non-authority) and re-sign it correctly so
    # only the "kid on non-authority block" structural rule is exercised.
    from warden import codec

    b1 = token.blocks[1].block()
    m = b1.to_map()
    m[7] = 99  # kid
    new_bytes = codec.dumps(m)
    # verify_key at i=1 is block0.aud (agent_keys[0][1]); prev_sig at i=1
    # is block 0's signature.
    verify_key = blocks[0].aud
    prev_sig = token.blocks[0].sig
    msg = _signing_message(1, verify_key, prev_sig, new_bytes)
    sig = agent_keys[0][0].sign(msg)
    tampered = SignedBlock(block_bytes=new_bytes, sig=sig)
    tampered_token = Token(ver=token.ver, blocks=(token.blocks[0], tampered), binding=token.binding)
    with pytest.raises(ChainIntegrityError):
        verify_chain(root_pk, tampered_token)
