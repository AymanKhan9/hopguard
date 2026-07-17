"""Shared test helpers: key generation and chain-building utilities.

Not a conftest.py on purpose -- these are plain helper functions imported
explicitly (``from helpers import ...``) by test modules, not pytest
fixtures.
"""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from warden.blocks import Block
from warden.caveats import ActionCaveat, MaxDepthCaveat, MonetaryCaveat, TenantCaveat
from warden.chain import ChainBuilder


def new_keypair():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return sk, pk


def make_block(aud: bytes, iss: bytes = b"agent", cav=(), nbf=0, exp=4_000_000_000, nonce=None, kid=None):
    if nonce is None:
        nonce = b"\x00" * 16
    return Block(v=1, iss=iss, aud=aud, cav=tuple(cav), nbf=nbf, exp=exp, nonce=nonce, kid=kid)


def authority_block(
    aud: bytes,
    actions=("read",),
    max_depth=8,
    tenant=None,
    currency_ceiling=None,
    kid=1,
    **kw,
):
    cav = [ActionCaveat(frozenset(actions)), MaxDepthCaveat(max_depth)]
    if tenant is not None:
        cav.append(TenantCaveat(tenant))
    if currency_ceiling is not None:
        currency, amount = currency_ceiling
        cav.append(MonetaryCaveat(currency, amount))
    return make_block(aud=aud, iss=b"root", cav=cav, kid=kid, **kw)


def build_simple_chain(depth: int, actions=("read", "refund_payment"), max_depth=8, per_hop_cav=None):
    """Build a valid ``depth``-block chain: block 0 is the authority block
    (action allowlist + max_depth set), blocks 1..depth-1 are plain
    re-delegation hops (each optionally carrying ``per_hop_cav``).

    Returns ``(root_pk, root_sk, agent_keys, token, blocks)`` where
    ``agent_keys[k]`` is the ``(sk, pk)`` pair named as ``aud`` in block
    ``k`` -- ``agent_keys[k][0]`` (for ``k < depth - 1``) is the secret
    key that signs block ``k + 1``; ``agent_keys[depth - 1]`` is the
    final leaf identity and never signs anything in this chain.
    """
    assert depth >= 1
    root_sk, root_pk = new_keypair()
    agent_keys = [new_keypair() for _ in range(depth)]
    builder = ChainBuilder(root_pk)
    blocks = []

    block0 = authority_block(aud=agent_keys[0][1], actions=actions, max_depth=max_depth)
    builder.add(root_sk, block0)
    blocks.append(block0)

    for i in range(1, depth):
        cav = list(per_hop_cav) if per_hop_cav else []
        aud = agent_keys[i][1]
        nonce = bytes([i % 256]) + b"\x00" * 15
        block = make_block(aud=aud, iss=f"agent-{i - 1}".encode(), cav=cav, nonce=nonce)
        signer_sk = agent_keys[i - 1][0]
        builder.add(signer_sk, block)
        blocks.append(block)

    token = builder.token()
    return root_pk, root_sk, agent_keys, token, blocks
