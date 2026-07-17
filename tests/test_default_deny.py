"""Default-deny / fail-closed tests (spec 1.4).

- Authority block (block 0) missing an action allowlist -> verification
  fails (not "unrestricted").
- Authority block missing max_depth -> fails.
- A DT-gated action whose effective allowlist is the universe (no block
  ever constrained it) -> DENY, never ALLOW.
- Attenuation (child blocks) can only narrow a floor issuance already
  set; it can never be the thing that establishes the floor.
"""

import pytest

from helpers import make_block, new_keypair
from warden.caveats import (
    ActionCaveat,
    Decision,
    EffectiveConstraints,
    MaxDepthCaveat,
    MonetaryCaveat,
    check_request,
    effective_constraints,
)
from warden.chain import ChainBuilder, verify_chain
from warden.errors import DefaultDenyError


def test_block0_missing_action_allowlist_fails_verification():
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    # Block 0 has max_depth but NO action allowlist.
    block0 = make_block(aud=agent_pk, iss=b"root", cav=[MaxDepthCaveat(4)], kid=1)
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    token = builder.token()

    blocks = verify_chain(root_pk, token)  # chain signature itself is fine
    with pytest.raises(DefaultDenyError):
        effective_constraints(blocks)


def test_block0_missing_max_depth_fails_verification():
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    # Block 0 has an action allowlist but NO max_depth.
    block0 = make_block(aud=agent_pk, iss=b"root", cav=[ActionCaveat(frozenset({"read"}))], kid=1)
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    token = builder.token()

    blocks = verify_chain(root_pk, token)
    with pytest.raises(DefaultDenyError):
        effective_constraints(blocks)


def test_block0_missing_both_fails_verification():
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    block0 = make_block(aud=agent_pk, iss=b"root", cav=[], kid=1)
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    token = builder.token()
    blocks = verify_chain(root_pk, token)
    with pytest.raises(DefaultDenyError):
        effective_constraints(blocks)


def test_child_block_cannot_establish_missing_floor():
    """A child block adding an action allowlist does NOT rescue a chain
    whose authority block never set one -- the floor MUST come from block
    0 itself, attenuation can only narrow an existing floor."""
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    leaf_sk, leaf_pk = new_keypair()

    block0 = make_block(aud=agent_pk, iss=b"root", cav=[MaxDepthCaveat(4)], kid=1)  # no action allowlist
    block1 = make_block(aud=leaf_pk, iss=b"agent", cav=[ActionCaveat(frozenset({"read"}))])

    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    builder.add(agent_sk, block1)
    token = builder.token()

    blocks = verify_chain(root_pk, token)
    with pytest.raises(DefaultDenyError):
        effective_constraints(blocks)


def test_gated_action_with_universe_allowlist_denies():
    """Defensive check independent of effective_constraints' own
    validation: if a caller hands check_request an EffectiveConstraints
    with actions=None (universe / unconstrained), the decision MUST be
    DENY, never ALLOW."""
    eff = EffectiveConstraints(
        actions=None,
        resource_groups=(),
        tenant=None,
        tenant_conflict=False,
        monetary_ceilings={},
        quantity_ceilings={},
        max_depth=4,
        generic={},
        nbf=0,
        exp=4_000_000_000,
        block_count=1,
    )
    result = check_request(eff, {"action": "delete_everything"})
    assert result.decision == Decision.DENY


def test_gated_action_with_missing_max_depth_denies():
    eff = EffectiveConstraints(
        actions=frozenset({"read"}),
        resource_groups=(),
        tenant=None,
        tenant_conflict=False,
        monetary_ceilings={},
        quantity_ceilings={},
        max_depth=None,
        generic={},
        nbf=0,
        exp=4_000_000_000,
        block_count=1,
    )
    result = check_request(eff, {"action": "read"})
    assert result.decision == Decision.DENY


def test_valid_authority_block_allows_within_floor():
    """Sanity counterpart: a properly-floored authority block DOES allow
    an in-scope request."""
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    block0 = make_block(
        aud=agent_pk,
        iss=b"root",
        cav=[ActionCaveat(frozenset({"read"})), MaxDepthCaveat(4)],
        kid=1,
    )
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    token = builder.token()
    blocks = verify_chain(root_pk, token)
    eff = effective_constraints(blocks)
    result = check_request(eff, {"action": "read"})
    assert result.decision == Decision.ALLOW


def test_attenuation_can_only_narrow_never_widen_action_allowlist():
    """A child block listing MORE actions than the parent must not widen
    the effective allowlist -- meet (intersection) removes the extras."""
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    leaf_sk, leaf_pk = new_keypair()

    block0 = make_block(
        aud=agent_pk,
        iss=b"root",
        cav=[ActionCaveat(frozenset({"read"})), MaxDepthCaveat(4)],
        kid=1,
    )
    # Malicious/buggy child tries to add "delete" and "admin" -- must not
    # end up in the effective allowlist.
    block1 = make_block(
        aud=leaf_pk, iss=b"agent", cav=[ActionCaveat(frozenset({"read", "delete", "admin"}))]
    )
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    builder.add(agent_sk, block1)
    token = builder.token()
    blocks = verify_chain(root_pk, token)
    eff = effective_constraints(blocks)
    assert eff.actions == frozenset({"read"})
    assert check_request(eff, {"action": "delete"}).decision == Decision.DENY
    assert check_request(eff, {"action": "read"}).decision == Decision.ALLOW


def test_attenuation_cannot_raise_monetary_ceiling():
    root_sk, root_pk = new_keypair()
    agent_sk, agent_pk = new_keypair()
    leaf_sk, leaf_pk = new_keypair()

    block0 = make_block(
        aud=agent_pk,
        iss=b"root",
        cav=[
            ActionCaveat(frozenset({"refund_payment"})),
            MaxDepthCaveat(4),
            MonetaryCaveat("USD", 50),
        ],
        kid=1,
    )
    # Child tries to RAISE the ceiling to 999999 -- must not succeed.
    block1 = make_block(aud=leaf_pk, iss=b"agent", cav=[MonetaryCaveat("USD", 999_999)])
    builder = ChainBuilder(root_pk)
    builder.add(root_sk, block0)
    builder.add(agent_sk, block1)
    token = builder.token()
    blocks = verify_chain(root_pk, token)
    eff = effective_constraints(blocks)
    assert eff.monetary_ceilings["USD"] == 50
    result = check_request(eff, {"action": "refund_payment", "currency": "USD", "amount_minor": 9999})
    assert result.decision == Decision.DENY
