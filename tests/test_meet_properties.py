"""Meet-computation property tests (spec 1.4 + Verification section --
"highest priority: bugs here = vulns").

Generates random valid multi-block chains (random per-hop caveat sets)
and asserts:

- effective scope is monotonically non-increasing with depth for every
  caveat type (action, resource, tenant, monetary, quantity, max_depth,
  TTL);
- no appended block can ever widen action/resource/tenant/ceiling/TTL/depth
  relative to any shorter prefix of the same chain.

These tests exercise ``effective_constraints`` directly on ``Block``
sequences (not full signed chains) -- meet-computation correctness is
independent of the Ed25519 chain signing/verification, which is
exhaustively covered separately in test_chain_integrity.py. Skipping real
signing here lets hypothesis explore far more chain shapes per run.
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from warden.blocks import Block
from warden.caveats import (
    ActionCaveat,
    GenericCaveat,
    MaxDepthCaveat,
    MonetaryCaveat,
    QuantityCaveat,
    ResourceCaveat,
    TenantCaveat,
    effective_constraints,
)

ACTIONS_POOL = ("read", "write", "delete", "admin", "refund_payment", "export")
RESOURCE_POOL = ("orders/*", "invoices/*", "tickets/123", "*", "customers/42/*")
TENANT_POOL = ("tenant-a", "tenant-b", "tenant-c")
CURRENCY_POOL = ("USD", "EUR")
QUANTITY_KEY_POOL = ("rows", "calls", "items")
GENERIC_KEY_POOL = ("region", "env")
GENERIC_VAL_POOL = ("us", "eu", "ap", "dev", "prod")


def _dummy_pubkey(tag: int) -> bytes:
    return bytes([tag % 256]) + bytes(31)


def _dummy_nonce(tag: int) -> bytes:
    return bytes([tag % 256]) * 16


@st.composite
def optional_caveats(draw, allow_action=True, allow_depth=True):
    """Draw a small random set of caveats of assorted types (0 or more of
    each), used for non-authority blocks."""
    cav = []
    if allow_action and draw(st.booleans()):
        subset = draw(st.sets(st.sampled_from(ACTIONS_POOL), min_size=1))
        cav.append(ActionCaveat(frozenset(subset)))
    if draw(st.booleans()):
        patterns = draw(st.lists(st.sampled_from(RESOURCE_POOL), min_size=1, max_size=3, unique=True))
        cav.append(ResourceCaveat(tuple(patterns)))
    if draw(st.booleans()):
        cav.append(TenantCaveat(draw(st.sampled_from(TENANT_POOL))))
    if draw(st.booleans()):
        currency = draw(st.sampled_from(CURRENCY_POOL))
        amount = draw(st.integers(min_value=0, max_value=1_000_000))
        cav.append(MonetaryCaveat(currency, amount))
    if draw(st.booleans()):
        key = draw(st.sampled_from(QUANTITY_KEY_POOL))
        count = draw(st.integers(min_value=0, max_value=10_000))
        cav.append(QuantityCaveat(key, count))
    if allow_depth and draw(st.booleans()):
        cav.append(MaxDepthCaveat(draw(st.integers(min_value=1, max_value=32))))
    if draw(st.booleans()):
        key = draw(st.sampled_from(GENERIC_KEY_POOL))
        vals = draw(st.sets(st.sampled_from(GENERIC_VAL_POOL), min_size=1))
        cav.append(GenericCaveat(key, tuple(vals)))
    return cav


@st.composite
def valid_chain(draw, min_depth=1, max_depth=6):
    depth = draw(st.integers(min_value=min_depth, max_value=max_depth))

    # Block 0 (authority) MUST have an action allowlist + max_depth
    # (spec 1.4 default-deny floor) so effective_constraints doesn't raise.
    action0 = draw(st.sets(st.sampled_from(ACTIONS_POOL), min_size=1))
    depth0 = draw(st.integers(min_value=depth, max_value=32))  # >= chain length so depth check doesn't dominate
    extra0 = draw(optional_caveats(allow_action=False, allow_depth=False))
    cav0 = [ActionCaveat(frozenset(action0)), MaxDepthCaveat(depth0)] + extra0

    nbf0 = draw(st.integers(min_value=0, max_value=1000))
    exp0 = draw(st.integers(min_value=nbf0 + 1, max_value=nbf0 + 1_000_000))

    blocks = [
        Block(
            v=1,
            iss=b"root",
            aud=_dummy_pubkey(1),
            cav=tuple(cav0),
            nbf=nbf0,
            exp=exp0,
            nonce=_dummy_nonce(0),
            kid=1,
        )
    ]

    for i in range(1, depth):
        cav_i = draw(optional_caveats())
        nbf_i = draw(st.integers(min_value=0, max_value=1000))
        exp_i = draw(st.integers(min_value=nbf_i + 1, max_value=nbf_i + 1_000_000))
        blocks.append(
            Block(
                v=1,
                iss=f"agent-{i}".encode(),
                aud=_dummy_pubkey(i + 1),
                cav=tuple(cav_i),
                nbf=nbf_i,
                exp=exp_i,
                nonce=_dummy_nonce(i),
                kid=None,
            )
        )
    return blocks


@given(blocks=valid_chain(min_depth=1, max_depth=6))
@settings(max_examples=200)
def test_action_allowlist_monotonically_non_increasing(blocks):
    prev_actions = None
    for k in range(1, len(blocks) + 1):
        eff = effective_constraints(blocks[:k])
        assert eff.actions is not None  # block0 always sets the floor
        if prev_actions is not None:
            assert eff.actions <= prev_actions  # subset-or-equal: never widens
        prev_actions = eff.actions


@given(blocks=valid_chain(min_depth=1, max_depth=6))
@settings(max_examples=200)
def test_max_depth_monotonically_non_increasing(blocks):
    prev = None
    for k in range(1, len(blocks) + 1):
        eff = effective_constraints(blocks[:k])
        assert eff.max_depth is not None
        if prev is not None:
            assert eff.max_depth <= prev
        prev = eff.max_depth


@given(blocks=valid_chain(min_depth=1, max_depth=6))
@settings(max_examples=200)
def test_monetary_ceilings_monotonically_non_increasing_per_currency(blocks):
    prev = {}
    for k in range(1, len(blocks) + 1):
        eff = effective_constraints(blocks[:k])
        # Once a currency has a ceiling, it must never disappear in a
        # longer prefix, and its value must never increase.
        for currency, amount in prev.items():
            assert currency in eff.monetary_ceilings
            assert eff.monetary_ceilings[currency] <= amount
        prev = dict(eff.monetary_ceilings)


@given(blocks=valid_chain(min_depth=1, max_depth=6))
@settings(max_examples=200)
def test_quantity_ceilings_monotonically_non_increasing_per_key(blocks):
    prev = {}
    for k in range(1, len(blocks) + 1):
        eff = effective_constraints(blocks[:k])
        for key, count in prev.items():
            assert key in eff.quantity_ceilings
            assert eff.quantity_ceilings[key] <= count
        prev = dict(eff.quantity_ceilings)


@given(blocks=valid_chain(min_depth=1, max_depth=6))
@settings(max_examples=200)
def test_generic_caveat_monotonically_non_increasing_per_key(blocks):
    prev = {}
    for k in range(1, len(blocks) + 1):
        eff = effective_constraints(blocks[:k])
        for key, vals in prev.items():
            assert key in eff.generic
            assert eff.generic[key] <= vals
        prev = dict(eff.generic)


@given(blocks=valid_chain(min_depth=1, max_depth=6))
@settings(max_examples=200)
def test_resource_groups_only_ever_grow_never_shrink(blocks):
    """Resource requirement groups accumulate monotonically -- every
    group present at a shorter prefix must still be present (as a
    sub-multiset) at any longer prefix, so a downstream request can only
    face equal-or-more resource constraints, never fewer."""
    prev_groups = ()
    for k in range(1, len(blocks) + 1):
        eff = effective_constraints(blocks[:k])
        assert len(eff.resource_groups) >= len(prev_groups)
        # prev_groups must be a sub-multiset of eff.resource_groups
        remaining = list(eff.resource_groups)
        for g in prev_groups:
            assert g in remaining
            remaining.remove(g)
        prev_groups = eff.resource_groups


@given(blocks=valid_chain(min_depth=1, max_depth=6))
@settings(max_examples=200)
def test_tenant_cannot_be_rebound_once_set_without_conflict(blocks):
    """Once a tenant is established, appending a block with a different
    tenant flips to conflict (empty meet -> DENY at request time) and
    conflict is sticky -- it can never resolve back to an unconflicted
    single tenant value on a longer prefix."""
    prev_tenant = None
    prev_conflict = False
    for k in range(1, len(blocks) + 1):
        eff = effective_constraints(blocks[:k])
        if prev_conflict:
            assert eff.tenant_conflict  # conflict is permanent
        if prev_tenant is not None and not prev_conflict:
            assert eff.tenant == prev_tenant or eff.tenant_conflict
        prev_tenant = eff.tenant
        prev_conflict = eff.tenant_conflict


@given(blocks=valid_chain(min_depth=1, max_depth=6))
@settings(max_examples=200)
def test_ttl_exp_non_increasing_nbf_non_decreasing(blocks):
    prev_exp = None
    prev_nbf = None
    for k in range(1, len(blocks) + 1):
        eff = effective_constraints(blocks[:k])
        if prev_exp is not None:
            assert eff.exp <= prev_exp  # cannot extend validity forward
        if prev_nbf is not None:
            assert eff.nbf >= prev_nbf  # cannot pull validity start earlier
        prev_exp = eff.exp
        prev_nbf = eff.nbf


@given(blocks=valid_chain(min_depth=2, max_depth=6))
@settings(max_examples=200)
def test_appending_last_block_never_widens_any_dimension(blocks):
    """Directly test the spec's phrasing: 'no appended block can ever
    widen action/resource/tenant/ceiling/TTL/depth'. Compare the full
    chain against the chain with its last block removed."""
    eff_full = effective_constraints(blocks)
    eff_prefix = effective_constraints(blocks[:-1])

    assert eff_full.actions <= eff_prefix.actions
    assert eff_full.max_depth <= eff_prefix.max_depth
    assert eff_full.exp <= eff_prefix.exp
    assert eff_full.nbf >= eff_prefix.nbf
    for currency, amount in eff_prefix.monetary_ceilings.items():
        assert eff_full.monetary_ceilings.get(currency, amount) <= amount
    for key, count in eff_prefix.quantity_ceilings.items():
        assert eff_full.quantity_ceilings.get(key, count) <= count
    for key, vals in eff_prefix.generic.items():
        assert eff_full.generic.get(key, vals) <= vals
    if eff_prefix.tenant_conflict:
        assert eff_full.tenant_conflict
    remaining = list(eff_full.resource_groups)
    for g in eff_prefix.resource_groups:
        assert g in remaining
        remaining.remove(g)
