"""Caveat tagged union and the meet-semilattice effective-constraint
evaluator (spec 1.4).

The verifier never reads "the current scope" off the last block. It
computes the effective constraint as the MEET (intersection / minimum) of
every block's caveats and every caveat of every block must be satisfied.
That is what makes narrowing a structural property instead of a
convention: an appended block can restrict the meet further but can never
widen it back out.

Fail-closed default-deny (spec 1.4, both MUSTs):

1. The authority block (block 0) MUST carry at least a type-0 action
   allowlist and a type-5 max_depth. ``effective_constraints`` raises
   ``DefaultDenyError`` if either is missing -- this is enforced at the
   one place block 0 is built (issuance) and re-checked here at every
   verification.
2. ``check_request`` never treats an absent/"universe" action allowlist as
   permission. If the effective allowlist is ``None`` (no block ever
   constrained it), the decision is DENY, never ALLOW -- independent of
   whether (1) already should have caught this, so that a bug or a
   hand-built ``EffectiveConstraints`` cannot silently open the gate.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from .errors import DefaultDenyError, MalformedCaveatError

# ---------------------------------------------------------------------------
# Caveat tags
# ---------------------------------------------------------------------------

CAV_ACTION = 0
CAV_RESOURCE = 1
CAV_TENANT = 2
CAV_MONETARY = 3
CAV_QUANTITY = 4
CAV_MAX_DEPTH = 5
CAV_GENERIC = 6


@dataclass(frozen=True)
class ActionCaveat:
    """[0, [action...]] -- action allowlist."""

    actions: frozenset

    def to_cbor(self):
        return [CAV_ACTION, sorted(self.actions)]


@dataclass(frozen=True)
class ResourceCaveat:
    """[1, [resource_pattern...]] -- resource scope (glob patterns)."""

    patterns: tuple

    def to_cbor(self):
        return [CAV_RESOURCE, list(self.patterns)]


@dataclass(frozen=True)
class TenantCaveat:
    """[2, tenant_id] -- tenant binding."""

    tenant: Any

    def to_cbor(self):
        return [CAV_TENANT, self.tenant]


@dataclass(frozen=True)
class MonetaryCaveat:
    """[3, currency, amount_minor] -- monetary ceiling."""

    currency: str
    amount_minor: int

    def to_cbor(self):
        return [CAV_MONETARY, self.currency, self.amount_minor]


@dataclass(frozen=True)
class QuantityCaveat:
    """[4, quantity_key, count] -- quantity ceiling."""

    key: str
    count: int

    def to_cbor(self):
        return [CAV_QUANTITY, self.key, self.count]


@dataclass(frozen=True)
class MaxDepthCaveat:
    """[5, max_depth] -- max re-delegation depth."""

    max_depth: int

    def to_cbor(self):
        return [CAV_MAX_DEPTH, self.max_depth]


@dataclass(frozen=True)
class GenericCaveat:
    """[6, key, [allowed_val...]] -- generic extensibility."""

    key: Any
    values: tuple

    def to_cbor(self):
        return [CAV_GENERIC, self.key, list(self.values)]


Caveat = (
    ActionCaveat
    | ResourceCaveat
    | TenantCaveat
    | MonetaryCaveat
    | QuantityCaveat
    | MaxDepthCaveat
    | GenericCaveat
)


def encode_caveat(c: Caveat) -> list:
    return c.to_cbor()


def decode_caveat(obj) -> Caveat:
    if not isinstance(obj, list) or len(obj) < 2:
        raise MalformedCaveatError(f"caveat must be a [tag, ...] array, got {obj!r}")
    tag = obj[0]
    if tag == CAV_ACTION:
        if len(obj) != 2 or not isinstance(obj[1], list):
            raise MalformedCaveatError("action caveat must be [0, [action...]]")
        return ActionCaveat(actions=frozenset(obj[1]))
    if tag == CAV_RESOURCE:
        if len(obj) != 2 or not isinstance(obj[1], list):
            raise MalformedCaveatError("resource caveat must be [1, [pattern...]]")
        return ResourceCaveat(patterns=tuple(obj[1]))
    if tag == CAV_TENANT:
        if len(obj) != 2:
            raise MalformedCaveatError("tenant caveat must be [2, tenant_id]")
        return TenantCaveat(tenant=obj[1])
    if tag == CAV_MONETARY:
        if len(obj) != 3:
            raise MalformedCaveatError("monetary caveat must be [3, currency, amount_minor]")
        return MonetaryCaveat(currency=obj[1], amount_minor=obj[2])
    if tag == CAV_QUANTITY:
        if len(obj) != 3:
            raise MalformedCaveatError("quantity caveat must be [4, quantity_key, count]")
        return QuantityCaveat(key=obj[1], count=obj[2])
    if tag == CAV_MAX_DEPTH:
        if len(obj) != 2:
            raise MalformedCaveatError("max_depth caveat must be [5, max_depth]")
        return MaxDepthCaveat(max_depth=obj[1])
    if tag == CAV_GENERIC:
        if len(obj) != 3 or not isinstance(obj[2], list):
            raise MalformedCaveatError("generic caveat must be [6, key, [val...]]")
        return GenericCaveat(key=obj[1], values=tuple(obj[2]))
    raise MalformedCaveatError(f"unknown caveat tag {tag!r}")


# ---------------------------------------------------------------------------
# Meet evaluator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EffectiveConstraints:
    """The meet (intersection / minimum) of every caveat across every
    block in the chain. ``None`` for a dimension means "no block ever
    constrained this dimension" -- the meet-identity / universe element.

    NOTE: for a dimension gated at issuance (action allowlist, per spec
    1.4), ``effective_constraints`` refuses to even return a value where
    ``actions is None`` for a validly-issued chain -- it raises
    ``DefaultDenyError`` first. ``actions`` can still legitimately be
    ``None`` if a caller builds an ``EffectiveConstraints`` by hand
    (e.g. in tests exercising ``check_request`` directly), which is why
    ``check_request`` independently re-checks it.
    """

    actions: Optional[frozenset]
    # One "requirement group" per type-1 caveat instance encountered
    # anywhere in the chain. The request's resource must match at least
    # one pattern within *every* group (AND across groups, OR within a
    # group) -- "a pattern in every type-1 block", generalized to every
    # type-1 caveat instance so a block with multiple resource caveats is
    # handled conservatively too.
    resource_groups: tuple
    tenant: Optional[Any]
    tenant_conflict: bool
    monetary_ceilings: dict  # currency -> min amount_minor
    quantity_ceilings: dict  # key -> min count
    max_depth: Optional[int]
    generic: dict  # key -> frozenset (intersection of allowed values)
    nbf: int  # max(nbf) across blocks -- cannot be pushed earlier
    exp: Optional[int]  # min(exp) across blocks -- cannot be extended
    block_count: int


def _resource_matches(resource: Optional[str], patterns) -> bool:
    if resource is None:
        return False
    return any(fnmatch.fnmatchcase(resource, p) for p in patterns)


def effective_constraints(blocks) -> EffectiveConstraints:
    """Compute the meet of every caveat across ``blocks`` (a list of
    ``warden.blocks.Block``, already chain-verified and in chain order,
    block 0 first).

    Raises ``DefaultDenyError`` if block 0 (the authority block) lacks a
    type-0 action allowlist or a type-5 max_depth -- per spec 1.4 this
    MUST fail verification, it must never be treated as "unrestricted".
    """
    if not blocks:
        raise DefaultDenyError("empty chain: no authority block")

    block0 = blocks[0]
    has_action0 = any(isinstance(c, ActionCaveat) for c in block0.cav)
    has_depth0 = any(isinstance(c, MaxDepthCaveat) for c in block0.cav)
    if not has_action0:
        raise DefaultDenyError(
            "authority block (block 0) is missing a required action allowlist "
            "(caveat type 0) -- fail closed, not unrestricted"
        )
    if not has_depth0:
        raise DefaultDenyError(
            "authority block (block 0) is missing a required max_depth "
            "(caveat type 5) -- fail closed, not unrestricted"
        )

    actions: Optional[frozenset] = None
    resource_groups: list = []
    tenant: Optional[Any] = None
    tenant_seen = False
    tenant_conflict = False
    monetary_ceilings: dict = {}
    quantity_ceilings: dict = {}
    max_depth: Optional[int] = None
    generic: dict = {}
    generic_seen: set = set()
    nbf = 0
    exp: Optional[int] = None

    for block in blocks:
        nbf = max(nbf, block.nbf)
        exp = block.exp if exp is None else min(exp, block.exp)

        for c in block.cav:
            if isinstance(c, ActionCaveat):
                actions = c.actions if actions is None else (actions & c.actions)
            elif isinstance(c, ResourceCaveat):
                resource_groups.append(c.patterns)
            elif isinstance(c, TenantCaveat):
                if not tenant_seen:
                    tenant = c.tenant
                    tenant_seen = True
                elif c.tenant != tenant:
                    tenant_conflict = True
            elif isinstance(c, MonetaryCaveat):
                cur = monetary_ceilings.get(c.currency)
                monetary_ceilings[c.currency] = (
                    c.amount_minor if cur is None else min(cur, c.amount_minor)
                )
            elif isinstance(c, QuantityCaveat):
                cur = quantity_ceilings.get(c.key)
                quantity_ceilings[c.key] = c.count if cur is None else min(cur, c.count)
            elif isinstance(c, MaxDepthCaveat):
                max_depth = c.max_depth if max_depth is None else min(max_depth, c.max_depth)
            elif isinstance(c, GenericCaveat):
                vals = frozenset(c.values)
                if c.key not in generic_seen:
                    generic[c.key] = vals
                    generic_seen.add(c.key)
                else:
                    generic[c.key] = generic[c.key] & vals
            else:  # pragma: no cover - decode_caveat rejects unknown tags first
                raise MalformedCaveatError(f"unhandled caveat type {c!r}")

    if tenant_conflict:
        tenant = None  # ∅ -> DENY is enforced in check_request via tenant_conflict flag

    return EffectiveConstraints(
        actions=actions,
        resource_groups=tuple(resource_groups),
        tenant=tenant,
        tenant_conflict=tenant_conflict,
        monetary_ceilings=monetary_ceilings,
        quantity_ceilings=quantity_ceilings,
        max_depth=max_depth,
        generic=generic,
        nbf=nbf,
        exp=exp,
        block_count=len(blocks),
    )


# ---------------------------------------------------------------------------
# Request decision
# ---------------------------------------------------------------------------


class Decision(Enum):
    ALLOW = 1
    DENY = 2
    ALLOW_WITH_FLAG = 3  # reserved; not produced by this step


@dataclass(frozen=True)
class DecisionResult:
    decision: Decision
    reason: str


def check_request(
    effective: EffectiveConstraints,
    request: dict,
    block_count: Optional[int] = None,
    now: Optional[int] = None,
) -> DecisionResult:
    """Evaluate a concrete ``request`` against an already-computed
    ``EffectiveConstraints``. Fail-closed: any missing-but-required
    dimension denies; unrecognized/absent action allowlist denies (never
    ALLOW), independent of how ``effective`` was constructed.

    ``request`` recognized keys (all optional -- a dimension is only
    checked if the corresponding request key is present, EXCEPT the
    action allowlist and max_depth, which are always enforced since spec
    1.4 requires them as an unconditional floor):

    - "action": str
    - "resource": str
    - "tenant": Any
    - "currency", "amount_minor": monetary check
    - "quantity_key", "count": quantity check
    - "generic": dict[key -> value] checked against effective.generic
    """
    if block_count is None:
        block_count = effective.block_count

    # --- max_depth: unconditional floor -----------------------------------
    if effective.max_depth is None:
        return DecisionResult(Decision.DENY, "no effective max_depth (default-deny)")
    if block_count > effective.max_depth:
        return DecisionResult(
            Decision.DENY,
            f"chain depth {block_count} exceeds effective max_depth {effective.max_depth}",
        )

    # --- action allowlist: unconditional floor, never ALLOW on universe ---
    if effective.actions is None:
        return DecisionResult(
            Decision.DENY, "no effective action allowlist (default-deny; universe is never ALLOW)"
        )
    action = request.get("action")
    if action is None or action not in effective.actions:
        return DecisionResult(Decision.DENY, f"action {action!r} not in effective allowlist")

    # --- resource scope -----------------------------------------------------
    resource = request.get("resource")
    for group in effective.resource_groups:
        if not _resource_matches(resource, group):
            return DecisionResult(
                Decision.DENY, f"resource {resource!r} does not match required patterns {group!r}"
            )

    # --- tenant ---------------------------------------------------------
    if effective.tenant_conflict:
        return DecisionResult(Decision.DENY, "tenant caveats conflict across chain (empty meet)")
    if effective.tenant is not None and "tenant" in request:
        if request["tenant"] != effective.tenant:
            return DecisionResult(
                Decision.DENY,
                f"tenant {request['tenant']!r} != effective tenant {effective.tenant!r}",
            )

    # --- monetary ceiling -------------------------------------------------
    if "amount_minor" in request and "currency" in request:
        currency = request["currency"]
        amount = request["amount_minor"]
        ceiling = effective.monetary_ceilings.get(currency)
        if ceiling is None:
            return DecisionResult(
                Decision.DENY, f"no monetary ceiling established for currency {currency!r}"
            )
        if amount > ceiling:
            return DecisionResult(
                Decision.DENY, f"amount {amount} exceeds effective ceiling {ceiling} {currency}"
            )

    # --- quantity ceiling -------------------------------------------------
    if "quantity_key" in request and "count" in request:
        qkey = request["quantity_key"]
        count = request["count"]
        ceiling = effective.quantity_ceilings.get(qkey)
        if ceiling is None:
            return DecisionResult(
                Decision.DENY, f"no quantity ceiling established for key {qkey!r}"
            )
        if count > ceiling:
            return DecisionResult(
                Decision.DENY, f"quantity {count} exceeds effective ceiling {ceiling} for {qkey!r}"
            )

    # --- generic ----------------------------------------------------------
    generic_req = request.get("generic")
    if generic_req:
        for key, val in generic_req.items():
            allowed = effective.generic.get(key)
            if allowed is None or val not in allowed:
                return DecisionResult(
                    Decision.DENY, f"generic key {key!r} value {val!r} not in effective allowlist"
                )

    # --- TTL (only checked if caller supplies `now`) -----------------------
    if now is not None:
        if effective.exp is not None and now > effective.exp:
            return DecisionResult(Decision.DENY, f"token expired: now={now} > exp={effective.exp}")
        if now < effective.nbf:
            return DecisionResult(Decision.DENY, f"token not yet valid: now={now} < nbf={effective.nbf}")

    return DecisionResult(Decision.ALLOW, "ok")
