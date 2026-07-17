"""Verification SDK: the single top-level decision point (spec Part 3
"Shared SDK surface"), composing every building block from Steps 1-3
(chain, caveats, PoP, manifest) into one call.

This is the enforcement point for the plan's load-bearing rule:
**authority comes only from a verified DT, never from in-band content**
(pushback #6 / attack #1 in the threat model). ``require_delegation``
pulls the DT from the trusted transport envelope -- never from tool
arguments or tool-result bodies -- and builds the ``request`` dict from
the actual bound arguments of the call being made, so an injected
instruction can neither supply its own token nor misdescribe the effect
it is asking for.

``verify()`` is fail-closed at every step: any failure produces a
``VerifyResult`` with ``Decision.DENY`` and a human-readable reason. It
never raises past its own boundary -- callers get a decision, not an
exception (the decorator is what turns a DENY into an exception, at the
tool-call boundary, via ``DelegationDenied``).

Order of operations in ``verify()`` (first failing gate wins):
1. base64url-decode ``dt_b64`` -> ``Token`` (warden.codec / warden.blocks).
2. Resolve the root public key: read block 0's ``kid``, resolve it via
   ``manifest.root_pk_for(kid, now)`` (spec 1.8) -- this is what makes
   root-key rotation possible without touching the chain-verification
   code at all.
3. ``chain.verify_chain(root_pk, token)`` (spec 1.3) -> parsed blocks.
4. Manifest gates (spec 1.8): reject if any block's ``aud`` key is on
   the manifest's revocation list; reject if the chain's issuance time is
   older than the manifest's ``min_iat`` floor for that issuer.
   *** Resolved ambiguity: *** the Block wire format (spec 1.2) has no
   explicit "issued at" field -- only ``nbf``/``exp``. This
   implementation uses block 0's ``nbf`` as the issuance-time proxy for
   the ``min_iat`` check (a legitimately-issued block's ``nbf`` is set at
   issuance time and is the earliest moment the chain is valid, so it is
   the natural, monotonic stand-in for "when was this issued").
5. Effective-constraint MEET + fail-closed default-deny
   (``caveats.effective_constraints`` / ``caveats.check_request``, spec
   1.4) against ``request``.
6. ``pop.check_pop(token, request, presenter_pubkey, now, nonce_cache)``
   (spec 1.5) -- request binding, freshness, replay.
7. If every gate passes: ``Decision.ALLOW``, or ``Decision.ALLOW_WITH_FLAG``
   if the request was marked sensitive-but-in-scope (a simple
   ``request["sensitive"]`` hook for now -- policy for what counts as
   "sensitive" is deliberately left to the caller/gatekeeper, not baked
   into this SDK layer).

*** Resolved ambiguity: Decision re-export. *** ``caveats.py`` (Step 1)
already defines the canonical ``Decision`` enum (``ALLOW=1, DENY=2,
ALLOW_WITH_FLAG=3``) since ``check_request`` needed it long before this
module existed. Rather than defining a second, incompatible enum here,
this module re-exports that same enum as ``warden.sdk.Decision`` -- it
*is* the canonical definition the plan's "Shared SDK surface" describes;
callers of the SDK should import it from here (``from warden.sdk import
Decision``) without needing to know it happens to live in ``caveats.py``.

*** Resolved ambiguity: where do ``manifest``/``nonce_cache``/``now``
come from in ``require_delegation``? *** The decorator's parameter list
in the plan is exactly ``(action, tenant_from, amount_from, resource_from,
quantity_from)`` -- there is no room for per-call manifest/nonce-cache
wiring, because a trust manifest and a nonce cache are process/task-wide
resources (fetched/refreshed in the background, per spec 1.8), not
per-tool-call parameters. This module models them the same way as the
envelope: ambient ``contextvars``, populated once via
``set_verification_context()`` (analogous to ``set_envelope()``), read by
every wrapped call. ``now`` is simply the wall clock at call time
(``int(time.time())``) -- consistent with the spec's documented
host-clock-integrity assumption (pushback #7).

*** Resolved ambiguity: mapping ``amount_from``/``quantity_from`` to
``check_request``'s request keys. *** ``check_request`` expects
``currency``+``amount_minor`` for the monetary check and
``quantity_key``+``count`` for the quantity check, but
``require_delegation`` only exposes a single argument name per dimension
(``amount_from``, ``quantity_from`` -- no ``currency_from`` or
``quantity_key_from``). Convention adopted here: (a) ``amount_minor`` is
taken directly from the named argument's value (unit interpretation --
e.g. whether it's cents or a whole-currency count -- is an issuance-time
convention between caveats and callers, out of scope for the SDK
plumbing); ``currency`` is taken from a same-named ``currency`` argument
on the wrapped function if present, else defaults to ``"USD"``. (b)
``quantity_key`` is simply the ``quantity_from`` name itself (e.g.
``quantity_from="count"`` means the effective quantity dimension is
named ``"count"``) -- the natural, simplest convention when a tool
author names both the argument and the issuance-time
``QuantityCaveat.key`` the same thing.
"""

from __future__ import annotations

import base64
import functools
import inspect
import logging
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Callable, NamedTuple, Optional

from . import caveats, chain, pop
from .audit import AuditLog, EventKind, summarize_chain, summarize_request
from .blocks import Token
from .caveats import Decision  # canonical Decision enum -- see module docstring
from .errors import (
    ChainIntegrityError,
    DefaultDenyError,
    DelegationDenied,
    MalformedTokenError,
    PoPError,
    UnknownRootKeyError,
)
from .manifest import TrustManifest
from .nonce import InMemoryNonceCache, NonceCache

logger = logging.getLogger("warden.sdk")

__all__ = [
    "Decision",
    "VerifyResult",
    "verify",
    "encode_token",
    "Envelope",
    "current_envelope",
    "set_envelope",
    "current_manifest",
    "current_nonce_cache",
    "current_audit_log",
    "set_verification_context",
    "require_delegation",
    "build_request",
    "DEFAULT_CURRENCY",
]

DEFAULT_CURRENCY = "USD"


class VerifyResult(NamedTuple):
    decision: Decision
    reason: str
    chain: list  # list[warden.blocks.Block]; [] if verification failed before the chain parsed


# ---------------------------------------------------------------------------
# base64url transport helpers (spec 1.6)
# ---------------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    padding = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + padding)


def encode_token(token: Token) -> str:
    """Encode ``token`` as base64url (no padding), the wire form carried
    in the A2A ``metadata.dt`` / MCP ``params._meta.delegationToken``
    envelope slots (spec 1.6)."""
    return _b64url_encode(token.encode())


# ---------------------------------------------------------------------------
# verify() -- the single top-level decision
# ---------------------------------------------------------------------------


def _verify_inner(
    dt_b64: str,
    request: dict,
    presenter_pubkey: bytes,
    now: int,
    manifest: TrustManifest,
    nonce_cache: NonceCache,
) -> VerifyResult:
    # 1. decode
    try:
        raw = _b64url_decode(dt_b64)
    except Exception as exc:
        return VerifyResult(Decision.DENY, f"malformed base64url DT: {exc}", [])

    try:
        token = Token.decode(raw)
    except Exception as exc:
        return VerifyResult(Decision.DENY, f"malformed DT bytes: {exc}", [])

    if not token.blocks:
        return VerifyResult(Decision.DENY, "token has no blocks", [])

    try:
        block0 = token.blocks[0].block()
    except Exception as exc:
        return VerifyResult(Decision.DENY, f"malformed block 0: {exc}", [])

    # 2. resolve root pubkey via the manifest
    kid = block0.kid
    if kid is None:
        return VerifyResult(Decision.DENY, "block 0 has no kid; cannot resolve root key", [])

    try:
        root_pk = manifest.root_pk_for(kid, now)
    except UnknownRootKeyError as exc:
        return VerifyResult(Decision.DENY, f"root key resolution failed: {exc}", [])

    # 3. chain integrity
    try:
        blocks = chain.verify_chain(root_pk, token)
    except ChainIntegrityError as exc:
        return VerifyResult(Decision.DENY, f"chain integrity failure: {exc}", [])

    # 4. manifest gates: revocation + min_iat
    for b in blocks:
        if manifest.is_revoked(b.aud):
            return VerifyResult(
                Decision.DENY, f"chain touches a revoked agent key ({b.aud.hex()[:16]}...)", blocks
            )

    issued_at = blocks[0].nbf  # documented nbf-as-iat proxy, see module docstring
    min_iat = manifest.min_iat_for(block0.iss)
    if min_iat is not None and issued_at < min_iat:
        return VerifyResult(
            Decision.DENY,
            f"chain issued (nbf={issued_at}) before min_iat floor {min_iat} for issuer {block0.iss!r}",
            blocks,
        )

    # 5. effective-constraint meet + fail-closed default-deny + request check
    try:
        effective = caveats.effective_constraints(blocks)
    except DefaultDenyError as exc:
        return VerifyResult(Decision.DENY, f"default-deny: {exc}", blocks)

    decision_result = caveats.check_request(effective, request, block_count=len(blocks), now=now)
    if decision_result.decision != Decision.ALLOW:
        return VerifyResult(Decision.DENY, decision_result.reason, blocks)

    # 6. PoP / request binding
    try:
        pop.check_pop(token, request, presenter_pubkey, now, nonce_cache)
    except PoPError as exc:
        return VerifyResult(Decision.DENY, f"PoP verification failed: {exc}", blocks)
    except MalformedTokenError as exc:
        return VerifyResult(Decision.DENY, f"malformed PoP binding: {exc}", blocks)

    # 7. ALLOW / ALLOW_WITH_FLAG hook
    if request.get("sensitive"):
        return VerifyResult(Decision.ALLOW_WITH_FLAG, "allowed with flag: sensitive in-scope action", blocks)

    return VerifyResult(Decision.ALLOW, "ok", blocks)


def _emit_audit_record(
    audit_log: AuditLog,
    request: dict,
    presenter_pubkey: Optional[bytes],
    now: int,
    result: VerifyResult,
) -> None:
    """Best-effort audit emission -- a logging failure must never affect
    the ALLOW/DENY decision that already happened, so any exception here
    is swallowed (after logging it)."""
    try:
        presenter_hex = presenter_pubkey.hex() if isinstance(presenter_pubkey, (bytes, bytearray)) else None
        audit_log.append(
            event_kind=EventKind.VERIFICATION,
            decision=result.decision.name,
            action=(request or {}).get("action"),
            request_summary=summarize_request(request or {}),
            chain=summarize_chain(result.chain),
            reason=result.reason,
            presenter_key_hex=presenter_hex,
            timestamp=now,
        )
    except Exception:
        logger.exception("failed to append audit record; continuing without affecting the verification decision")


def verify(
    dt_b64: str,
    request: dict,
    presenter_pubkey: bytes,
    now: int,
    manifest: TrustManifest,
    nonce_cache: NonceCache,
    audit_log: Optional[AuditLog] = None,
) -> VerifyResult:
    """Offline: chain-verify vs the manifest-resolved root pubkey, apply
    manifest revocation/min_iat gates, compute the effective-constraint
    MEET, check PoP binding/freshness/nonce. Returns a ``VerifyResult``;
    NEVER raises past this boundary -- any unexpected internal failure is
    itself caught and converted into a fail-closed ``Decision.DENY``.

    ``audit_log`` is optional and defaults to ``None`` (no-op) so
    existing callers/tests are unaffected. When provided (a
    ``warden.audit.AuditLog``), exactly one ``AuditRecord`` is appended
    per call, regardless of which gate the decision came from -- this is
    the PRD 6.1.e audit trail's verification-side entry point. Audit
    emission is best-effort and can never change or block the returned
    decision (see ``_emit_audit_record``).
    """
    try:
        result = _verify_inner(dt_b64, request, presenter_pubkey, now, manifest, nonce_cache)
    except Exception as exc:  # fail-closed safety net -- verify() never raises
        logger.exception("internal error during verify(); failing closed to DENY")
        result = VerifyResult(Decision.DENY, f"internal verification error: {exc}", [])

    if audit_log is not None:
        _emit_audit_record(audit_log, request, presenter_pubkey, now, result)

    return result


# ---------------------------------------------------------------------------
# Trusted envelope (contextvar) -- NEVER read the DT from tool args/content
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Envelope:
    dt_b64: str
    presenter_pubkey: bytes


current_envelope: ContextVar[Optional[Envelope]] = ContextVar("warden_current_envelope", default=None)


@contextmanager
def set_envelope(dt_b64: str, presenter_pubkey: bytes):
    """Populate the trusted envelope slot for the duration of the
    ``with`` block. A transport layer (A2A task handler / MCP server)
    calls this once per incoming request, having extracted ``dt_b64``
    from ``message.metadata.dt`` / ``params._meta.delegationToken`` --
    NEVER from tool arguments or tool-result/document content. Tests use
    it the same way to simulate a transport.
    """
    token = current_envelope.set(Envelope(dt_b64=dt_b64, presenter_pubkey=presenter_pubkey))
    try:
        yield
    finally:
        current_envelope.reset(token)


# ---------------------------------------------------------------------------
# Ambient verification context (manifest + nonce cache) -- see module
# docstring for why these are process/task-wide, not per-decorator params.
# ---------------------------------------------------------------------------

current_manifest: ContextVar[Optional[TrustManifest]] = ContextVar("warden_current_manifest", default=None)
current_nonce_cache: ContextVar[Optional[NonceCache]] = ContextVar(
    "warden_current_nonce_cache", default=None
)
current_audit_log: ContextVar[Optional[AuditLog]] = ContextVar("warden_current_audit_log", default=None)

_module_default_nonce_cache: NonceCache = InMemoryNonceCache()


@contextmanager
def set_verification_context(
    manifest: TrustManifest,
    nonce_cache: Optional[NonceCache] = None,
    audit_log: Optional[AuditLog] = None,
):
    """Populate the ambient trust manifest (and optionally a nonce cache
    and/or an audit log) that ``require_delegation``-wrapped tool calls
    use. Call once at sidecar/task startup after fetching+verifying the
    manifest (spec 1.8) -- this is process/task-wide configuration, not a
    per-call parameter. If ``nonce_cache`` is omitted, a shared
    module-level ``InMemoryNonceCache`` is used (fine for a single
    gatekeeper instance; see warden.nonce for the documented
    multi-replica gap). If ``audit_log`` is omitted, ``require_delegation``
    calls ``verify()`` with ``audit_log=None`` (no-op) -- this is opt-in,
    existing behavior without an audit log configured doesn't change.
    """
    m_token = current_manifest.set(manifest)
    n_token = current_nonce_cache.set(nonce_cache if nonce_cache is not None else _module_default_nonce_cache)
    a_token = current_audit_log.set(audit_log)
    try:
        yield
    finally:
        current_manifest.reset(m_token)
        current_nonce_cache.reset(n_token)
        current_audit_log.reset(a_token)


# ---------------------------------------------------------------------------
# require_delegation decorator
# ---------------------------------------------------------------------------


def build_request(
    action: str,
    arguments: dict,
    tenant_from: Optional[str] = None,
    amount_from: Optional[str] = None,
    resource_from: Optional[str] = None,
    quantity_from: Optional[str] = None,
) -> dict:
    """Build a ``verify()``-shaped request dict from ``action`` plus an
    ``arguments`` mapping (argument/field name -> value) using the same
    ``*_from`` convention ``require_delegation`` uses. Public/reusable so
    any caller with a plain name->value mapping -- not just the
    decorator's ``inspect``-bound function arguments -- can build a
    request the same way. ``warden.gateway.Gateway`` reuses this exact
    function (its ``args`` dict IS already a name->value mapping, no
    signature-binding needed) rather than duplicating the ``*_from``
    mapping logic; see this module's docstring for what each ``*_from``
    dimension maps to and why (currency default, quantity_key
    convention, etc).
    """
    request: dict = {"action": action}
    if tenant_from is not None:
        request["tenant"] = arguments.get(tenant_from)
    if resource_from is not None:
        request["resource"] = arguments.get(resource_from)
    if amount_from is not None:
        request["amount_minor"] = arguments.get(amount_from)
        request["currency"] = arguments.get("currency", DEFAULT_CURRENCY)
    if quantity_from is not None:
        request["quantity_key"] = quantity_from
        request["count"] = arguments.get(quantity_from)
    return request


def require_delegation(
    action: str,
    tenant_from: Optional[str] = None,
    amount_from: Optional[str] = None,
    resource_from: Optional[str] = None,
    quantity_from: Optional[str] = None,
) -> Callable:
    """Decorator wrapping a tool function. Pulls the DT and presenter key
    from the trusted envelope (``current_envelope``) -- NEVER from the
    wrapped function's arguments or any tool-result/document content --
    builds the ``request`` dict from the ACTUAL bound arguments of this
    specific call using the ``*_from`` parameter names, and calls
    ``verify()``. Raises ``DelegationDenied`` on DENY; on ALLOW /
    ALLOW_WITH_FLAG, calls the wrapped function (logging a warning for
    the flagged case).

    If the wrapped function declares a ``__dt__`` parameter, the
    ``VerifyResult`` is passed to it as that keyword argument (matching
    the plan's exploit-corpus function signatures, e.g.
    ``def refund_payment(amount, account, tenant, __dt__): ...``);
    otherwise it is simply omitted.
    """

    def decorator(fn: Callable) -> Callable:
        sig = inspect.signature(fn)
        wants_dt = "__dt__" in sig.parameters

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            arguments = dict(bound.arguments)

            env = current_envelope.get()
            if env is None:
                raise DelegationDenied(
                    VerifyResult(Decision.DENY, "no delegation envelope set (no ambient authority)", [])
                )

            manifest = current_manifest.get()
            if manifest is None:
                raise DelegationDenied(
                    VerifyResult(
                        Decision.DENY,
                        "no trust manifest configured (call set_verification_context first)",
                        [],
                    )
                )
            nonce_cache = current_nonce_cache.get() or _module_default_nonce_cache
            audit_log = current_audit_log.get()

            request = build_request(action, arguments, tenant_from, amount_from, resource_from, quantity_from)
            now = int(time.time())

            result = verify(env.dt_b64, request, env.presenter_pubkey, now, manifest, nonce_cache, audit_log=audit_log)

            if result.decision == Decision.DENY:
                raise DelegationDenied(result)
            if result.decision == Decision.ALLOW_WITH_FLAG:
                logger.warning("ALLOW_WITH_FLAG for action=%r: %s", action, result.reason)

            if wants_dt:
                kwargs = dict(kwargs)
                kwargs["__dt__"] = result
                return fn(*args, **kwargs)
            return fn(*args, **kwargs)

        return wrapper

    return decorator
