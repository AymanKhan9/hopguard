"""Gateway mode: a centralized enforcement chokepoint (plan Step 7,
PRD 6.1.c "Gateway mode: a proxy in front of a fleet of agents/tools").

Per plan Part 4 Q1, sidecar/middleware (``warden.sdk.require_delegation``)
is the v1-first, more-secure default: it enforces at the **effect
boundary** (per-tool), whereas a front gateway only sees the entry call.
Gateway mode is still built as "the later chokepoint for centralized
policy + online revocation -- ship it when a design partner asks for one
control point." That is exactly what this module is: the SAME
verification (``sdk.verify()``), reused as-is, behind ONE registration
point for a whole fleet of tools instead of one decorator per tool.

**This module does not reimplement verification.** ``Gateway.enforce()``
is a thin composition: extract the envelope, build the request via
``sdk.build_request`` (the same ``*_from`` mapping
``require_delegation`` uses -- promoted to a public helper precisely so
this module could reuse it instead of duplicating the mapping logic),
call ``sdk.verify(...)``, and dispatch (or don't) based on the decision.

**Online revocation fast-path (spec 1.8, gateway-mode-only).** Sidecar
mode never makes a network call during verification -- it relies purely
on manifest cadence (background refresh) + short TTLs, exactly as spec
1.8 requires for offline verification. Gateway mode is the ONE place in
the whole system an online call is permitted: for actions registered
``high_consequence=True``, after ``sdk.verify()`` returns ALLOW /
ALLOW_WITH_FLAG, ``Gateway.enforce()`` optionally consults an injectable
``revocation_check(chain) -> bool`` callable (True = revoked) and
downgrades ALLOW -> DENY if it reports revocation. This is exactly the
plan's "For the highest-consequence action classes, the gateway may
consult a real-time OCSP-style revocation service and downgrade
ALLOW->DENY. Sidecar mode relies on TTL + manifest cadence." The check is
injectable and defaults to ``None`` (never called, fully offline) so it
is trivially unit-testable without a network and doesn't change behavior
for anyone who doesn't configure one.
"""

from __future__ import annotations

import http.server
import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, NamedTuple, Optional

from . import sdk
from .audit import AuditLog, EventKind, summarize_chain, summarize_request
from .caveats import Decision
from .manifest import TrustManifest
from .nonce import NonceCache
from .sdk import Envelope

logger = logging.getLogger("warden.gateway")

__all__ = [
    "GatewayResult",
    "Gateway",
    "envelope_from_a2a",
    "envelope_from_mcp",
    "GatewayHTTPHandler",
    "serve",
]


class GatewayResult(NamedTuple):
    decision: Decision
    reason: str
    result: Any  # the handler's return value; None if not dispatched
    chain: list  # list[warden.blocks.Block]; [] if verification never got that far


@dataclass(frozen=True)
class _ToolRegistration:
    handler: Callable
    tenant_from: Optional[str]
    amount_from: Optional[str]
    resource_from: Optional[str]
    quantity_from: Optional[str]
    high_consequence: bool


class Gateway:
    """Framework-agnostic centralized enforcement chokepoint. Register
    tools once; every subsequent call to ``enforce()`` re-runs the exact
    same ``sdk.verify()`` a decorator-wrapped tool would, then dispatches
    (or doesn't) to the registered handler.
    """

    def __init__(
        self,
        manifest: TrustManifest,
        nonce_cache: NonceCache,
        audit_log: Optional[AuditLog] = None,
        revocation_check: Optional[Callable[[list], bool]] = None,
    ):
        self.manifest = manifest
        self.nonce_cache = nonce_cache
        self.audit_log = audit_log
        self.revocation_check = revocation_check
        self._registry: dict = {}

    def register(
        self,
        action: str,
        handler: Callable,
        tenant_from: Optional[str] = None,
        amount_from: Optional[str] = None,
        resource_from: Optional[str] = None,
        quantity_from: Optional[str] = None,
        high_consequence: bool = False,
    ) -> None:
        """Register ``handler`` as the implementation of ``action``,
        with the same ``*_from`` request-building convention
        ``require_delegation`` uses -- centralized here once for the
        whole fleet instead of once per decorated tool function.
        ``high_consequence=True`` marks this action as eligible for the
        online revocation fast-path (see module docstring); it has no
        effect if ``revocation_check`` was not configured on this
        ``Gateway``.
        """
        self._registry[action] = _ToolRegistration(
            handler=handler,
            tenant_from=tenant_from,
            amount_from=amount_from,
            resource_from=resource_from,
            quantity_from=quantity_from,
            high_consequence=high_consequence,
        )

    def enforce(self, action: str, args: dict, envelope: Envelope) -> GatewayResult:
        """Verify and (if authorized) dispatch a single tool call.

        ``args`` is the ACTUAL call arguments (a plain name->value
        mapping -- e.g. the JSON body of an MCP tool call), never
        anything parsed from injected content. ``envelope`` is the
        trusted ``sdk.Envelope`` (DT + presenter pubkey) extracted from
        the transport envelope by ``envelope_from_a2a``/
        ``envelope_from_mcp`` -- NEVER from ``args``.
        """
        registration = self._registry.get(action)
        if registration is None:
            reason = f"no handler registered for action {action!r}"
            self._audit_gateway_only(action, "DENY", reason, envelope)
            return GatewayResult(Decision.DENY, reason, None, [])

        request = sdk.build_request(
            action,
            args,
            registration.tenant_from,
            registration.amount_from,
            registration.resource_from,
            registration.quantity_from,
        )
        now = int(time.time())

        result = sdk.verify(
            envelope.dt_b64,
            request,
            envelope.presenter_pubkey,
            now,
            self.manifest,
            self.nonce_cache,
            audit_log=self.audit_log,
        )

        if result.decision == Decision.DENY:
            return GatewayResult(Decision.DENY, result.reason, None, result.chain)

        # ALLOW / ALLOW_WITH_FLAG: online revocation fast-path (gateway-mode-only).
        if self.revocation_check is not None and registration.high_consequence:
            try:
                revoked = self.revocation_check(result.chain)
            except Exception as exc:
                # Fail closed: if the online check itself errors, treat
                # it the same as "couldn't confirm this chain is still
                # good" rather than silently falling back to the
                # (already-stale-by-definition, that's why we're
                # checking) offline ALLOW.
                logger.exception("revocation_check raised; failing closed to DENY")
                reason = f"online revocation check failed ({exc}); failing closed"
                self._audit_downgrade(action, request, envelope, result, reason)
                return GatewayResult(Decision.DENY, reason, None, result.chain)

            if revoked:
                reason = (
                    f"downgraded ALLOW->DENY: online revocation fast-path reports this chain is "
                    f"revoked (original: {result.reason})"
                )
                self._audit_downgrade(action, request, envelope, result, reason)
                return GatewayResult(Decision.DENY, reason, None, result.chain)

        if result.decision == Decision.ALLOW_WITH_FLAG:
            logger.warning("ALLOW_WITH_FLAG for action=%r: %s", action, result.reason)

        handler_result = registration.handler(**args)
        return GatewayResult(result.decision, result.reason, handler_result, result.chain)

    # ------------------------------------------------------------------
    # Audit helpers
    # ------------------------------------------------------------------

    def _audit_gateway_only(self, action: str, decision: str, reason: str, envelope: Optional[Envelope]) -> None:
        """For decisions made entirely inside the gateway (never reached
        ``sdk.verify()``, e.g. an unregistered action) -- ``verify()``
        never ran, so it never emitted a record; the gateway must emit
        one itself so nothing in the enforcement path goes unaudited."""
        if self.audit_log is None:
            return
        try:
            presenter_hex = None
            if envelope is not None and isinstance(envelope.presenter_pubkey, (bytes, bytearray)):
                presenter_hex = envelope.presenter_pubkey.hex()
            self.audit_log.append(
                event_kind=EventKind.VERIFICATION,
                decision=decision,
                action=action,
                reason=reason,
                presenter_key_hex=presenter_hex,
            )
        except Exception:
            logger.exception("failed to append gateway-only audit record")

    def _audit_downgrade(self, action: str, request: dict, envelope: Envelope, result, reason: str) -> None:
        """A separate audit record for an online-revocation downgrade --
        distinct from (and in addition to) the ALLOW record ``verify()``
        already emitted, because the gateway's FINAL decision (DENY)
        differs from what verify() decided and recorded (ALLOW); the
        audit trail must reflect the actual outcome, not just the
        pre-downgrade one."""
        if self.audit_log is None:
            return
        try:
            self.audit_log.append(
                event_kind=EventKind.VERIFICATION,
                decision="DENY",
                action=action,
                request_summary=summarize_request(request),
                chain=summarize_chain(result.chain),
                reason=reason,
                presenter_key_hex=(
                    envelope.presenter_pubkey.hex()
                    if isinstance(envelope.presenter_pubkey, (bytes, bytearray))
                    else None
                ),
                extra={"downgraded_from": result.decision.name, "mechanism": "online_revocation_fast_path"},
            )
        except Exception:
            logger.exception("failed to append revocation-downgrade audit record")


# ---------------------------------------------------------------------------
# Envelope extraction (spec 1.6) -- NEVER read the DT from tool args/content
# ---------------------------------------------------------------------------

# *** Resolved ambiguity: presenter-pubkey wire encoding. *** Neither spec
# 1.6 nor the plan specifies how the presenter's public key travels
# alongside the DT in the A2A/MCP envelope (only the DT's own encoding --
# base64url CBOR -- is specified). This module carries it as a hex string
# under a sibling field to the DT, consistent with how the rest of
# warden already renders public keys for humans/logs/audit
# (``presenter_key_hex`` throughout warden.audit/warden.sdk). Field names
# are parameters (``presenter_key_field``) so a real deployment can match
# whatever convention its transport already uses.


def envelope_from_a2a(message: dict, presenter_key_field: str = "presenter_pubkey") -> Envelope:
    """Extract the trusted envelope from an A2A message dict:
    ``message["metadata"]["dt"]`` (base64url DT, spec 1.6) and a
    hex-encoded presenter public key under the same ``metadata`` object.
    NEVER reads either from the message's ``parts``/content -- only this
    fixed, trusted envelope slot.
    """
    metadata = message.get("metadata") or {}
    dt_b64 = metadata.get("dt")
    if not dt_b64:
        raise ValueError("A2A message.metadata.dt is missing -- no delegation token in the trusted envelope slot")
    presenter_hex = metadata.get(presenter_key_field)
    if not presenter_hex:
        raise ValueError(f"A2A message.metadata.{presenter_key_field} is missing")
    return Envelope(dt_b64=dt_b64, presenter_pubkey=bytes.fromhex(presenter_hex))


def envelope_from_mcp(params: dict, presenter_key_field: str = "presenter") -> Envelope:
    """Extract the trusted envelope from MCP tool-call params:
    ``params["_meta"]["delegationToken"]`` (spec 1.6's MCP ``_meta``
    convention) and a hex-encoded presenter public key under the same
    ``_meta`` object. NEVER reads either from the tool call's actual
    arguments.
    """
    meta = params.get("_meta") or {}
    dt_b64 = meta.get("delegationToken")
    if not dt_b64:
        raise ValueError(
            "MCP params._meta.delegationToken is missing -- no delegation token in the trusted envelope slot"
        )
    presenter_hex = meta.get(presenter_key_field)
    if not presenter_hex:
        raise ValueError(f"MCP params._meta.{presenter_key_field} is missing")
    return Envelope(dt_b64=dt_b64, presenter_pubkey=bytes.fromhex(presenter_hex))


# ---------------------------------------------------------------------------
# Thin HTTP adapter (stdlib http.server only -- no new web dependencies)
# ---------------------------------------------------------------------------


class GatewayHTTPHandler(http.server.BaseHTTPRequestHandler):
    """Minimal HTTP front door for a ``Gateway``, demonstrating the "one
    chokepoint" deployment (PRD 6.1.c). Accepts a JSON POST modeling an
    MCP tool call::

        {"action": "...", "args": {...}, "_meta": {"delegationToken": "...", "presenter": "<hex>"}}

    and responds with ``{"decision": ..., "reason": ..., "result": ...}``
    -- HTTP 200 on ALLOW/ALLOW_WITH_FLAG, 403 on DENY, 400 on a
    malformed request. Deliberately minimal: no routing, no auth beyond
    the DT itself, no TLS termination here (put a real reverse proxy in
    front of this in production) -- it exists to prove the gateway is a
    real, driveable network chokepoint, not to be a production HTTP
    server.

    Constructed via the ``serve()`` factory below, which binds a
    ``Gateway`` instance to a fresh handler class (``BaseHTTPRequestHandler``
    subclasses are instantiated per-request by ``HTTPServer`` with a fixed
    constructor signature, so the gateway is attached as a class
    attribute rather than passed to ``__init__``).
    """

    gateway: "Gateway" = None  # set by serve()'s handler subclass

    def do_POST(self) -> None:  # noqa: N802 (stdlib-mandated method name)
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length) if length else b"{}"
            payload = json.loads(body or b"{}")
        except Exception as exc:
            self._respond(400, {"error": f"invalid JSON body: {exc}"})
            return

        action = payload.get("action")
        args = payload.get("args") or {}
        meta = payload.get("_meta") or {}
        if not action:
            self._respond(400, {"error": "missing 'action'"})
            return

        try:
            envelope = envelope_from_mcp({"_meta": meta})
        except ValueError as exc:
            self._respond(400, {"error": str(exc)})
            return

        result = self.gateway.enforce(action, args, envelope)
        status = 200 if result.decision in (Decision.ALLOW, Decision.ALLOW_WITH_FLAG) else 403
        self._respond(
            status,
            {"decision": result.decision.name, "reason": result.reason, "result": result.result},
        )

    def _respond(self, status: int, obj: dict) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args) -> None:  # noqa: A002 (stdlib signature)
        # Silence default stderr access logging -- keep test/CI output clean.
        pass


def serve(gateway: Gateway, host: str = "127.0.0.1", port: int = 0) -> http.server.HTTPServer:
    """Build (but do not start) an ``http.server.HTTPServer`` bound to
    ``gateway``. Pass ``port=0`` to let the OS assign a free ephemeral
    port (read it back via ``httpd.server_address[1]``) -- convenient
    for tests. Caller is responsible for running the server, e.g.::

        httpd = serve(gateway, port=0)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        ...
        httpd.shutdown()
    """

    class _BoundHandler(GatewayHTTPHandler):
        pass

    _BoundHandler.gateway = gateway
    return http.server.HTTPServer((host, port), _BoundHandler)
