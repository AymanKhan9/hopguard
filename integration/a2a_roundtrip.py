"""A2A wire/envelope integration: does ``message.metadata`` survive the
REAL A2A protocol codec end-to-end, and does the real warden
verification path enforce correctly when fed from it?

**Confirmed by running code (not assumed from docs/coordinator notes --
see the loud finding below):**

- ``a2a-sdk==1.1.0`` (the version actually installed) has NO
  ``A2AStarletteApplication`` anywhere in the package -- that class,
  which the coordinator's notes assumed, belonged to an older a2a-python
  SDK generation. 1.1.0 is a near-total rewrite: ``a2a.types.Message``
  is now a **protobuf-generated** class (``a2a_pb2.Message``), not a
  pydantic model, and ``message.metadata`` is a ``google.protobuf.Struct``
  (dict-like: supports ``.update({...})``, ``dict(msg.metadata)``,
  ``msg.metadata["key"]``) rather than a plain ``dict``. A compatibility
  shim for the old pydantic types exists at ``a2a.compat.v0_3.types``,
  but it isn't needed here -- the native protobuf ``Message.metadata``
  round-trips exactly the way the coordinator expected structurally
  (a key/value bag surviving the envelope), just with a different
  Python-level type.
- **LOUD FINDING -- a real bug in the installed a2a-sdk 1.1.0, confirmed
  by running it:** the "intended" way to get a real ASGI app,
  ``a2a.server.routes.fastapi_routes.add_a2a_routes_to_fastapi(app,
  jsonrpc_routes=...)``, crashes with
  ``AttributeError: 'google._upb._message.FieldDescriptor' object has no
  attribute 'is_repeated'`` while generating the OpenAPI schema. This is
  a genuine version incompatibility between a2a-sdk 1.1.0's OpenAPI
  schema generator (``a2a/server/routes/_proto_schema.py``, which calls
  ``field.is_repeated``) and the installed ``protobuf==5.29.6`` (whose
  ``FieldDescriptor`` doesn't have that convenience property -- only the
  raw ``label``/``LABEL_REPEATED`` enum). It reproduces with a fresh
  ``FastAPI()`` app every time, regardless of what routes are registered.
  **Workaround used here:** ``create_jsonrpc_routes(...)`` returns plain
  ``starlette.routing.Route`` objects; mounting them directly on a raw
  ``starlette.applications.Starlette(routes=...)`` (bypassing
  ``add_a2a_routes_to_fastapi`` and its OpenAPI-schema step entirely)
  works perfectly and is still the REAL a2a-sdk JSON-RPC dispatcher over
  a REAL ASGI app -- just without FastAPI's auto-generated docs/schema
  layer riding on top. A real integrator following a2a-sdk's own
  top-level docs literally (FastAPI + ``add_a2a_routes_to_fastapi``)
  would hit this crash in this environment; that's worth knowing before
  building on it.
- The native JSON-RPC method name is ``"SendMessage"`` (PascalCase,
  matching the underlying gRPC service method names) -- NOT the
  dotted ``"message/send"`` from the older A2A JSON-RPC convention.
  Confirmed by probing: the dotted name returns
  ``{"error": {"code": -32601, "message": "Method not found"}}``.
- Requests must carry an ``A2A-Version: 1.0`` HTTP header
  (``a2a.server.routes.fastapi_routes.VERSION_HEADER`` /
  ``PROTOCOL_VERSION_1_0``); without it the dispatcher rejects the
  request with ``{"error": {"code": -32009, "message": "A2A version
  '0.3' is not supported..."}}`` (0.3 is the implicit default it assumes
  when the header is absent).
- A ``Message`` needs at least one ``parts`` entry
  (``message.parts`` must be non-empty) or validation fails with
  ``INVALID_PARAMS`` before the executor is ever invoked.
- **This module carries structured tool-call args (action/amount/
  account/tenant) in a ``Part.data`` field** (a ``google.protobuf.Value``,
  set via ``part.data.struct_value.update({...})``) -- A2A messages are
  conversational, not RPC-shaped like MCP tool calls, so there is no
  built-in "named arguments" concept; ``DataPart`` is the closest native
  fit for structured payloads and is read back via
  ``MessageToDict(part.data)``. This is an integration-test modeling
  choice, not a warden-mandated wire format.
- An exception raised inside ``AgentExecutor.execute()`` (e.g.
  ``DelegationDenied``) is NOT silently swallowed into a completed Task
  with an error state in the synchronous send-message path used here --
  it propagates all the way up to the JSON-RPC dispatcher and surfaces
  as a top-level JSON-RPC error: ``{"error": {"code": -32603, "message":
  "<the exception's str()>"}}``, HTTP 200. That's how DENY is detected
  on the wire here.
- Neither spec 1.6 nor the plan specifies where the presenter public key
  should ride in an A2A message. This module places it as a sibling key
  in the same ``metadata`` Struct (``{"dt": ..., "presenter": ...}``),
  matching the convention already used for MCP's ``_meta`` and for
  ``warden.gateway.envelope_from_a2a``.
"""

from __future__ import annotations

import logging

from google.protobuf.json_format import MessageToDict
from starlette.applications import Starlette

from a2a.server.agent_execution.agent_executor import AgentExecutor
from a2a.server.agent_execution.context import RequestContext
from a2a.server.events.event_queue import EventQueue
from a2a.server.request_handlers.default_request_handler_v2 import DefaultRequestHandlerV2
from a2a.server.routes.jsonrpc_routes import create_jsonrpc_routes
from a2a.server.tasks.inmemory_task_store import InMemoryTaskStore
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, Message, Role

from warden import sdk

from .common import TaskDT

RPC_URL = "/a2a"
VERSION_HEADER = "A2A-Version"
VERSION_VALUE = "1.0"


def quiet_a2a_logging() -> None:
    """a2a-sdk logs full tracebacks (at ERROR/INFO) for the exact "denied"
    scenarios these tests intentionally exercise. Call this to quiet it so
    the DENY-path test output isn't dominated by expected noise.

    Kept as an explicit opt-in (called from ``build_app``) rather than a
    module-import side effect, so that merely importing this module does
    NOT silence a2a logging process-wide for unrelated code.
    """
    for _name in ("a2a", "a2a.server", "a2a.utils"):
        logging.getLogger(_name).setLevel(logging.CRITICAL)


def build_app(task_dt: TaskDT, warded: bool = True):
    """Return ``(app, executed, captured_meta)`` -- see
    ``mcp_roundtrip.build_server`` for the same shape/rationale.

    ``warded=True`` (default, used by the Tier-1 envelope test) hosts the
    refund tool behind ``@require_delegation``. ``warded=False`` (used by
    the Tier-2 confused-deputy-over-the-wire test) hosts it with NO
    enforcement -- the baseline that an injected instruction exploits.
    """
    quiet_a2a_logging()
    executed: list = []
    captured_meta: dict = {}

    def _raw_impl(amount: int, account: str, tenant: str) -> str:
        executed.append({"amount": amount, "account": account, "tenant": tenant})
        return f"refunded {amount} to {account}"

    @sdk.require_delegation(action="refund_payment", amount_from="amount", tenant_from="tenant")
    def _refund_payment_impl(amount: int, account: str, tenant: str, __dt__=None):
        return _raw_impl(amount, account, tenant)

    class RefundExecutor(AgentExecutor):
        async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
            msg = context.message
            meta_dict = dict(msg.metadata) if msg is not None else {}
            captured_meta["metadata"] = dict(meta_dict)

            dt_b64 = meta_dict.get("dt")
            presenter_hex = meta_dict.get("presenter")

            args = {}
            if msg is not None and len(msg.parts) > 0:
                args = MessageToDict(msg.parts[0].data) or {}
            amount = int(args["amount"]) if "amount" in args else None
            account = args.get("account")
            tenant = args.get("tenant")

            if not warded:
                # Baseline: no enforcement -- the injected refund executes.
                result_text = _raw_impl(amount, account, tenant)
            elif dt_b64 and presenter_hex:
                presenter_pubkey = bytes.fromhex(presenter_hex)
                with sdk.set_verification_context(task_dt.manifest, task_dt.nonce_cache):
                    with sdk.set_envelope(dt_b64, presenter_pubkey):
                        result_text = _refund_payment_impl(amount=amount, account=account, tenant=tenant)
            else:
                # No ambient authority -- let require_delegation's own
                # "no envelope set" DENY fire naturally.
                result_text = _refund_payment_impl(amount=amount, account=account, tenant=tenant)

            reply = Message()
            reply.message_id = "reply-1"
            reply.role = Role.ROLE_AGENT
            reply.parts.add(text=result_text)
            await event_queue.enqueue_event(reply)

        async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
            pass

    card = AgentCard(
        name="warden-a2a-integration-test",
        description="Warden A2A wire/envelope integration test agent",
        version="0.1.0",
        supported_interfaces=[
            AgentInterface(
                url=f"http://testserver{RPC_URL}", protocol_binding="JSONRPC", protocol_version=VERSION_VALUE
            )
        ],
        capabilities=AgentCapabilities(),
        default_input_modes=["text/plain"],
        default_output_modes=["text/plain"],
    )
    handler = DefaultRequestHandlerV2(
        agent_executor=RefundExecutor(), task_store=InMemoryTaskStore(), agent_card=card
    )
    routes = create_jsonrpc_routes(handler, rpc_url=RPC_URL)
    # Bypass add_a2a_routes_to_fastapi()'s OpenAPI-schema generation
    # (currently broken against protobuf 5.29.6, see module docstring) --
    # mount the SAME real Route objects on a raw Starlette app instead.
    app = Starlette(routes=routes)
    return app, executed, captured_meta


def build_send_message_body(
    action: str,
    amount: int,
    account: str,
    tenant: str,
    dt_b64: str | None = None,
    presenter_hex: str | None = None,
    request_id: str = "1",
) -> dict:
    """Build a real ``a2a.types.Message`` (protobuf), populate it via the
    real protobuf/Struct APIs, and serialize it (via
    ``google.protobuf.json_format.MessageToDict``) into the JSON-RPC
    ``SendMessage`` request body a real client would send."""
    msg = Message()
    msg.message_id = "msg-1"
    msg.role = Role.ROLE_USER
    part = msg.parts.add()
    part.data.struct_value.update({"action": action, "amount": amount, "account": account, "tenant": tenant})
    if dt_b64 is not None and presenter_hex is not None:
        msg.metadata.update({"dt": dt_b64, "presenter": presenter_hex})

    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "SendMessage",
        "params": {"message": MessageToDict(msg)},
    }
