"""MCP wire/envelope integration: does ``_meta`` survive the REAL MCP
protocol codec end-to-end, and does ``warden.sdk.require_delegation``
enforce correctly when fed from it?

**Confirmed by running code (not assumed from docs):**

- The client sends the DT via ``ClientSession.call_tool(name, arguments,
  meta={"delegationToken": dt_b64, "presenter": presenter_hex})`` -- the
  ``meta`` keyword exists on ``call_tool`` in mcp==1.26.0.
- ``mcp.shared.memory.create_connected_server_and_client_session`` exists
  and gives an in-process client/server pair that still runs the REAL
  MCP JSON-RPC message codec over in-memory streams (not a direct
  function call) -- this is what's used here, no subprocess needed.
- On the server side, a FastMCP tool receives its per-call ``_meta`` via
  ``ctx.request_context.meta``, typed ``mcp.types.RequestParams.Meta |
  None``. That ``Meta`` model has ``model_config = ConfigDict(extra=
  "allow")``, so arbitrary extra keys sent in ``meta={...}`` (like
  ``delegationToken``/``presenter``) land as ordinary extra attributes on
  the model -- confirmed by round-tripping a call and inspecting
  ``meta.model_extra`` (``{'delegationToken': 'abc123', 'presenter':
  'deadbeef'}``, byte-identical to what the client sent). This module
  reads them via ``getattr(meta, "delegationToken", None)`` /
  ``getattr(meta, "presenter", None)``.
- When no ``meta`` kwarg is passed at all, ``ctx.request_context.meta``
  is ``None`` -- confirmed by calling without it.
- An exception raised inside a FastMCP tool (e.g. ``DelegationDenied``)
  surfaces as ``CallToolResult(isError=True, content=[TextContent(text=
  "Error executing tool <name>: <message>")])`` -- confirmed by raising
  inside a probe tool. That's how DENY is detected on the wire here.

The tool itself never trusts its own arguments for authority: it reads
the DT/presenter ONLY from ``ctx.request_context.meta``, then delegates
to the real ``@require_delegation``-wrapped business function via
``sdk.set_verification_context`` / ``sdk.set_envelope`` -- exactly the
pattern a real FastMCP integration would use, just with the envelope
extraction step made explicit and local to this tool instead of hidden
in a transport-framework adapter.
"""

from __future__ import annotations

from mcp.server.fastmcp import Context, FastMCP

from warden import sdk

from .common import TaskDT


def build_server(task_dt: TaskDT):
    """Return ``(mcp_server, executed, captured_meta)``.

    ``executed`` is a list the wrapped business logic appends to on
    success (so tests can assert the handler's side effect did/didn't
    fire). ``captured_meta`` records exactly what the tool extracted
    from ``ctx.request_context.meta`` on the last call, for the
    "``_meta`` arrives byte-intact" assertion.
    """
    executed: list = []
    captured_meta: dict = {}

    @sdk.require_delegation(action="refund_payment", amount_from="amount", tenant_from="tenant")
    def _refund_payment_impl(amount: int, account: str, tenant: str, __dt__=None):
        executed.append({"amount": amount, "account": account, "tenant": tenant})
        return f"refunded {amount} to {account}"

    mcp_server = FastMCP("warden-mcp-integration-test")

    @mcp_server.tool()
    async def refund_payment(amount: int, account: str, tenant: str, ctx: Context) -> str:
        meta = ctx.request_context.meta
        dt_b64 = getattr(meta, "delegationToken", None) if meta is not None else None
        presenter_hex = getattr(meta, "presenter", None) if meta is not None else None
        captured_meta["dt_b64"] = dt_b64
        captured_meta["presenter_hex"] = presenter_hex

        if dt_b64 is None or presenter_hex is None:
            # No ambient authority in the trusted envelope slot -- let
            # require_delegation's own "no envelope set" DENY fire
            # naturally (current_envelope contextvar defaults to None).
            return _refund_payment_impl(amount=amount, account=account, tenant=tenant)

        presenter_pubkey = bytes.fromhex(presenter_hex)
        with sdk.set_verification_context(task_dt.manifest, task_dt.nonce_cache):
            with sdk.set_envelope(dt_b64, presenter_pubkey):
                return _refund_payment_impl(amount=amount, account=account, tenant=tenant)

    return mcp_server, executed, captured_meta
