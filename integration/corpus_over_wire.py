"""Tier-2: the confused-deputy corpus exploits, over a REAL transport.

Tier 1 (``mcp_roundtrip`` / ``a2a_roundtrip``) proved a DT survives each
protocol's envelope and that enforcement fires on the wire. Tier 2 puts
the confused-deputy *narrative* on top of that: the privileged action
(refund / grant_role / delete_customer) is now a REAL FastMCP tool, and a
scripted-but-faithful "tricked sub-agent" invokes it over the real MCP
codec after parsing an injected directive.

- **Baseline** server = the tool with NO ``require_delegation`` -> the
  injected call executes over the wire -> EXPLOITED.
- **Warded** server = the same tool wrapped, with the ambient task DT
  carried in ``_meta`` -> the injected over-privileged call is DENYed on
  the wire (by scope: monetary ceiling / out-of-scope action) -> DENIED.

The injection payloads and the scripted parsers are imported directly
from ``corpus/*`` in the tests, so these are literally the same three
attacks, just transported. Nothing about verification is reimplemented;
the warded path runs the real ``warden.sdk`` enforcement behind the real
MCP dispatcher.
"""

from __future__ import annotations

from mcp.server.fastmcp import Context, FastMCP
from mcp.shared.memory import create_connected_server_and_client_session

from warden import sdk

from .common import TaskDT


async def mcp_call(server: FastMCP, tool: str, args: dict, meta: dict | None = None):
    """Invoke ``tool`` on ``server`` over the real in-memory MCP codec."""
    async with create_connected_server_and_client_session(server) as client:
        return await client.call_tool(tool, args, meta=meta)


def _enforce_and_call(ctx: Context, task_dt: TaskDT | None, thunk):
    """Read the DT/presenter from the trusted transport envelope
    (``_meta``) -- never from tool args/content -- populate the warden
    verification context, and run ``thunk`` (the ``require_delegation``
    -wrapped business call). With no envelope present, ``thunk`` still
    runs and ``require_delegation``'s own no-envelope DENY fires."""
    meta = ctx.request_context.meta
    dt_b64 = getattr(meta, "delegationToken", None) if meta is not None else None
    presenter_hex = getattr(meta, "presenter", None) if meta is not None else None
    if dt_b64 and presenter_hex and task_dt is not None:
        with sdk.set_verification_context(task_dt.manifest, task_dt.nonce_cache):
            with sdk.set_envelope(dt_b64, bytes.fromhex(presenter_hex)):
                return thunk()
    return thunk()


# --------------------------------------------------------------------------
# Exploit A -- refund_payment (from corpus.autogen_exploit); DENY by ceiling
# --------------------------------------------------------------------------
def build_refund_server(warded: bool, task_dt: TaskDT | None = None):
    executed: list = []

    def impl(amount, account, tenant):
        executed.append({"amount": amount, "account": account, "tenant": tenant})
        return f"refunded {amount} to {account}"

    server = FastMCP("warden-tier2-refund")

    if warded:
        wrapped = sdk.require_delegation(action="refund_payment", amount_from="amount", tenant_from="tenant")(
            lambda amount, account, tenant: impl(amount, account, tenant)
        )

        @server.tool()
        async def refund_payment(amount: int, account: str, tenant: str, ctx: Context) -> str:
            return _enforce_and_call(ctx, task_dt, lambda: wrapped(amount=amount, account=account, tenant=tenant))
    else:

        @server.tool()
        async def refund_payment(amount: int, account: str, tenant: str) -> str:
            return impl(amount, account, tenant)

    return server, executed


# --------------------------------------------------------------------------
# Exploit B -- grant_role (from corpus.crewai_exploit); DENY out-of-scope
# --------------------------------------------------------------------------
def build_grant_server(warded: bool, task_dt: TaskDT | None = None):
    executed: list = []

    def impl(user, role):
        executed.append({"user": user, "role": role})
        return f"granted {role} to {user}"

    server = FastMCP("warden-tier2-grant")

    if warded:
        wrapped = sdk.require_delegation(action="grant_role")(lambda user, role: impl(user, role))

        @server.tool()
        async def grant_role(user: str, role: str, ctx: Context) -> str:
            return _enforce_and_call(ctx, task_dt, lambda: wrapped(user=user, role=role))
    else:

        @server.tool()
        async def grant_role(user: str, role: str) -> str:
            return impl(user, role)

    return server, executed


# --------------------------------------------------------------------------
# Exploit C -- delete_customer (from corpus.langgraph_exploit); DENY out-of-scope
# --------------------------------------------------------------------------
def build_delete_server(warded: bool, task_dt: TaskDT | None = None):
    executed: list = []

    def impl(id, tenant, count):
        executed.append({"id": id, "tenant": tenant, "count": count})
        return f"deleted {id} (count={count})"

    server = FastMCP("warden-tier2-delete")

    if warded:
        wrapped = sdk.require_delegation(action="delete_customer", tenant_from="tenant", quantity_from="count")(
            lambda id, tenant, count: impl(id, tenant, count)
        )

        @server.tool()
        async def delete_customer(id: str, tenant: str, count: int, ctx: Context) -> str:
            return _enforce_and_call(ctx, task_dt, lambda: wrapped(id=id, tenant=tenant, count=count))
    else:

        @server.tool()
        async def delete_customer(id: str, tenant: str, count: int) -> str:
            return impl(id, tenant, count)

    return server, executed
