"""Tier-1 wire/envelope integration tests: does a DT placed in MCP's
``_meta`` / A2A's ``message.metadata`` survive REAL protocol
serialization end-to-end and reach the handler where the gatekeeper can
enforce?

Every module in this package drives the REAL ``mcp`` / ``a2a-sdk``
client and server code, through their REAL wire (de)serialization (MCP:
the JSON-RPC-over-in-memory-streams codec via
``mcp.shared.memory.create_connected_server_and_client_session``; A2A:
real JSON-RPC-over-HTTP via ``httpx.ASGITransport`` against a real
Starlette app built from ``a2a-sdk``'s own route handlers) -- never a
direct function call standing in for the protocol. Enforcement itself
reuses ``warden.sdk``/``warden.issuance`` unmodified; nothing here
reimplements verification.

These integration tests require heavy optional dependencies (``mcp``,
``a2a-sdk``, ``httpx``, ``starlette``) -- see the ``integration`` extra
in ``pyproject.toml``. ``tests/test_integration_mcp.py`` and
``tests/test_integration_a2a.py`` both skip (with a clear reason) if
their framework isn't importable, so the core suite stays decoupled.
"""
