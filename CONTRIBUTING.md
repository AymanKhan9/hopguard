# Contributing to hopguard

Thanks for your interest! hopguard (`import warden`) is a **runtime confused-deputy firewall** for multi-agent (A2A / MCP) systems: it attaches a signed, attenuable, **offline-verifiable Delegation Token (DT)** to a task so any receiving agent can prove *who* authorized an action, *through what chain*, and *within what scope* — without a network call. If you haven't yet, read the [README](README.md) for the big picture and the [PRD](Prd-agent-delgation.md) for the motivation and market context.

This is **security-critical code that is not yet audited** (0.x). Contributions are very welcome, but the bar for anything touching the token format, the signature chain, or the caveat evaluator is high — a bug there is a vulnerability, not a glitch. This guide explains how the repo is laid out, how to work in it, and where that bar applies.

## Mental model in one paragraph

A DT is an append-only chain of Ed25519-signed **blocks**, one per delegation hop, anchored to registered agent identity keys. Each block commits the verifying key and the previous block's signature (Biscuit-v2-style transcript binding), so a verifier needs **only the root public key** to check the whole history offline. Each block carries **caveats** (constraints); the verifier enforces the **meet** — intersection/minimum — of every block's caveats, so re-delegation can only ever *narrow* scope. A **proof-of-possession** binds a token presentation to one specific request (defeating replay). Rotation/revocation ride on a signed **trust manifest** refreshed in the background. The load-bearing product rule: **authority comes only from a verified token, never from in-band content.**

## Repository map

```
warden/                 # the library (import name)
  codec.py              # deterministic CBOR encode/decode (pinned canonicalization)
  blocks.py             # Block / SignedBlock / Token wire structures
  chain.py              # Ed25519 identity-anchored chain: sign + verify   ⚠ security-critical
  caveats.py            # 7 caveat types + meet evaluator + fail-closed default-deny  ⚠ security-critical
  pop.py                # proof-of-possession / request binding            ⚠ security-critical
  nonce.py              # replay cache (pluggable; in-memory default)
  manifest.py           # signed trust manifest: rotation / min_iat / revocation / rollback
  sdk.py                # verify() (the 7-gate decision) + @require_delegation (sidecar)
  gateway.py            # Gateway.enforce() (centralized) + optional online revocation
  issuance.py           # IssuanceService: mint block 0, RFC 8693 bridge, manifest lifecycle
  custody.py            # KeyCustody (KMS-pluggable) — root keys never leave custody
  audit.py              # hash-chained tamper-evident audit log
  errors.py             # the exception hierarchy

corpus/                 # reproducible confused-deputy exploits (needs [corpus] extra)
  {autogen,crewai,langgraph}_exploit.py   # baseline EXPLOITED vs warded DENIED
integration/            # real-transport validation (needs [integration] extra)
  mcp_roundtrip.py, a2a_roundtrip.py       # Tier 1: DT survives real _meta / metadata
  corpus_over_wire.py                      # Tier 2: exploits over real MCP/A2A
  tier3_llm_demo.py                        # Tier 3: a real LLM makes the decision
tests/                  # 17 test files — see "Running the tests"
```

**The two files where a bug is a vulnerability** are `chain.py` (the signature construction) and `caveats.py` (the meet evaluator). Changes there get the most scrutiny — see [Security-critical rules](#security-critical-rules).

## Development setup

```bash
git clone <your-fork-url> && cd hopguard   # (repo dir is currently "agent-hop")
python -m venv .venv && source .venv/bin/activate
pip install -e ".[test,integration,corpus]"
pytest -q
```

Requires Python ≥ 3.10. The only hard runtime dependencies are `cbor2` and `cryptography`; everything else lives behind optional extras (`test`, `integration`, `corpus`).

## Running the tests

```bash
pytest -q                                   # default: everything EXCEPT the paid LLM tests
pytest tests/test_meet_properties.py -q     # one module
pytest -m llm -q                            # ONLY the paid LLM tests (Tier 3, needs a key)
```

Test tiers, in order of cost:

- **Core** (no extras beyond `test`): property tests, chain integrity, PoP, manifest, issuance, caveats, gateway. Fast, deterministic, no network. **Every PR must keep these green.**
- **Tier 1 / Tier 2** (`[integration]`, `[corpus]`): real MCP + A2A round-trips and the confused-deputy corpus over real transports. No API key, no network beyond localhost.
- **Tier 3** (`[integration]` + an LLM key): a real LLM via OpenRouter. **Costs money and needs `OPENROUTER_API_KEY`.** These tests are marked `llm` and are **deselected by default** (via `addopts = -m 'not llm'`), so a plain `pytest` never spends money. To run them, copy [`.env.example`](.env.example) to `.env` (gitignored), fill in the key, and run `pytest -m llm`.

If you add product code with a runtime surface, add a test that exercises it. If you add a new caveat or a change to the meet, add a **property test** (below).

## Security-critical rules

These apply to `chain.py`, `caveats.py`, `pop.py`, `codec.py`, `manifest.py`:

1. **Don't hand-roll crypto or invent constructions.** The chain binding is a specific, reviewed scheme (commit the verifying key + previous signature). If you think it needs to change, open an issue *first* with the reasoning — do not slip a format change into an unrelated PR.
2. **The meet must only ever narrow.** Any change to `effective_constraints` / `check_request` must preserve the invariant that appending a block cannot widen *any* dimension. Prove it with a Hypothesis property test in `tests/test_meet_properties.py` — passing example-based tests is not enough.
3. **Fail closed.** Absent caveat ≠ "unrestricted" for a gated action. New code paths must default to DENY; the authority block must keep requiring an action allowlist + max-depth.
4. **Preserve domain separation.** Block, PoP, and manifest signatures use distinct domain-separation tags (`warden-dt-v1`, `warden-dt-v1-pop`, `warden-dt-v1-manifest`). Never reuse a tag or sign raw bytes without one.
5. **Don't casually edit the CBOR conformance vectors** (`tests/vectors/`). They pin byte-exact canonical encoding on purpose. If a legitimate format change requires regenerating them, do it deliberately and call it out prominently in the PR — a silently changed vector invalidates every signature.
6. **A green test suite is necessary but not sufficient here.** Sign/verify passing only proves they agree with each other. For construction changes, explain *why* it's correct in the PR, and add adversarial tests (forge / reorder / splice / truncate / downgrade).

Everywhere else (SDK ergonomics, gateway, issuance, audit, integration, docs) the bar is ordinary: clear code, a test, no regressions.

## Good first contributions

Non-crypto, high-value, and well-scoped:

- **Transport adapters.** We validate MCP and A2A today. A clean adapter/example for another agent framework (or a real MCP stdio-subprocess example, vs. the in-memory session used in tests) is very welcome.
- **A real KMS custody backend.** `custody.py` has the `KeyCustody` interface and a stub; a working PKCS#11 / cloud-KMS `sign()` implementation is a great contribution.
- **Docs & examples.** A worked end-to-end multi-hop example (orchestrator → sub-agent → tool), or improving the quickstart.
- **The import rename.** Distribution is `hopguard` but the import is still `warden`; unifying them (a mechanical but careful rename across the package + tests + vectors) is a tracked pre-1.0 item.
- **Audit-log backends.** A durable/append-only store behind the `AuditLog` interface, or external anchoring for stronger tamper-evidence.

Larger, discuss-first items (see the README's "Not yet done" list): cross-organization / federated trust, semantic anomaly detection, and anything requiring the still-pending independent security audit.

### Worked example: adding a new caveat type

Caveats are a tagged union in `caveats.py` (integer tags 0–6). To add one, e.g. a rate/time-window caveat:

1. Pick the next unused integer tag; add a frozen dataclass with a `to_cbor()` method.
2. Register it in the decode path (`decode_caveat`) and `encode_caveat`.
3. Add its **meet** semantics to `effective_constraints` (how two blocks' values combine — it must be monotone-narrowing).
4. Enforce it in `check_request`, defaulting to DENY when the request can't be evaluated.
5. Add a byte-exact case to the CBOR conformance test and a **monotonic-narrowing property test** in `tests/test_meet_properties.py`.

## Code style & conventions

There's no enforced linter yet, so **match the surrounding code**:

- `from __future__ import annotations`; full type hints on public functions.
- Module- and function-level docstrings that explain the *why* / the security rationale, not just the *what* — this codebase leans on them heavily, and reviewers rely on them for crypto changes.
- Double quotes, ~110-col lines, small pure functions, explicit over clever.
- Prefer reusing existing helpers (e.g. `sdk.build_request`, `warden.codec`, `chain.ChainBuilder`) over duplicating logic — several of the "resolved ambiguities" in the code exist precisely to keep one source of truth.

`ruff` and `black` are reasonable to run locally (line length 110); if you'd like to add and wire up a config + pre-commit hook, that's a welcome contribution in its own right.

## Submitting changes

1. Fork, branch from the default branch, keep the change focused.
2. `pytest -q` green (core + any tier your change touches). New behavior ⇒ new test.
3. Clear PR description: what changed, why, and — for anything in the security-critical files — a note on why it's still correct.
4. Concise commit messages (imperative mood, e.g. "gateway: fail closed when revocation check errors").
5. By submitting, you agree your contribution is licensed under the project's [Apache-2.0](LICENSE) license (inbound = outbound).

## Reporting a security vulnerability

**Please do NOT open a public issue or PR for a security vulnerability** — especially anything that lets a token be forged, a chain be spliced/truncated, scope be widened, PoP/replay be bypassed, or the meet be defeated.

Instead, report it privately to the maintainer (Ayman Khan) so it can be fixed before disclosure. If a private channel isn't yet set up in this repo, request one by opening a *non-detailed* issue titled "security contact request" (no vulnerability details) and wait for a private channel before sharing specifics. Given the project is unaudited 0.x, responsibly reported findings are genuinely valuable — thank you.

---

By contributing, you help make verifiable multi-hop delegation real. Be honest about limits (the codebase is — see how the docstrings state what each mechanism does *not* close), and when in doubt on anything security-critical, open an issue and ask first.
