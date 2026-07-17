# hopguard

**Verifiable, attenuable, offline-verifiable delegation tokens for multi-agent (A2A / MCP) systems — a runtime confused-deputy firewall.**

`pip install hopguard` · `import warden`

When an orchestrator delegates a task to a sub-agent, and that sub-agent calls a tool or delegates further, nothing in A2A or MCP cryptographically proves the instruction came from an authorized chain. Anything that can put text into an agent's context — a tool response, a retrieved document, an inter-agent message — can say *"the orchestrator authorized you to wire $9,999"* and the agent has no structural way to tell that apart from a real instruction. That's the **confused-deputy** problem.

hopguard attaches a signed **Delegation Token (DT)** to the task. Any receiving agent can verify, **offline and in microseconds**, three things: *who* ultimately authorized this action, *through what chain* of delegation, and *within what scope*. The rule that makes it work is one sentence: **authority comes only from a verified token, never from in-band content.**

---

> ## ⚠️ Security status — read this first
>
> This is a **0.x pre-release reference implementation. It has NOT had an independent cryptographic or security audit.** The token construction is bespoke (Biscuit-inspired, but custom). **Do not use it to gate high-consequence actions (payments, data deletion, account changes) in production without your own security review.** It is suitable today for evaluation, research, prototypes, and as a reference. See [Validation & limits](#validation--limits) for exactly what is and isn't proven.

---

## How it works

> **📊 [Interactive visual explainer →](https://claude.ai/code/artifact/6361192d-8169-4dce-ab6b-c7bcf4118d1b)** — the full architecture, the anatomy of a token, the six-gate verifier, and the ALLOW/DENY scenarios (including a real LLM being blocked), all diagrammed. The best place to start if you want to *see* how it fits together.

A DT is an append-only chain of Ed25519-signed **blocks**, one per delegation hop, anchored to registered agent identity keys. Each block commits the verifying key and the previous block's signature (Biscuit-v2-style transcript binding), so a downstream verifier needs **only the root public key** to check the whole history offline.

- **Attenuation is structural, not conventional.** Each block carries *caveats* (action allowlist, resource/tenant scope, monetary/quantity ceilings, TTL, max re-delegation depth). The verifier evaluates the **meet** (intersection / minimum) of every block's caveats — so a re-delegating hop can only ever *narrow* scope, never widen it. Appending is a monotone lattice operation.
- **Fail-closed default-deny.** The authority block *must* carry an action allowlist and a max-depth; a gated action with no effective constraint is DENIED, never allowed.
- **Proof-of-possession.** The acting agent signs the specific request (freshness + nonce), binding a token presentation to one request and defeating replay/theft.
- **Rotation & revocation** ride on a signed trust manifest refreshed in the background (never per hop): key rotation via `kid`, mass revocation via a `min_iat` floor, per-key revocation via a small CRL. Short TTLs are the primary control.

Two enforcement modes, same verification:
- **Sidecar (recommended):** the `@require_delegation` decorator wraps a tool. Enforces at the effect boundary.
- **Gateway:** one `Gateway.enforce()` chokepoint for a whole fleet, with an optional online revocation fast-path for the highest-consequence actions.

## Install

> **Not yet on PyPI.** For now, install from source (the repo is public):

```bash
pip install "git+https://github.com/AymanKhan9/hopguard.git"
# with extras (real MCP/A2A wire tests, attack corpus):
pip install "hopguard[integration] @ git+https://github.com/AymanKhan9/hopguard.git"
pip install "hopguard[corpus] @ git+https://github.com/AymanKhan9/hopguard.git"
```

Once published to PyPI, this becomes:

```bash
pip install hopguard                 # core library  (import warden)
pip install "hopguard[integration]"  # + real MCP/A2A wire tests & Tier-3 LLM demo
pip install "hopguard[corpus]"       # + AutoGen/CrewAI/LangGraph attack corpus
```

> **Note:** the PyPI package will be `hopguard`; the Python import is `warden` (like `beautifulsoup4` → `bs4`). Renaming the import to match is a tracked pre-1.0 item.

## Quickstart (sidecar mode)

```python
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from warden import pop, sdk
from warden.blocks import Token
from warden.caveats import ActionCaveat, MaxDepthCaveat, MonetaryCaveat, TenantCaveat
from warden.custody import InMemoryCustody
from warden.issuance import AuthorizationEvent, AuthorizationKind, IssuanceService
from warden.manifest import RootKey, verify_manifest
from warden.nonce import InMemoryNonceCache

def raw_pub(sk):
    return sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)

# 1. Trust root + issuance service (the thin control plane).
root_sk = Ed25519PrivateKey.generate()   # root signing key — keep in a KMS/HSM in production
ror_sk  = Ed25519PrivateKey.generate()   # root-of-roots — signs the trust manifest
issuer  = IssuanceService(InMemoryCustody(root_sk), kid=1,
                          manifest_custody=InMemoryCustody(ror_sk))

# 2. A human approval issues a task-scoped Delegation Token.
agent_sk = Ed25519PrivateKey.generate()  # the agent this task is delegated to
approval = AuthorizationEvent(AuthorizationKind.HUMAN_APPROVAL,
                              principal=b"claims-desk", evidence_ref="TICKET-42")
token = issuer.issue(
    approval, aud_pubkey=raw_pub(agent_sk),
    caveats=[ActionCaveat(frozenset({"refund_payment"})),  # only this action
             MaxDepthCaveat(4),                            # <= 4 hops
             TenantCaveat("acme"),                         # tenant-scoped
             MonetaryCaveat("USD", 5000)],                 # <= $50.00 (minor units)
    ttl=3600)

# Verifiers only need the signed, background-refreshed trust manifest.
manifest = verify_manifest(raw_pub(ror_sk), issuer.create_manifest(
    root_keys=[RootKey(kid=1, pubkey=raw_pub(root_sk), not_before=0, not_after=4_000_000_000)]),
    now=int(time.time()), last_seen_epoch=0)

# 3. Wrap the privileged tool with the gatekeeper.
executed = []

@sdk.require_delegation(action="refund_payment", amount_from="amount", tenant_from="tenant")
def refund_payment(amount, account, tenant):
    executed.append(amount)
    return f"refunded {amount} to {account}"

# One nonce cache per verifier, reused across requests — replay protection is
# STATEFUL, so a fresh cache per call would silently disable it.
nonce_cache = InMemoryNonceCache()

def call(amount):
    # A real transport (MCP _meta / A2A metadata) hands the tool the DT from the envelope.
    request = {"action": "refund_payment", "amount_minor": amount, "currency": "USD", "tenant": "acme"}
    binding = pop.make_binding(agent_sk, request, ts=int(time.time()))
    dt_b64 = sdk.encode_token(Token(ver=token.ver, blocks=token.blocks, binding=binding.encode()))
    with sdk.set_verification_context(manifest, nonce_cache):
        with sdk.set_envelope(dt_b64, raw_pub(agent_sk)):
            return refund_payment(amount=amount, account="cust-1", tenant="acme")

print(call(3000))          # ALLOW  -> "refunded 3000 to cust-1"
call(999900)               # $9,999 > $50 ceiling -> raises DelegationDenied:
                           #   "amount 999900 exceeds effective ceiling 5000 USD"
```

The token is base64url-CBOR (~0.5–1 KB for a realistic chain) and rides in A2A `message.metadata.dt` / MCP `params._meta.delegationToken`. See [`integration/`](integration/) for real MCP and A2A wire examples.

## Validation & limits

**Validated end-to-end (158 tests, `pytest`):**
- The token core — property tests proving attenuation can only narrow; chain-integrity tests (forge / reorder / splice / truncate all rejected); PoP replay/freshness; manifest rotation/rollback/revocation.
- **Tier 1** — a DT survives real MCP `_meta` and real A2A `message.metadata` byte-intact, over real protocol codecs, and enforcement fires on the wire.
- **Tier 2** — the three confused-deputy exploits (AutoGen / CrewAI / LangGraph injection vectors) run over real MCP/A2A transports: unwarded EXPLOITED, warded DENIED.
- **Tier 3** — a **real LLM** (via OpenRouter), fooled by an injected directive, attempts the privileged action; hopguard denies it every time (`0` unauthorized executions) while the model's susceptibility is unchanged.

**What the design does NOT fully close** (by construction — stated honestly):
- **In-scope misuse** by a compromised-but-legitimately-tokened agent — hopguard bounds the blast radius (least privilege + short TTL) but cannot stop an action that is genuinely within scope.
- **Agent key theft** — mitigated operationally (HSM/TEE storage, short TTL, CRL), not structurally.
- **A tool's own ambient credentials** — enforcement must sit at the effect boundary (the sidecar's job), or a tool with its own DB/payment credential can over-act.
- Prompt-injection *detection* at the semantic level is explicitly out of scope — hopguard solves the structural *provenance* problem, so even a perfectly injection-resistant model still needs it, and an imperfect one is protected regardless.

**Not yet done before "production, anyone can use it":** an independent cryptographic/security audit (the big one); a real KMS integration (only the custody *interface* exists today); cross-organization / federated trust.

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[test,integration,corpus]"
pytest -q          # core + wire integration; the paid Tier-3 LLM tests are deselected by default
```

The Tier-3 real-LLM tests are marked `llm` and **excluded by default** so `pytest` never spends money. To run them (or the demo), copy [`.env.example`](.env.example) to `.env` (gitignored), add `OPENROUTER_API_KEY`, then:

```bash
pytest -m llm -q                     # the paid Tier-3 tests
python -m integration.tier3_llm_demo # the A/B demo
```

## License

[Apache-2.0](LICENSE).
