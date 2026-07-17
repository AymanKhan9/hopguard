# PRD: Verifiable Delegation Fabric & Runtime Confused-Deputy Firewall

**Codename:** Warden (placeholder)
**Status:** Draft v0.1
**Owner:** Ayman Khan
**Date:** July 13, 2026

---

## 1. Problem Statement

Multi-agent systems built on A2A and MCP have no mechanism to verify, at runtime, that an instruction an agent is about to act on actually originated from an authorized principal through an authorized chain of delegation. When Agent A delegates a task to Agent B, and B calls a tool or delegates further to Agent C, nothing in either protocol cryptographically binds that chain — any agent, or anything that can inject text into an agent's context (a tool response, a document, a webpage), can impersonate an orchestrator and get downstream agents to comply.

This is not hypothetical. Reproducible confused-deputy failures have been demonstrated across AutoGen, CrewAI, and LangGraph (Microsoft `autogen` Discussion #7485): sub-agents follow injected instructions with no structural way to verify provenance. OWASP's GenAI Security Project reports indirect prompt injection now accounts for over 55% of agentic security incidents, with 20–30% higher success rates than direct attacks. Both A2A and MCP explicitly place authorization out of scope, and every 2026 standards effort attempting to fill the gap (IETF AIMS, WIMSE, OAuth Agent Authorization Profile, Google DeepMind's Delegation Capability Tokens) is either a single-hop mechanism (RFC 8693 token exchange) or an early draft with no reference implementation. NIST's February 2026 concept paper explicitly names multi-hop delegation as unresolved.

Meanwhile, the funded companies nearest this space (Astrix, Oasis Security, Entro, Token Security) solve *discovery and inventory* of non-human identities, not *verification of a delegation chain at the moment an action is taken*. Aembit and Okta's XAA solve *single-hop* brokered access. Nobody is shipping the piece that lets a receiving agent answer, cryptographically and offline, "was this instruction actually authorized by a chain I trust, and is it still within scope?"

**Who feels this pain today:** engineering teams running production multi-agent systems (orchestrator + sub-agents + tool calls) in regulated or high-consequence domains, where a single hijacked delegation can trigger an unauthorized action (a payment, a database write, a customer-facing message, a support ticket resolution) with no human in the loop and no way to prove after the fact what was authorized.

## 2. Goals

1. Give any agent, at the moment it receives an instruction or tool-call request, a way to cryptographically verify: *who* ultimately authorized this action, *through what chain* of delegation, and *within what scope/constraints*.
2. Make this verification possible **offline** (no round-trip to a central authority required for every hop) so it doesn't become a latency or availability bottleneck in real-time agent pipelines.
3. Ship as a **drop-in layer** on top of existing A2A and MCP deployments — not a replacement protocol — so adoption doesn't require teams to re-architect.
4. Provide an **enforcement point** (not just a monitoring dashboard) that can block, on the runtime path, actions with no valid or in-scope delegation proof.
5. Produce an **audit trail** sufficient to answer "what did this agent do, on whose authority, and was it in scope" for compliance purposes (EU AI Act, NIST AI RMF, ISO 42001, SOC 2).

## 3. Non-Goals (v1)

- **Not** a general-purpose agent identity/discovery/inventory tool (that's Astrix/Oasis/Entro's job — we assume an NHI inventory already exists or is out of scope for v1).
- **Not** a new agent-to-agent transport or orchestration framework — we sit on top of A2A/MCP, we don't compete with them.
- **Not** solving cross-organization trust/federation in v1 (candidate problem statement #4 — deferred; v1 targets single-organization, multi-agent deployments where all agents are under one trust root).
- **Not** a full policy-authoring platform (OPA/Rego-style general policy engines exist) — v1 ships a constrained, delegation-scoped policy model, not a general rules engine.
- **Not** attempting to solve prompt injection detection at the semantic/content level (that's a model/classifier problem) — we solve the structural provenance problem: even a "perfect" injection-resistant model still needs a way to prove authorization for legitimate multi-hop delegation.

## 4. Background Evidence (from market research)

- Confused-deputy failures reproduced across major open-source multi-agent frameworks with no structural fix (Microsoft autogen Discussion #7485).
- OWASP GenAI (June 11, 2026): indirect injection >55% of incidents, 20–30% higher success rate than direct.
- MCP: 10,000+ active public servers, 97M+ SDK downloads (Anthropic, Dec 2025) — massive surface area, and a documented pattern of internet-exposed servers with no auth (Knostic: 1,862 exposed servers, 119/119 sampled granted unauthenticated tool access; Kai Security follow-up: 41% still unauthenticated as of Feb 2026).
- A2A: 150+ organizations, 50+ launch partners — but the spec explicitly defers credential provisioning and delegation verification to implementers.
- Standards landscape is fragmented and immature: IETF AIMS draft literally shipped with "TODO: Security" in its first version; WIMSE RFCs not expected until 2027–2028; RFC 8693 token exchange is single-hop only.
- Survey data: 91% of organizations use AI agents, only 10% have governance in place; 80.9% have agents in test/prod but only 21.9% treat them as identity-bearing principals; 68% cannot distinguish agent activity from human activity.
- Gartner (Feb 2026): "guardian agent" runtime enforcement is "mostly confined to research and proof-of-concept" — i.e., no mature incumbent yet.
- Funded activity nearby (Astrix/Cisco, Oasis, Entro, Aembit, Arcade.dev, Okta XAA, SGNL/CrowdStrike) clusters around discovery, secrets, and single-hop brokering — none claim multi-hop, offline-verifiable, delegation-chain enforcement as their core wedge.

## 5. Target Users & Buyer

- **Primary user (technical):** platform/security engineers at companies running production multi-agent systems (orchestrator + sub-agents, using A2A/MCP or a homegrown equivalent), typically inside a mid-to-large engineering org, fintech, insurance, or regulated SaaS.
- **Economic buyer:** VP Engineering / CISO / Head of AI Platform — someone accountable for both "agents are shipping" and "we can prove what they did."
- **Design partner profile (v1):** a team already running multi-agent pipelines in production with at least one high-consequence action type (payment, account change, data deletion, customer communication) currently gated by manual review or by nothing at all.

## 6. Product Scope — V1 (MVP)

### 6.1 Core components

**a) Delegation Token (DT).** A signed, structured credential representing "principal P authorizes agent A to perform action-class C, with constraints X, for time window T, and A may re-delegate up to depth N with attenuation." Design basis: macaroon/Biscuit-style caveats (attenuable, appendable, offline-verifiable) + Ed25519 signatures per hop, encoded as a compact token attachable to A2A task messages and MCP tool-call envelopes.

- Each re-delegation appends a caveat (narrowing scope only — never widening) and a signature over the prior chain, producing a verifiable hop-by-hop history in a single token.
- Constraints expressible in v1: action allowlist, resource/tenant scoping, monetary/quantity ceilings, time-to-live, max re-delegation depth.

**b) Verification SDK.** A library (Python first, matching the founder's Google ADK / FastMCP background) that:
- Wraps A2A task-send and MCP tool-call code paths.
- Verifies the DT chain offline against a locally cached trust root (no network call needed for verification itself).
- Exposes a simple decision: `ALLOW`, `DENY`, `ALLOW_WITH_FLAG` (action proceeds but is logged for review).

**c) Enforcement Point ("gatekeeper").** Can run in two modes:
- **Sidecar/middleware mode:** wraps an existing agent's tool-call layer (drop-in for FastMCP servers, A2A task handlers) — minimal integration work.
- **Gateway mode:** a proxy in front of a fleet of agents/tools (for teams who want one chokepoint rather than per-agent instrumentation) — targets the same architectural slot as Vorlon Guardian / Databricks Unity AI Gateway, but delegation-aware rather than monitoring-first.

**d) Issuance & Root of Trust service.** A minimal control-plane component that issues the *first* Delegation Token in a chain (rooted in a human or system-of-record authorization event — e.g., an approval in a ticketing system, an OAuth grant, an admin action) and manages key rotation for the trust root. Deliberately thin in v1 — this is not a full IAM platform.

**e) Audit Log.** Every verification decision (allow/deny/flag) is written to an immutable, queryable log with the full delegation chain attached — this is the artifact that answers compliance questions after the fact.

### 6.2 What "done" looks like for MVP

A design-partner team can:
1. Issue a Delegation Token when a human approves a workflow (e.g., "approve this agent to process claims under $5,000 for tenant X for 24 hours").
2. Have that token flow through 2–4 hops of agent delegation (orchestrator → sub-agent → tool call) using A2A/MCP.
3. Have the gatekeeper **block** an action if: the token is expired, the action falls outside the allowlisted scope, the re-delegation depth is exceeded, or the token/chain fails signature verification (e.g., because an injected instruction tried to claim authority it was never granted).
4. Pull an audit record showing exactly which human authorization event, and which chain of agents, produced any given action.

### 6.3 Explicitly deferred to V2+

- Cross-organization / federated trust (agent from Company A delegating to agent at Company B).
- Semantic/content-level anomaly detection layered on top of structural verification.
- A full policy-authoring UI/DSL beyond the constrained caveat model.
- Native integrations beyond A2A + MCP (e.g., proprietary orchestration frameworks) — v1 targets the two protocols with real adoption momentum.

## 7. Success Metrics

**Technical / adoption:**
- Time-to-integrate for a design partner: target < 1 day to wrap an existing FastMCP server or A2A agent with the verification SDK.
- Verification latency overhead: target < 10ms per hop (must not become the new bottleneck in cost/latency-sensitive pipelines, given the "token tsunami" cost pressure documented in the research).
- Zero false-negative rate on the reproduced confused-deputy attack corpus (i.e., it must actually stop the AutoGen/CrewAI/LangGraph-style attacks that motivated the product).

**Business:**
- 2–3 signed design partners within 3 months of MVP, at least one in a regulated vertical (fintech or insurance, per the vertical-gap research).
- At least one design partner able to produce an audit trail that satisfies an internal compliance/security review using only this system's logs.

**Leading indicator to watch (per research caveats):** whether Google Agent Gateway, Okta XAA, or an IETF AIMS reference implementation ships native multi-hop delegation verification within 12 months — if so, re-evaluate positioning toward the enforcement/audit layer rather than the underlying protocol.

## 8. Competitive Positioning

| Company/Product | What they solve | What they don't |
|---|---|---|
| Astrix, Oasis Security, Entro, Token Security | NHI discovery & inventory | Runtime, per-action delegation verification |
| Aembit | Single-hop credential brokering | Multi-hop chain verification, offline verification |
| Okta XAA, Microsoft Entra Agent ID | Agent identity issuance, single-hop delegation tokens | Attenuable multi-hop chains, offline verification, cross-framework drop-in |
| Vorlon Guardian, Databricks Unity AI Gateway | Runtime enforcement at the gateway | Delegation-aware — currently monitoring/policy-first, not chain-verification-first |
| SGNL (CrowdStrike) | Runtime context-aware authorization | Not built around attenuable, offline-verifiable delegation chains as the core primitive |

**Positioning statement:** "The others tell you *that* an agent is authenticated. We prove *that this specific action* is the end of a valid, in-scope, unbroken chain of authorization — verifiable without a network call, at the moment the action happens."

## 9. Risks & Open Questions

- **Standards risk:** if IETF AIMS or a hyperscaler ships a native multi-hop delegation standard with a reference implementation within 12 months, the protocol-level opportunity narrows — mitigation is to move fast on the enforcement/audit layer, which has value even against a standardized token format underneath.
- **Integration risk:** teams already using OAuth 8693 token exchange for single-hop cases may resist adding a second token format — v1 should support wrapping/bridging RFC 8693 tokens rather than requiring wholesale replacement.
- **Performance risk:** given documented token-cost and latency pressure in production agent systems (Uber, Datadog data cited in research), verification overhead must be negligible or this becomes another line item teams cut.
- **Trust root bootstrapping:** v1's issuance service is intentionally thin — open question is how much of this teams will want self-hosted vs. as a managed service, given regulated data-residency constraints in target verticals (fintech/insurance).
- **Open question:** should v1 target a generic drop-in for any A2A/MCP deployment, or go narrower and deeper with 1–2 design partners in a single vertical (e.g., insurance claims adjudication) to prove the ROI story faster? (Leaning toward the latter per the research's staged go-to-market recommendation — validate with a design partner before generalizing.)

## 10. Rollout Plan (staged, per research recommendation)

1. **Weeks 0–4:** Build the reproducible attack corpus (confused-deputy exploits against AutoGen/CrewAI/LangGraph) and a working Delegation Token + verification SDK that stops them. This is the demo that sells the first design partner.
2. **Weeks 4–12:** Land 2–3 design partners; prioritize one in a regulated vertical where audit trail = purchase driver, not nice-to-have.
3. **Months 3–6:** Decide distribution model — SDK/middleware (embed in existing agent code) vs. gateway (centralized enforcement point) — based on design-partner integration feedback.
4. **Months 6–12:** Evaluate cross-org/federated trust (deferred scope) based on design-partner demand; reassess standards landscape (AIMS/WIMSE progress) before committing further roadmap.