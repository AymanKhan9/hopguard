# Security Policy

hopguard (`import warden`) is security infrastructure — it exists to prove that an
agent action is the end of a valid, in-scope, unbroken chain of authorization.
A defect in the token format, the signature chain, the caveat evaluator, or the
proof-of-possession is therefore a **vulnerability**, not a bug. We take reports
seriously and appreciate them.

> **Status:** hopguard is **0.x and has NOT had an independent cryptographic or
> security audit.** Do not use it to gate high-consequence actions in production
> without your own review. Responsibly reported findings at this stage are
> especially valuable.

## Supported versions

While the project is pre-1.0, only the **latest release** (and `main`) receives
security fixes. There is no back-porting to earlier 0.x versions yet.

| Version | Supported |
|---------|-----------|
| latest `0.x` / `main` | ✅ |
| older `0.x` | ❌ |

## Reporting a vulnerability

**Please do NOT open a public issue, pull request, or discussion for a
vulnerability.** Public disclosure before a fix puts every user at risk.

Report privately through **either** channel:

1. **GitHub Private Vulnerability Reporting (preferred).** On the repository, go
   to the **Security** tab → **Report a vulnerability**. This opens a private
   advisory visible only to you and the maintainers.
   *(Maintainers: enable this once under Settings → Code security → Private
   vulnerability reporting.)*
2. **Email the maintainer** as a fallback: **aymankhan.ak6@gmail.com**
   *(Maintainer note: consider replacing this with a dedicated security address —
   e.g. `security@yourdomain` — before wide release, to keep a personal inbox out
   of a public file.)*

If neither is available to you, open a **non-detailed** issue titled
`security contact request` (no vulnerability details) and wait for a private
channel before sharing specifics.

### What to include

- A clear description of the issue and its impact (what an attacker gains).
- A minimal, self-contained reproduction — ideally a short script or a failing
  test against the current `main`.
- Affected version / commit, and any relevant configuration.

### What to expect

- **Acknowledgement:** best-effort within a few days (this is a small,
  early-stage project — please be patient).
- **Coordinated disclosure:** we'll work with you on a fix and a disclosure
  timeline. Please give us a reasonable window to release a fix before any
  public disclosure. We're glad to credit you in the advisory unless you'd
  prefer to remain anonymous.

## In scope (examples of what we consider a vulnerability)

- Forging a valid token/chain without the root or an agent's secret key.
- Splicing, reordering, or truncating a chain in a way that verifies.
- **Widening scope** at a re-delegation hop, or otherwise defeating the meet /
  attenuation guarantee.
- Bypassing **fail-closed default-deny** (getting a gated action allowed with no
  effective constraint).
- **Replay / proof-of-possession bypass** — reusing a captured presentation for a
  different request, or as a different agent.
- **Domain-separation confusion** — getting a signature accepted across the
  block / PoP / manifest contexts.
- **Trust-manifest rollback / staleness** bypass, or accepting a revoked key or a
  pre-`min_iat` token after refresh.
- Deterministic-CBOR canonicalization ambiguities that break signature integrity.

## Out of scope / known limitations (by design)

These are documented, not defects — see the README's *Validation & limits*:

- **In-scope misuse** by a compromised-but-legitimately-tokened agent (hopguard
  bounds the blast radius via least privilege + short TTL; it cannot stop an
  action that is genuinely within the granted scope).
- **Agent key theft** — mitigated operationally (HSM/TEE, short TTL, CRL), not
  structurally.
- **A tool's own ambient credentials** over-acting when enforcement is not placed
  at the effect boundary.
- **Semantic prompt-injection detection** — out of scope; hopguard solves the
  structural provenance problem, not content classification.
- Issues in the optional demo/attack-corpus dependencies (AutoGen / CrewAI /
  LangGraph / MCP / A2A SDKs) themselves — report those upstream.

## Safe harbor

We will not pursue or support legal action against anyone who reports a
vulnerability in good faith through the channels above, who avoids privacy
violations and service disruption, and who gives us a reasonable time to respond
before public disclosure.
