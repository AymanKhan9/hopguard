<!--
  Thanks for contributing to hopguard! Please read CONTRIBUTING.md first.
  Do NOT use a PR to disclose a security vulnerability — see SECURITY.md.
-->

### What this changes

A short description of the change and why.

Fixes #<!-- issue number, if any -->

### Type of change

- [ ] Bug fix
- [ ] New feature / capability
- [ ] Docs / examples
- [ ] Tests / tooling
- [ ] Refactor (no behavior change)

### Checklist

- [ ] `pytest -q` passes (core tests, plus any tier my change touches).
- [ ] New or changed behavior has a test. New product code with a runtime surface is exercised, not just imported.
- [ ] I matched the surrounding code style (type hints, `from __future__ import annotations`, docstrings that explain the *why*).
- [ ] No secrets, real API keys, or private keys added anywhere (including tests/fixtures).

### Security-critical review (required if this PR touches `chain.py`, `caveats.py`, `pop.py`, `codec.py`, or `manifest.py`)

- [ ] This PR does **not** touch those files. <!-- if checked, skip the rest -->

Otherwise:

- [ ] I explain below **why the change is still correct**, not just that tests pass (a green suite only proves sign/verify agree with each other).
- [ ] Attenuation still only ever narrows — covered by a Hypothesis property test in `tests/test_meet_properties.py`.
- [ ] Adversarial cases are covered (forge / reorder / splice / truncate / downgrade, as applicable).
- [ ] Domain-separation tags are preserved (block / PoP / manifest contexts stay non-substitutable).
- [ ] If I regenerated the CBOR conformance vectors (`tests/vectors/`), I call that out explicitly here and explain why.

**Why this is correct (for security-critical changes):**

<!-- required if the box above wasn't checked -->
