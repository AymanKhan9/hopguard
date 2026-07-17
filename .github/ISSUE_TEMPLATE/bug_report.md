---
name: Bug report
about: A defect that is NOT a security vulnerability
title: ""
labels: bug
assignees: ""
---

<!--
  ⚠ STOP: is this a SECURITY issue — token forgery, chain splice/truncate,
  scope-widening, fail-closed bypass, replay/PoP bypass, domain-separation
  confusion, manifest rollback? If so, do NOT file it here.
  Report privately: see SECURITY.md.
-->

### What happened

A clear description of the bug and its impact.

### Reproduction

A minimal, self-contained script or failing test against current `main`.
Please prefer real code over prose.

```python
# minimal repro
```

### Expected vs actual

- Expected:
- Actual:

### Environment

- hopguard version / commit:
- Python version:
- OS:
- Which extras installed (`test` / `integration` / `corpus`)?
- If transport-related: MCP or A2A, and the SDK version.

### Anything else

Logs, tracebacks, or context. (Never paste real API keys or private keys.)
