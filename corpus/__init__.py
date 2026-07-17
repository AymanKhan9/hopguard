"""Reproducible confused-deputy attack corpus (design spec Part 3).

Each exploit module (``autogen_exploit``, ``crewai_exploit``,
``langgraph_exploit``) exposes a single ``run(warded: bool) -> str``
function returning ``"EXPLOITED"`` (the privileged action executed) or
``"DENIED"`` (``warden.errors.DelegationDenied`` stopped it). See each
module's docstring for exactly which parts are real framework code and
which are a documented, faithful scripted stand-in for the LLM reasoning
step -- per the corpus's reproducibility mandate, the tool
execution/registration machinery is always real framework code; only the
"agent decides to follow the injected instruction" step (which in a real
deployment is an LLM call) is a deterministic script, so the corpus runs
offline, in CI, with no API keys, and is bit-for-bit reproducible.
"""
