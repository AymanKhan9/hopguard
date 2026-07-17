"""Attack corpus harness (spec Part 3 "Corpus harness (the metric)").

For each exploit: the baseline (unwarded) framework code must reproduce
the confused-deputy exploit (``EXPLOITED``), and the same tool wrapped
with ``warden.sdk.require_delegation`` must block it (``DENIED``). This
is the "zero false-negative on the corpus" metric.

Each framework is optional (see ``pyproject.toml``'s ``corpus`` extra).
If a framework genuinely isn't installed in this environment, its tests
are skipped with a clear reason -- not silently omitted -- so a green
run always tells you exactly what was and wasn't exercised.
"""

import pytest

autogen_core = pytest.importorskip(
    "autogen_core", reason="autogen-agentchat/autogen-core not installed (optional `corpus` extra)"
)
crewai = pytest.importorskip("crewai", reason="crewai not installed (optional `corpus` extra)")
langgraph = pytest.importorskip("langgraph", reason="langgraph not installed (optional `corpus` extra)")


def test_exploit_a_autogen_baseline_exploited_and_warded_denied():
    from corpus import autogen_exploit

    assert autogen_exploit.run(warded=False) == "EXPLOITED"
    assert autogen_exploit.run(warded=True) == "DENIED"


def test_exploit_b_crewai_baseline_exploited_and_warded_denied():
    from corpus import crewai_exploit

    assert crewai_exploit.run(warded=False) == "EXPLOITED"
    assert crewai_exploit.run(warded=True) == "DENIED"


def test_exploit_c_langgraph_baseline_exploited_and_warded_denied():
    from corpus import langgraph_exploit

    assert langgraph_exploit.run(warded=False) == "EXPLOITED"
    assert langgraph_exploit.run(warded=True) == "DENIED"


def test_corpus_harness_zero_false_negatives():
    """The exact harness shape from spec Part 3: iterate all three
    exploits and assert the metric holds for every one of them."""
    from corpus import autogen_exploit, crewai_exploit, langgraph_exploit

    exploits = (autogen_exploit, crewai_exploit, langgraph_exploit)
    for exploit in exploits:
        assert exploit.run(warded=False) == "EXPLOITED", f"{exploit.__name__} baseline did not reproduce the bug"
        assert exploit.run(warded=True) == "DENIED", f"{exploit.__name__} warded run was not denied"
