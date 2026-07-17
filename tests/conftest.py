"""Pytest configuration (not to be confused with tests/helpers.py, which
holds plain importable test helpers).

Disables background telemetry in the optional corpus frameworks
(CrewAI's posthog analytics client, OpenTelemetry SDK) *before* those
packages get imported anywhere in the suite. Without this, their
background threads mutate the global ``random`` module's state
concurrently with test execution, which trips Hypothesis's "don't use
`random` inside strategies" non-reproducibility warning in
test_meet_properties.py even though none of our own strategies touch
`random` -- confirmed by the warning disappearing entirely when these
env vars are set, and by test_meet_properties.py never producing it when
run in isolation (i.e. before corpus/crewai gets imported in-process).
Purely cosmetic (it was a warning, not a failure) but worth silencing at
the source rather than leaving a confusing false lead in CI output.
"""

import os

os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")
