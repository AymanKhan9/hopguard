"""Typed exception hierarchy for the Warden DT core.

Everything the verifier raises is a subclass of ``VerificationError`` so a
caller can do a single ``except VerificationError`` to fail closed, while
still being able to distinguish *why* verification failed (structural
malformation, chain-integrity break, or default-deny) when it matters for
logging/audit.
"""


class WardenError(Exception):
    """Base class for all Warden DT errors."""


# ---------------------------------------------------------------------------
# Structural / wire-format errors
# ---------------------------------------------------------------------------


class MalformedTokenError(WardenError):
    """Token/block/caveat bytes do not match the expected wire format."""


class MalformedBlockError(MalformedTokenError):
    """A Block or SignedBlock is missing required fields or has the wrong
    shape/types (e.g. sig is not 64 bytes, aud is not a 32-byte key)."""


class MalformedCaveatError(MalformedTokenError):
    """A caveat is not a recognized tagged union member."""


# ---------------------------------------------------------------------------
# Verification errors (all fail-closed: caller MUST treat as reject)
# ---------------------------------------------------------------------------


class VerificationError(WardenError):
    """Base class for all verification failures. Fail-closed: any subclass
    of this being raised means the token/chain/request MUST be rejected."""


class ChainIntegrityError(VerificationError):
    """The Ed25519 signature chain failed to verify against root_pk: bad
    signature, unknown/downgraded algorithm, broken aud-linkage (reorder,
    splice), or other structural chain violation."""


class DefaultDenyError(VerificationError):
    """The authority block (block 0) is missing a required floor caveat
    (action allowlist and/or max_depth). Per spec 1.4 this MUST fail
    verification -- an authority block with no action caveat opens
    nothing."""


class CaveatConflictError(VerificationError):
    """Reserved for meet-computation conflicts that a caller has chosen to
    surface as a hard failure rather than a Decision.DENY (e.g. a strict
    mode that raises instead of returning a decision)."""


# ---------------------------------------------------------------------------
# PoP / request-binding errors (spec 1.5)
# ---------------------------------------------------------------------------


class PoPError(VerificationError):
    """Base class for all proof-of-possession / request-binding failures."""


class PresenterMismatchError(PoPError):
    """The presenter's claimed public key does not equal blocks[-1].aud --
    proves the presenter is not the legitimate last-hop agent (and, since
    only the true last-hop holder can produce this match, also defeats
    truncation)."""


class PoPSignatureError(PoPError):
    """The binding signature failed to verify against blocks[-1].aud over
    the reconstructed (nonce, ts, req_digest) message. This is also what
    catches a mismatched request: a different request produces a
    different req_digest, so the signature no longer matches."""


class StalenessError(PoPError):
    """The binding timestamp falls outside the freshness window."""


class ReplayError(PoPError):
    """The (nonce) has already been seen by the nonce cache within its
    validity window -- verbatim replay of a captured (token + binding +
    request) tuple."""


# ---------------------------------------------------------------------------
# Trust manifest errors (spec 1.8)
# ---------------------------------------------------------------------------


class ManifestError(VerificationError):
    """Base class for all trust-manifest verification failures."""


class ManifestSignatureError(ManifestError):
    """The manifest's signature failed to verify against the
    root-of-roots public key."""


class ManifestRollbackError(ManifestError):
    """The manifest's epoch is older than the last epoch this verifier
    has already seen -- rejected as a rollback/downgrade attempt."""


class ManifestStaleError(ManifestError):
    """The manifest is older than its own declared max_age relative to
    ``now`` -- cached trust root has gone stale and must be refreshed
    before it can be relied on."""


class UnknownRootKeyError(ManifestError):
    """The referenced root key id (kid) is not present in the manifest,
    or is present but ``now`` falls outside its [not_before, not_after]
    validity window."""


# ---------------------------------------------------------------------------
# SDK-boundary error (spec Part 3 "Shared SDK surface")
# ---------------------------------------------------------------------------


class DelegationDenied(WardenError):
    """Raised by ``warden.sdk.require_delegation``-wrapped tool calls when
    ``verify()`` returns ``Decision.DENY`` (or the envelope/manifest
    context required to even call ``verify()`` is missing). Deliberately
    NOT a ``VerificationError`` subclass: ``verify()`` itself never raises
    past its boundary (it always returns a ``VerifyResult`` fail-closed to
    DENY); this exception exists only at the decorator/call-site boundary
    so a denied tool call surfaces as a normal Python exception to
    whatever invoked the wrapped function.

    Carries the ``VerifyResult`` (``.result``) so callers/tests can
    inspect the decision, reason, and (if the chain got far enough to be
    parsed) the chain itself.
    """

    def __init__(self, result):
        self.result = result
        super().__init__(getattr(result, "reason", str(result)))
