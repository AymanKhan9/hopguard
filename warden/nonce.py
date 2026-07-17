"""Nonce replay cache for PoP / request binding (spec 1.5).

Chain-integrity + PoP signature + freshness are all pure-offline,
stateless checks: they already block forged tokens, cross-request reuse,
and cross-agent presentation. The *only* thing a nonce cache adds is
blocking **verbatim replay of an identical (token + binding + request)
tuple within the freshness window** -- because a captured signature
replayed byte-for-byte passes every stateless check. That dedup
necessarily requires memory of previously-seen nonces, which is
per-instance state -- this is an explicit, documented trade-off, not an
oversight (spec 1.5).

**Accepted multi-replica gap:** a single in-memory ``InMemoryNonceCache``
gives fully-offline, gap-free replay protection for one gatekeeper
instance. Multiple sidecar replicas running independent in-memory caches
each have their own nonce set, so an attacker can replay the same
(token + binding + request) tuple once **per replica** within the
freshness window. v1 accepts this bounded gap and documents it, mitigated
by (a) keeping the freshness window short, and (b) this module's
``NonceCache`` protocol being deliberately swappable: a shared store
(e.g. Redis) can be dropped in behind the same interface for a "strict
replay" mode where even one-per-replica is unacceptable. Verification of
*authorization* stays offline either way; only *verbatim-replay dedup*
optionally consults shared state in strict mode.
"""

from __future__ import annotations

import time
from typing import Protocol, runtime_checkable


@runtime_checkable
class NonceCache(Protocol):
    def check_and_add(self, nonce: bytes, expiry: int) -> bool:
        """Record ``nonce`` as seen, valid until epoch-seconds ``expiry``.

        Returns True if the nonce was previously unseen (and is now
        recorded), False if it has already been seen (i.e. this call
        represents a replay and MUST be rejected by the caller).
        """
        ...


class InMemoryNonceCache:
    """Default, fully-offline nonce cache: a dict of nonce -> expiry with
    lazy TTL eviction (expired entries are dropped opportunistically on
    the next call rather than via a background sweep).

    Not safe to share across multiple gatekeeper processes/replicas --
    see module docstring for the accepted gap and the strict-mode escape
    hatch (swap in a shared-store implementation of the same protocol).
    """

    def __init__(self, clock=time.time):
        self._seen: dict[bytes, float] = {}
        self._clock = clock

    def _evict_expired(self, now: float) -> None:
        expired = [n for n, exp in self._seen.items() if exp <= now]
        for n in expired:
            del self._seen[n]

    def check_and_add(self, nonce: bytes, expiry: int) -> bool:
        now = self._clock()
        self._evict_expired(now)
        if nonce in self._seen:
            return False
        self._seen[nonce] = expiry
        return True

    def __len__(self) -> int:
        return len(self._seen)
