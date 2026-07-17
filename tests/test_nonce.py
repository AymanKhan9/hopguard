"""Nonce replay-cache tests (spec 1.5)."""

from warden.nonce import InMemoryNonceCache


class _MutableClock:
    def __init__(self, t: float):
        self.t = t

    def __call__(self) -> float:
        return self.t


def test_unseen_then_seen():
    clock = _MutableClock(1_000.0)
    cache = InMemoryNonceCache(clock=clock)
    nonce = b"\x01" * 16
    assert cache.check_and_add(nonce, expiry=1_060) is True
    assert cache.check_and_add(nonce, expiry=1_060) is False


def test_distinct_nonces_are_independent():
    clock = _MutableClock(1_000.0)
    cache = InMemoryNonceCache(clock=clock)
    assert cache.check_and_add(b"\x01" * 16, expiry=1_060) is True
    assert cache.check_and_add(b"\x02" * 16, expiry=1_060) is True
    assert cache.check_and_add(b"\x01" * 16, expiry=1_060) is False
    assert cache.check_and_add(b"\x02" * 16, expiry=1_060) is False


def test_expiry_eviction_allows_reuse_after_expiry():
    clock = _MutableClock(1_000.0)
    cache = InMemoryNonceCache(clock=clock)
    nonce = b"\x03" * 16
    assert cache.check_and_add(nonce, expiry=1_010) is True
    assert cache.check_and_add(nonce, expiry=1_010) is False  # still within window

    clock.t = 1_020.0  # advance past expiry
    # Lazily evicted on next call -- nonce is treated as unseen again.
    assert cache.check_and_add(nonce, expiry=1_080) is True
    assert cache.check_and_add(nonce, expiry=1_080) is False


def test_len_reflects_live_entries_after_eviction():
    clock = _MutableClock(1_000.0)
    cache = InMemoryNonceCache(clock=clock)
    cache.check_and_add(b"\x01" * 16, expiry=1_010)
    cache.check_and_add(b"\x02" * 16, expiry=1_500)
    assert len(cache) == 2

    clock.t = 1_020.0
    # Trigger eviction sweep via any call.
    cache.check_and_add(b"\x03" * 16, expiry=1_600)
    assert len(cache) == 2  # nonce 1 evicted, nonces 2 and 3 remain
