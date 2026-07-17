"""Append-only, tamper-evident, queryable audit log (PRD 6.1.e).

This is the artifact that answers "what did this agent do, on whose
authority, was it in scope" -- the PRD's stated compliance requirement
(EU AI Act / NIST AI RMF / ISO 42001 / SOC 2, PRD 7 "Success Metrics").

Design points:

- **Tamper-evident via hash chain.** Each ``AuditRecord`` stores
  ``prev_hash`` (the previous record's ``record_hash``, or a fixed
  genesis value for the first record) and its own
  ``record_hash = SHA256(prev_hash || canonical(record))``. Any
  retroactive edit to a record's content, or reordering/deleting
  records, changes a hash somewhere in the chain, which
  ``verify_integrity()`` detects by recomputing the whole chain from
  scratch. This does NOT require a signature or external anchor -- it
  only proves internal consistency (an attacker who can rewrite the
  entire file from scratch can still fabricate a self-consistent chain).
  That is the same limitation every hash-chain audit log has; pair with
  write-once storage / periodic external anchoring for stronger
  guarantees if that matters for a given deployment.
- **Canonicalization** uses plain JSON with sorted keys and compact
  separators (``json.dumps(obj, sort_keys=True, separators=(",", ":"))``),
  not the CBOR codec used for the cryptographic DT wire format --
  audit records are an operational log of already-decided outcomes, not
  part of the signed chain, and JSON is what the JSONL backing store and
  ``query()`` filters want to work with directly.
- **Reusable by both the SDK sidecar and a (future) gateway.** Nothing
  here is sidecar-specific: ``AuditLog`` is a plain class over a JSONL
  file or an in-memory list, ``summarize_chain``/``summarize_request``
  are pure functions any caller can use to build a record's ``chain``/
  ``request_summary`` fields, and ``warden.sdk.verify()`` only takes an
  optional ``audit_log`` -- a gateway can construct its own ``AuditLog``
  (backed by a shared file/store) and pass it the same way.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional, Union

GENESIS_HASH = b"\x00" * 32


class EventKind(Enum):
    VERIFICATION = "verification"
    ISSUANCE = "issuance"


class AuditIntegrityError(Exception):
    """Raised by ``AuditLog.verify_integrity(raise_on_failure=True)``,
    identifying the first record whose stored hash-chain linkage doesn't
    match what's recomputed from its content."""


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode(
        "utf-8"
    )


def _summarize_caveat(c) -> str:
    """A short, human-readable, JSON-safe summary of one caveat -- e.g.
    ``"action:{read,write}"`` or ``"max_depth:4"``. Uses ``type(c).__name__``
    rather than importing warden.caveats's concrete classes here, so this
    module has no dependency on caveats internals beyond duck-typing."""
    name = type(c).__name__
    if name == "ActionCaveat":
        return f"action:{{{','.join(sorted(c.actions))}}}"
    if name == "ResourceCaveat":
        return f"resource:{list(c.patterns)}"
    if name == "TenantCaveat":
        return f"tenant:{c.tenant!r}"
    if name == "MonetaryCaveat":
        return f"monetary:{c.currency}<={c.amount_minor}"
    if name == "QuantityCaveat":
        return f"quantity:{c.key}<={c.count}"
    if name == "MaxDepthCaveat":
        return f"max_depth:{c.max_depth}"
    if name == "GenericCaveat":
        return f"generic:{c.key}={list(c.values)}"
    return repr(c)


def summarize_chain(blocks) -> list:
    """Build a compact, JSON-safe summary of a chain-verified list of
    ``warden.blocks.Block`` for embedding in an ``AuditRecord``. Never
    stores raw signatures or full CBOR bytes -- only enough to answer
    "who delegated to whom, under what constraints" after the fact.
    """
    summary = []
    for b in blocks:
        iss = getattr(b, "iss", b"")
        if isinstance(iss, bytes):
            try:
                iss_str = iss.decode("utf-8")
            except UnicodeDecodeError:
                iss_str = iss.hex()
        else:
            iss_str = str(iss)
        aud = getattr(b, "aud", b"")
        aud_hex = aud.hex() if isinstance(aud, bytes) else str(aud)
        summary.append(
            {
                "iss": iss_str,
                "aud_hex": aud_hex,
                "caveats_summary": [_summarize_caveat(c) for c in getattr(b, "cav", ())],
            }
        )
    return summary


def summarize_request(request: dict) -> dict:
    """A JSON-safe copy of a ``request`` dict (as passed to
    ``warden.sdk.verify`` / built by ``require_delegation``) -- converts
    any ``bytes`` values to hex and falls back to ``str()`` for anything
    else that isn't natively JSON-serializable, so a stray non-primitive
    value can never break audit emission."""
    summarized: dict = {}
    for key, value in (request or {}).items():
        if isinstance(value, (bytes, bytearray)):
            summarized[key] = bytes(value).hex()
        elif isinstance(value, (str, int, float, bool)) or value is None:
            summarized[key] = value
        elif isinstance(value, dict):
            summarized[key] = summarize_request(value)
        elif isinstance(value, (list, tuple, set, frozenset)):
            summarized[key] = [
                v.hex() if isinstance(v, (bytes, bytearray)) else v if isinstance(v, (str, int, float, bool)) or v is None else str(v)
                for v in value
            ]
        else:
            summarized[key] = str(value)
    return summarized


@dataclass(frozen=True)
class AuditRecord:
    event_kind: str  # EventKind.value
    decision: str  # e.g. "ALLOW" / "DENY" / "ALLOW_WITH_FLAG" / "ISSUED" / "REJECTED"
    timestamp: int  # epoch seconds
    action: Optional[str]
    request_summary: dict
    chain: list  # list[dict] -- see summarize_chain
    reason: str
    presenter_key_hex: Optional[str]
    extra: dict = field(default_factory=dict)  # e.g. oauth_binding, kid, issuer metadata

    # Hash-chain linkage, filled in by AuditLog.append(). Not part of
    # "this record's own content" for hashing purposes (see
    # core_fields()) -- they're metadata ABOUT this record's position in
    # the chain, computed FROM the core fields, not part of them.
    prev_hash_hex: str = ""
    record_hash_hex: str = ""

    def core_fields(self) -> dict:
        return {
            "event_kind": self.event_kind,
            "decision": self.decision,
            "timestamp": self.timestamp,
            "action": self.action,
            "request_summary": self.request_summary,
            "chain": self.chain,
            "reason": self.reason,
            "presenter_key_hex": self.presenter_key_hex,
            "extra": self.extra,
        }

    def to_dict(self) -> dict:
        d = self.core_fields()
        d["prev_hash"] = self.prev_hash_hex
        d["record_hash"] = self.record_hash_hex
        return d

    @staticmethod
    def from_dict(d: dict) -> "AuditRecord":
        return AuditRecord(
            event_kind=d["event_kind"],
            decision=d["decision"],
            timestamp=d["timestamp"],
            action=d.get("action"),
            request_summary=d.get("request_summary") or {},
            chain=d.get("chain") or [],
            reason=d.get("reason", ""),
            presenter_key_hex=d.get("presenter_key_hex"),
            extra=d.get("extra") or {},
            prev_hash_hex=d.get("prev_hash", ""),
            record_hash_hex=d.get("record_hash", ""),
        )


class AuditLog:
    """Append-only audit log with hash-chain tamper evidence.

    Backing store defaults to a JSONL file (one JSON object per line) if
    ``path`` is given; if ``path`` already exists, existing records are
    loaded so the hash chain continues correctly across process
    restarts. If ``path`` is ``None``, the log is purely in-memory
    (handy for tests / ephemeral gateway instances that forward records
    elsewhere).
    """

    def __init__(self, path: Optional[Union[str, Path]] = None):
        self._path = Path(path) if path is not None else None
        self._records: list = []
        if self._path is not None and self._path.exists():
            self._load_existing()

    def _load_existing(self) -> None:
        with open(self._path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                self._records.append(AuditRecord.from_dict(json.loads(line)))

    @property
    def records(self) -> list:
        return list(self._records)

    def __len__(self) -> int:
        return len(self._records)

    def _last_hash(self) -> bytes:
        if not self._records:
            return GENESIS_HASH
        return bytes.fromhex(self._records[-1].record_hash_hex)

    def append(
        self,
        event_kind: Union[EventKind, str],
        decision: str,
        action: Optional[str] = None,
        request_summary: Optional[dict] = None,
        chain: Optional[list] = None,
        reason: str = "",
        presenter_key_hex: Optional[str] = None,
        extra: Optional[dict] = None,
        timestamp: Optional[int] = None,
    ) -> AuditRecord:
        kind_value = event_kind.value if isinstance(event_kind, EventKind) else str(event_kind)
        prev_hash = self._last_hash()
        core = {
            "event_kind": kind_value,
            "decision": decision,
            "timestamp": timestamp if timestamp is not None else int(time.time()),
            "action": action,
            "request_summary": request_summary or {},
            "chain": chain or [],
            "reason": reason,
            "presenter_key_hex": presenter_key_hex,
            "extra": extra or {},
        }
        record_hash = hashlib.sha256(prev_hash + _canonical_bytes(core)).digest()
        record = AuditRecord(**core, prev_hash_hex=prev_hash.hex(), record_hash_hex=record_hash.hex())
        self._records.append(record)
        if self._path is not None:
            with open(self._path, "a") as f:
                f.write(json.dumps(record.to_dict(), sort_keys=True))
                f.write("\n")
        return record

    def verify_integrity(self, raise_on_failure: bool = False) -> bool:
        """Recompute the entire hash chain from scratch and compare
        against what's stored. Returns True iff every record's
        ``prev_hash``/``record_hash`` matches what its content and
        position imply -- i.e. nothing was edited, reordered, inserted,
        or deleted after the fact.
        """
        prev_hash = GENESIS_HASH
        for i, record in enumerate(self._records):
            if record.prev_hash_hex != prev_hash.hex():
                if raise_on_failure:
                    raise AuditIntegrityError(
                        f"record {i}: prev_hash {record.prev_hash_hex!r} does not match "
                        f"expected {prev_hash.hex()!r} (chain broken, reordered, or a record was deleted)"
                    )
                return False
            expected_hash = hashlib.sha256(prev_hash + _canonical_bytes(record.core_fields())).digest()
            if expected_hash.hex() != record.record_hash_hex:
                if raise_on_failure:
                    raise AuditIntegrityError(f"record {i}: record_hash mismatch -- content was tampered with")
                return False
            prev_hash = expected_hash
        return True

    def query(
        self,
        decision: Optional[str] = None,
        action: Optional[str] = None,
        since: Optional[int] = None,
        until: Optional[int] = None,
        issuer: Optional[str] = None,
        event_kind: Optional[Union[EventKind, str]] = None,
    ) -> list:
        kind_value = None
        if event_kind is not None:
            kind_value = event_kind.value if isinstance(event_kind, EventKind) else str(event_kind)

        results = []
        for r in self._records:
            if decision is not None and r.decision != decision:
                continue
            if action is not None and r.action != action:
                continue
            if since is not None and r.timestamp < since:
                continue
            if until is not None and r.timestamp > until:
                continue
            if kind_value is not None and r.event_kind != kind_value:
                continue
            if issuer is not None:
                issuers = {hop.get("iss") for hop in r.chain}
                if issuer not in issuers:
                    continue
            results.append(r)
        return results
