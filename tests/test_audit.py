"""Audit log tests (PRD 6.1.e).

Append + hash-chain integrity holds; a tampered record is detected by
verify_integrity(); query filters work; JSONL round-trips.
"""

import dataclasses
import json

from warden.audit import AuditLog, EventKind, summarize_chain, summarize_request


def test_append_and_hash_chain_integrity_holds():
    log = AuditLog()
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="read", reason="ok", timestamp=1000)
    log.append(EventKind.VERIFICATION, decision="DENY", action="delete", reason="not allowed", timestamp=1001)
    log.append(EventKind.ISSUANCE, decision="ISSUED", action=None, reason="minted", timestamp=1002)

    assert len(log) == 3
    assert log.verify_integrity() is True


def test_first_record_prev_hash_is_genesis():
    log = AuditLog()
    r0 = log.append(EventKind.VERIFICATION, decision="ALLOW", action="read", reason="ok")
    assert r0.prev_hash_hex == ("00" * 32)


def test_each_record_prev_hash_links_to_previous_record_hash():
    log = AuditLog()
    r0 = log.append(EventKind.VERIFICATION, decision="ALLOW", action="a", reason="r0")
    r1 = log.append(EventKind.VERIFICATION, decision="ALLOW", action="b", reason="r1")
    assert r1.prev_hash_hex == r0.record_hash_hex


def test_empty_log_verify_integrity_true():
    log = AuditLog()
    assert log.verify_integrity() is True


def test_tampered_record_content_detected():
    log = AuditLog()
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="read", reason="ok", timestamp=1000)
    log.append(EventKind.VERIFICATION, decision="DENY", action="delete", reason="not allowed", timestamp=1001)
    assert log.verify_integrity() is True

    # Tamper with the first record's reason (a retroactive edit).
    tampered = dataclasses.replace(log._records[0], reason="ok (secretly changed)")
    log._records[0] = tampered

    assert log.verify_integrity() is False


def test_tampered_record_detected_raises_with_index():
    from warden.audit import AuditIntegrityError

    log = AuditLog()
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="a", reason="r0")
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="b", reason="r1")
    log._records[1] = dataclasses.replace(log._records[1], decision="DENY")

    try:
        log.verify_integrity(raise_on_failure=True)
        assert False, "expected AuditIntegrityError"
    except AuditIntegrityError as exc:
        assert "record 1" in str(exc)


def test_reordered_records_detected():
    log = AuditLog()
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="a", reason="r0")
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="b", reason="r1")
    assert log.verify_integrity() is True

    log._records[0], log._records[1] = log._records[1], log._records[0]
    assert log.verify_integrity() is False


def test_deleted_record_detected():
    log = AuditLog()
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="a", reason="r0")
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="b", reason="r1")
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="c", reason="r2")
    assert log.verify_integrity() is True

    del log._records[1]
    assert log.verify_integrity() is False


def test_query_filters_by_decision_action_time_and_issuer():
    log = AuditLog()
    log.append(
        EventKind.VERIFICATION,
        decision="ALLOW",
        action="read",
        reason="ok",
        chain=[{"iss": "root", "aud_hex": "aa", "caveats_summary": []}],
        timestamp=100,
    )
    log.append(
        EventKind.VERIFICATION,
        decision="DENY",
        action="delete",
        reason="not in scope",
        chain=[{"iss": "root", "aud_hex": "bb", "caveats_summary": []}],
        timestamp=200,
    )
    log.append(
        EventKind.VERIFICATION,
        decision="ALLOW",
        action="delete",
        reason="ok",
        chain=[{"iss": "other-root", "aud_hex": "cc", "caveats_summary": []}],
        timestamp=300,
    )

    assert len(log.query(decision="ALLOW")) == 2
    assert len(log.query(action="delete")) == 2
    assert len(log.query(decision="DENY", action="delete")) == 1
    assert len(log.query(since=150)) == 2
    assert len(log.query(until=200)) == 2
    assert len(log.query(since=150, until=250)) == 1
    assert len(log.query(issuer="root")) == 2
    assert len(log.query(issuer="other-root")) == 1
    assert len(log.query(event_kind=EventKind.VERIFICATION)) == 3
    assert len(log.query(event_kind=EventKind.ISSUANCE)) == 0


def test_jsonl_roundtrip(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path=path)
    log.append(EventKind.VERIFICATION, decision="ALLOW", action="read", reason="ok", timestamp=1)
    log.append(EventKind.VERIFICATION, decision="DENY", action="write", reason="denied", timestamp=2)

    # File has one JSON object per line.
    lines = path.read_text().strip().split("\n")
    assert len(lines) == 2
    for line in lines:
        obj = json.loads(line)
        assert "record_hash" in obj and "prev_hash" in obj

    # Reloading from the same path continues the same hash chain.
    reloaded = AuditLog(path=path)
    assert len(reloaded) == 2
    assert reloaded.verify_integrity() is True
    assert [r.reason for r in reloaded.records] == ["ok", "denied"]

    # Appending more after reload continues the chain correctly.
    reloaded.append(EventKind.VERIFICATION, decision="ALLOW", action="read", reason="ok-again", timestamp=3)
    assert reloaded.verify_integrity() is True

    reloaded_again = AuditLog(path=path)
    assert len(reloaded_again) == 3
    assert reloaded_again.verify_integrity() is True


def test_summarize_request_converts_bytes_to_hex_and_is_json_safe():
    request = {"action": "refund", "presenter": b"\x01\x02", "nested": {"k": b"\xff"}, "amount_minor": 50}
    summary = summarize_request(request)
    json.dumps(summary)  # must not raise
    assert summary["presenter"] == "0102"
    assert summary["nested"]["k"] == "ff"
    assert summary["amount_minor"] == 50


def test_summarize_chain_produces_json_safe_compact_hops():
    from warden.blocks import Block
    from warden.caveats import ActionCaveat, MaxDepthCaveat

    block = Block(
        v=1,
        iss=b"root",
        aud=b"\xaa" * 32,
        cav=(ActionCaveat(frozenset({"read"})), MaxDepthCaveat(4)),
        nbf=0,
        exp=100,
        nonce=b"\x00" * 16,
        kid=1,
    )
    summary = summarize_chain([block])
    json.dumps(summary)  # must not raise
    assert summary[0]["iss"] == "root"
    assert summary[0]["aud_hex"] == "aa" * 32
    assert any("action" in s for s in summary[0]["caveats_summary"])
    assert any("max_depth" in s for s in summary[0]["caveats_summary"])
