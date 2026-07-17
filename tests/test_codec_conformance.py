"""Canonical-CBOR conformance vectors (spec 1.6).

These vectors are fixed structures with byte-exact expected output,
committed under tests/vectors/. If the pinned CBOR library (or its
canonical/deterministic mode) ever changes how it encodes any of these
shapes, this test fails loudly instead of silently invalidating every
signature computed over "canonical" bytes.
"""

import json
from pathlib import Path

from warden import codec

VECTORS_PATH = Path(__file__).parent / "vectors" / "cbor_vectors.json"


def _load_vectors():
    with open(VECTORS_PATH) as f:
        data = json.load(f)
    data.pop("_comment", None)
    return data


VECTORS = _load_vectors()


def test_vectors_file_is_nonempty():
    assert len(VECTORS) >= 5


def test_empty_list():
    assert codec.dumps([]).hex() == VECTORS["empty_list"]


def test_empty_map():
    assert codec.dumps({}).hex() == VECTORS["empty_map"]


def test_map_key_order_is_canonicalized():
    # Insertion order is deliberately NOT sorted; canonical mode must sort
    # by key regardless of insertion order.
    obj = {3: "c", 0: "a", 7: 1, 1: "b"}
    assert codec.dumps(obj).hex() == VECTORS["map_key_order"]


def _fixed_block_map():
    return {
        0: 1,
        1: b"root-authority",
        2: bytes(range(32)),
        3: [[0, ["read", "refund_payment"]], [5, 4]],
        4: 1_700_000_000,
        5: 1_700_003_600,
        6: bytes([0xAA] * 16),
        7: 1,
    }


def test_block_map_shape():
    assert codec.dumps(_fixed_block_map()).hex() == VECTORS["block_map"]


def test_token_shape():
    block_bytes = codec.dumps(_fixed_block_map())
    signed_block = [block_bytes, bytes([0xEE] * 64)]
    token = [1, [signed_block], b""]
    assert codec.dumps(token).hex() == VECTORS["token"]


def test_integer_shortest_form_encoding():
    ints = [0, 1, 23, 24, 255, 256, 65535, 65536, 4294967295, 4294967296, -1, -24, -25]
    assert codec.dumps(ints).hex() == VECTORS["ints"]


def test_all_seven_caveat_shapes():
    caveats = [
        [0, ["a", "b"]],
        [1, ["orders/*", "invoices/*"]],
        [2, "tenant-42"],
        [3, "USD", 5000],
        [4, "rows", 100],
        [5, 4],
        [6, "region", ["us", "eu"]],
    ]
    assert codec.dumps(caveats).hex() == VECTORS["caveats"]


def test_roundtrip_preserves_value_but_signature_code_never_relies_on_it():
    """decode(encode(x)) == x for these fixed vectors (sanity), but this is
    NOT the property signatures depend on -- signing/verification always
    operate on the literal bytes, see warden.blocks.SignedBlock."""
    for hex_str in VECTORS.values():
        raw = bytes.fromhex(hex_str)
        obj = codec.loads(raw)
        # Re-encoding a decoded object is only asserted here for these
        # specific canonical fixtures; general code must never assume this.
        assert codec.dumps(obj) == raw
