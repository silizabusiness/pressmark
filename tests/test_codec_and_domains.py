"""Tests for Pressmark v2 declarative codec, baselines, and 3-domain out-of-sample generalization."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from pressmark.baselines import run_baselines
from pressmark.codec import (
    CodecError,
    aggtrades_structural_spec,
    canonical_codec_id,
    canonical_json_bytes,
    canonical_spec_bytes,
    decode_bytes,
    encode_bytes,
    klines_structural_spec,
    weather_telemetry_spec,
)

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
HEADER_BYTES = 64


@pytest.mark.parametrize(
    "filename,split_idx,spec_fn,min_expected_savings_pct",
    [
        ("btc_klines_1m.json", 3000, lambda: klines_structural_spec("brotli", 11), 20.0),
        ("eth_klines_1m.json", 3000, lambda: klines_structural_spec("brotli", 11), 20.0),
        ("btc_aggtrades.json", 3000, lambda: aggtrades_structural_spec("brotli", 11), 20.0),
        ("weather_telemetry.json", 3312, lambda: weather_telemetry_spec("brotli", 11), 15.0),
    ],
)
def test_multidomain_out_of_sample_lossless_savings(
    filename: str, split_idx: int, spec_fn, min_expected_savings_pct: float
) -> None:
    rows = json.loads((DATA_DIR / filename).read_text(encoding="utf-8"))
    holdout_rows = rows[split_idx:]
    assert len(holdout_rows) >= 1000
    holdout_bytes = canonical_json_bytes(holdout_rows)

    baselines = run_baselines(holdout_bytes)
    spec = spec_fn()
    payload = encode_bytes(holdout_bytes, spec)
    rebuilt = decode_bytes(payload, spec)

    assert rebuilt == holdout_bytes
    assert hashlib.sha256(rebuilt).hexdigest() == baselines.raw_sha256

    total_wire = len(payload) + len(canonical_spec_bytes(spec)) + HEADER_BYTES
    net_savings_pct = (baselines.best_bytes - total_wire) / baselines.best_bytes * 100.0
    assert total_wire < baselines.best_bytes
    assert net_savings_pct >= min_expected_savings_pct


def test_canonicalization_neutralizes_cosmetic_sybil_mutations() -> None:
    orig = klines_structural_spec("brotli", 11)
    mutated = copy.deepcopy(orig)
    mutated["name"] = "brand-new-sybil-name"
    mutated["author"] = "sybil-actor"
    mutated["notes"] = "reordered transforms and extra metadata"
    mutated["transforms"] = list(reversed(mutated["transforms"]))

    assert canonical_codec_id(orig) == canonical_codec_id(mutated)
    assert canonical_spec_bytes(orig) == canonical_spec_bytes(mutated)


def test_invalid_spec_and_missing_column_rejected() -> None:
    bad = {
        "record_format": "array",
        "num_cols": 3,
        "backend": "brotli",
        "transforms": [
            {"col": 0, "op": "int_delta"},
            {"col": 1, "op": "int_delta"},
            # missing col 2
        ],
    }
    with pytest.raises(CodecError):
        canonical_spec_bytes(bad)

    bad_op = {
        "record_format": "array",
        "num_cols": 1,
        "backend": "brotli",
        "transforms": [{"col": 0, "op": "eval_python"}],
    }
    with pytest.raises(CodecError):
        canonical_spec_bytes(bad_op)
