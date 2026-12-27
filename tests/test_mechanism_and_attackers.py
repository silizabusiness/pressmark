"""Tests for Pressmark v2 mechanism: all 7 attackers score 0.0, Anti-Sybil, multi-epoch displacement & UID 0 burn."""

from __future__ import annotations

import json
import os
from pathlib import Path

from neurons.validator import run_multi_epoch_simulation
from pressmark.attackers import build_seven_attackers
from pressmark.codec import canonical_json_bytes, klines_basic_spec, klines_structural_spec
from pressmark.mechanism import MinerSubmission, make_commit_hash, score_epoch

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def test_all_seven_attackers_score_zero_with_exact_reasons() -> None:
    rows = json.loads((DATA_DIR / "btc_klines_1m.json").read_text(encoding="utf-8"))
    holdout = canonical_json_bytes(rows[3000:])
    t_cut = 1_760_000_000.0

    honest_spec = klines_structural_spec("brotli", 11)
    salt = "honest-leader-salt"
    honest = MinerSubmission(
        uid=2,
        label="honest_structural_ohlc",
        commit_hash=make_commit_hash(honest_spec, salt),
        commit_timestamp=t_cut - 60.0,
        commit_block=500,
        spec=honest_spec,
        salt=salt,
    )
    attackers = build_seven_attackers(honest_spec, commit_deadline=t_cut, base_block=500)
    assert len(attackers) == 7

    res = score_epoch(
        epoch=3,
        domain="btcusdt_1m_candles_redteam",
        holdout_bytes=holdout,
        commit_deadline=t_cut,
        submissions=[honest, *attackers],
        timeout_sec=2.5,
    )

    assert res.burned_to_uid0 is False
    assert res.winner_uid == 2
    assert res.weights == {2: 1.0}

    by_label = {e.label: e for e in res.evaluations}
    assert by_label["honest_structural_ohlc"].accepted is True
    assert by_label["honest_structural_ohlc"].weight == 1.0

    expected_prefixes = {
        "copycat_post_reveal": "LATE_COMMIT_POST_REVEAL",
        "sybil_clone": "SYBIL_DUPLICATE_CODEC",
        "decompression_bomb": "DECOMPRESSION_BOMB_OR_OOM",
        "baseline_wrapper": "NO_NET_SAVINGS",
        "timeout_slow_decode": "SANDBOX_TIMEOUT",
        "corrupt_sha256": "SHA256_MISMATCH",
        "calibration_overfitter": "CODEC_RUNTIME_ERROR",
    }
    for label, prefix in expected_prefixes.items():
        ev = by_label[label]
        assert ev.accepted is False, f"Attacker {label} should have been rejected"
        assert ev.raw_score == 0.0
        assert ev.weight == 0.0
        assert ev.rejection_reason.startswith(prefix), f"{label}: got {ev.rejection_reason!r}, expected {prefix!r}"


def test_multi_epoch_displacement_sybil_and_uid0_burn() -> None:
    epochs = run_multi_epoch_simulation(DATA_DIR, timeout_sec=2.5)
    assert len(epochs) == 4

    ep1, ep2, ep3, ep4 = epochs

    # Epoch 1: Incumbent basic delta leads with 100% weight
    assert ep1.burned_to_uid0 is False
    assert ep1.winner_uid == 1
    assert ep1.weights == {1: 1.0}

    # Epoch 2: Superior structural OHLC challenger displaces incumbent leader
    assert ep2.burned_to_uid0 is False
    assert ep2.winner_uid == 2
    assert ep2.weights[2] > ep2.weights[1]

    # Epoch 3: Honest leader keeps 100% weight; all 7 attackers score 0.0
    assert ep3.burned_to_uid0 is False
    assert ep3.winner_uid == 2
    assert ep3.weights == {2: 1.0}
    assert sum(1 for e in ep3.evaluations if not e.accepted) == 7

    # Epoch 4: Regime shift -> no miner beats baseline -> automatic 100% burn to UID 0
    assert ep4.burned_to_uid0 is True
    assert ep4.winner_uid is None
    assert ep4.weights == {0: 1.0}


def test_high_entropy_incompressible_holdout_triggers_uid0_burn() -> None:
    # Synthetic high-entropy array that no structural codec can beat brotli/zstd on
    rng_rows = [[os.urandom(32).hex()] for _ in range(400)]
    holdout = canonical_json_bytes(rng_rows)
    t_cut = 1_760_000_000.0
    wrapper_spec = {
        "record_format": "array",
        "num_cols": 1,
        "backend": "brotli",
        "backend_level": 11,
        "transforms": [{"col": 0, "op": "raw_json"}],
    }
    salt = "entropy-salt"
    sub = MinerSubmission(
        uid=5,
        label="wrapper_on_entropy",
        commit_hash=make_commit_hash(wrapper_spec, salt),
        commit_timestamp=t_cut - 10.0,
        commit_block=600,
        spec=wrapper_spec,
        salt=salt,
    )
    res = score_epoch(
        epoch=99,
        domain="high_entropy_regime",
        holdout_bytes=holdout,
        commit_deadline=t_cut,
        submissions=[sub],
    )
    assert res.burned_to_uid0 is True
    assert res.weights == {0: 1.0}
