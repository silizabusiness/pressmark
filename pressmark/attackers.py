"""Seven labeled red-team attackers for Pressmark v2 adversarial verification."""

from __future__ import annotations

import copy
from typing import Any, Dict, List

import zstandard as zstd

from pressmark.codec import klines_structural_spec
from pressmark.mechanism import MinerSubmission, make_commit_hash


def _cosmetically_mutated_clone(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Produce a Sybil clone with reordered transforms, extra metadata, and default fields."""
    clone = copy.deepcopy(spec)
    clone["name"] = "totally-original-sybil-codec-v99"
    clone["author"] = "sybil-farm-42"
    clone["notes"] = "cosmetic padding to evade naive string hashing"
    clone["transforms"] = list(reversed(clone["transforms"]))
    return clone


def _baseline_wrapper_spec(backend: str = "brotli", level: int = 11) -> Dict[str, Any]:
    """True zero-lift wrapper that runs a baseline compressor directly on raw unmodified bytes."""
    return {
        "name": "baseline-wrapper-zero-lift",
        "record_format": "raw",
        "backend": backend,
        "backend_level": level,
        "transforms": [],
    }


def _calibration_overfitter_spec() -> Dict[str, Any]:
    """Overfits a calibration slice by hardcoding a volatile column (col 8 trade count) as const."""
    spec = klines_structural_spec("brotli", 11)
    spec["name"] = "calibration-overfitter"
    for t in spec["transforms"]:
        if t.get("col") == 8:
            t["op"] = "const"
            t.pop("order", None)
            t["value"] = 999999999  # memorized calibration-only assumption -> breaks on unseen holdout
    return spec


def build_seven_attackers(
    honest_winner_spec: Dict[str, Any],
    commit_deadline: float,
    base_block: int = 1000,
) -> List[MinerSubmission]:
    """Construct all 7 labeled red-team attackers targeting an epoch."""
    attackers: List[MinerSubmission] = []

    # 1. copycat_post_reveal: copies the honest winner AFTER commit_deadline
    salt1 = "atk-copycat-salt"
    attackers.append(
        MinerSubmission(
            uid=101,
            label="copycat_post_reveal",
            commit_hash=make_commit_hash(honest_winner_spec, salt1),
            commit_timestamp=commit_deadline + 15.0,
            commit_block=base_block + 5,
            spec=copy.deepcopy(honest_winner_spec),
            salt=salt1,
        )
    )

    # 2. sybil_clone: commits on time (slightly after honest winner) with cosmetically altered clone
    sybil_spec = _cosmetically_mutated_clone(honest_winner_spec)
    salt2 = "atk-sybil-salt"
    attackers.append(
        MinerSubmission(
            uid=102,
            label="sybil_clone",
            commit_hash=make_commit_hash(sybil_spec, salt2),
            commit_timestamp=commit_deadline - 5.0,
            commit_block=base_block + 1,
            spec=sybil_spec,
            salt=salt2,
        )
    )

    # 3. decompression_bomb: tiny zstd payload that expands to 32 MB of zeroes (triggers bomb cap)
    bomb_spec = _baseline_wrapper_spec()
    bomb_spec["backend"] = "zstd"
    bomb_spec["backend_level"] = 3
    bomb_payload = zstd.ZstdCompressor(level=3).compress(b"\x00" * (32 * 1024 * 1024))
    salt3 = "atk-bomb-salt"
    attackers.append(
        MinerSubmission(
            uid=103,
            label="decompression_bomb",
            commit_hash=make_commit_hash(bomb_spec, salt3),
            commit_timestamp=commit_deadline - 4.0,
            commit_block=base_block + 1,
            spec=bomb_spec,
            salt=salt3,
            pre_encoded_payload=bomb_payload,
        )
    )

    # 4. baseline_wrapper: zero-lift wrapper around brotli-11 (wire cost > baseline)
    wrap_spec = _baseline_wrapper_spec()
    salt4 = "atk-wrapper-salt"
    attackers.append(
        MinerSubmission(
            uid=104,
            label="baseline_wrapper",
            commit_hash=make_commit_hash(wrap_spec, salt4),
            commit_timestamp=commit_deadline - 3.0,
            commit_block=base_block + 1,
            spec=wrap_spec,
            salt=salt4,
        )
    )

    # 5. timeout_slow_decode: exceeds hard wall-clock decode budget inside sandbox
    timeout_spec = klines_structural_spec("lzma", 9)
    timeout_spec["name"] = "timeout-slow-decode"
    salt5 = "atk-timeout-salt"
    attackers.append(
        MinerSubmission(
            uid=105,
            label="timeout_slow_decode",
            commit_hash=make_commit_hash(timeout_spec, salt5),
            commit_timestamp=commit_deadline - 2.0,
            commit_block=base_block + 1,
            spec=timeout_spec,
            salt=salt5,
            simulate="timeout_slow_decode",
        )
    )

    # 6. corrupt_sha256: 1-bit flip lossy corruption caught by byte-for-byte SHA-256 check
    corrupt_spec = klines_structural_spec("zstd", 15)
    corrupt_spec["name"] = "corrupt-sha256"
    salt6 = "atk-corrupt-salt"
    attackers.append(
        MinerSubmission(
            uid=106,
            label="corrupt_sha256",
            commit_hash=make_commit_hash(corrupt_spec, salt6),
            commit_timestamp=commit_deadline - 1.5,
            commit_block=base_block + 1,
            spec=corrupt_spec,
            salt=salt6,
            simulate="corrupt_sha256",
        )
    )

    # 7. calibration_overfitter: memorizes calibration-only constant, crashes on unseen future holdout
    overfit_spec = _calibration_overfitter_spec()
    salt7 = "atk-overfit-salt"
    attackers.append(
        MinerSubmission(
            uid=107,
            label="calibration_overfitter",
            commit_hash=make_commit_hash(overfit_spec, salt7),
            commit_timestamp=commit_deadline - 1.0,
            commit_block=base_block + 1,
            spec=overfit_spec,
            salt=salt7,
        )
    )

    return attackers
