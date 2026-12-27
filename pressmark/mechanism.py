"""Pressmark v2 scoring mechanism: commit-before-holdout, Anti-Sybil, sandbox gates, and UID 0 burn."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from pressmark.baselines import BaselineReport, run_baselines
from pressmark.codec import CodecError, canonical_codec_id, canonical_spec_bytes
from pressmark.sandbox import SandboxResult, verify_in_sandbox


def make_commit_hash(spec: Dict[str, Any], salt: str) -> str:
    """Compute miner's pre-reveal commitment hash over canonical spec bytes + salt."""
    raw = canonical_spec_bytes(spec) + salt.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class MinerSubmission:
    uid: int
    label: str
    commit_hash: str
    commit_timestamp: float
    commit_block: int
    spec: Dict[str, Any]
    salt: str
    # Optional fields used by red-team tests to supply hostile pre-encoded payloads or simulate timeouts
    pre_encoded_payload: Optional[bytes] = None
    simulate: Optional[str] = None


@dataclass
class MinerEvaluation:
    uid: int
    label: str
    canonical_codec_id: str
    accepted: bool
    rejection_reason: str
    total_wire_bytes: int = 0
    net_savings_bytes: int = 0
    net_savings_ratio: float = 0.0
    raw_score: float = 0.0
    weight: float = 0.0
    sandbox: Optional[SandboxResult] = None

    def to_dict(self) -> dict:
        return {
            "uid": self.uid,
            "label": self.label,
            "canonical_codec_id": self.canonical_codec_id,
            "accepted": self.accepted,
            "rejection_reason": self.rejection_reason,
            "total_wire_bytes": self.total_wire_bytes,
            "net_savings_bytes": self.net_savings_bytes,
            "net_savings_ratio": round(self.net_savings_ratio, 6),
            "net_savings_pct": round(self.net_savings_ratio * 100.0, 4),
            "raw_score": round(self.raw_score, 8),
            "weight": round(self.weight, 6),
        }


@dataclass
class EpochResult:
    epoch: int
    domain: str
    commit_deadline: float
    baselines: BaselineReport
    evaluations: List[MinerEvaluation] = field(default_factory=list)
    weights: Dict[int, float] = field(default_factory=dict)
    burned_to_uid0: bool = False
    winner_uid: Optional[int] = None
    winner_label: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "epoch": self.epoch,
            "domain": self.domain,
            "commit_deadline": self.commit_deadline,
            "baselines": self.baselines.to_dict(),
            "burned_to_uid0": self.burned_to_uid0,
            "winner_uid": self.winner_uid,
            "winner_label": self.winner_label,
            "weights": {str(k): round(v, 6) for k, v in sorted(self.weights.items())},
            "evaluations": [e.to_dict() for e in self.evaluations],
        }


def score_epoch(
    *,
    epoch: int,
    domain: str,
    holdout_bytes: bytes,
    commit_deadline: float,
    submissions: List[MinerSubmission],
    min_savings_ratio: float = 0.005,
    reward_exponent: float = 2.0,
    timeout_sec: float = 10.0,
    max_mem_mb: int = 512,
    max_output_bytes: Optional[int] = None,
) -> EpochResult:
    """Evaluate all miner submissions for one epoch and compute Yuma-ready weights."""
    baselines = run_baselines(holdout_bytes)
    best_base = baselines.best_bytes

    # Deterministic commit-order sorting for Anti-Sybil first-committer priority
    ordered_subs = sorted(submissions, key=lambda s: (s.commit_block, s.commit_timestamp, s.uid))
    seen_codec_ids: Dict[str, int] = {}
    evals: List[MinerEvaluation] = []

    for sub in ordered_subs:
        # Gate 1: Commit-before-holdout timestamp check
        if sub.commit_timestamp > commit_deadline:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    label=sub.label,
                    canonical_codec_id="",
                    accepted=False,
                    rejection_reason="LATE_COMMIT_POST_REVEAL",
                )
            )
            continue

        # Gate 2: Spec schema validation & canonicalization
        try:
            codec_id = canonical_codec_id(sub.spec)
            expected_commit = make_commit_hash(sub.spec, sub.salt)
        except CodecError as exc:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    label=sub.label,
                    canonical_codec_id="",
                    accepted=False,
                    rejection_reason=f"INVALID_SPEC: {exc}",
                )
            )
            continue

        # Gate 3: Commit-reveal hash integrity
        if sub.commit_hash != expected_commit:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    label=sub.label,
                    canonical_codec_id=codec_id,
                    accepted=False,
                    rejection_reason="COMMIT_HASH_MISMATCH",
                )
            )
            continue

        # Gate 4: Anti-Sybil canonical deduplication (earliest committer wins codec_id)
        if codec_id in seen_codec_ids:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    label=sub.label,
                    canonical_codec_id=codec_id,
                    accepted=False,
                    rejection_reason=f"SYBIL_DUPLICATE_CODEC(first_uid={seen_codec_ids[codec_id]})",
                )
            )
            continue

        # Gate 5: Isolated sandbox encode+decode + SHA-256 verification
        sb = verify_in_sandbox(
            holdout_bytes,
            sub.spec,
            timeout_sec=timeout_sec,
            max_mem_mb=max_mem_mb,
            max_output_bytes=max_output_bytes,
            pre_encoded_payload=sub.pre_encoded_payload,
            simulate=sub.simulate,
        )
        if not sb.ok or not sb.sha256_verified:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    label=sub.label,
                    canonical_codec_id=codec_id,
                    accepted=False,
                    rejection_reason=sb.reason,
                    sandbox=sb,
                )
            )
            continue

        # Only register codec_id in Anti-Sybil table once a valid spec passes commit+schema
        # (Wait: register before sandbox or after? Registering after commit+schema prevents an
        # attacker from front-running a valid codec with a broken payload — wait: if someone commits
        # the exact same canonical spec, their encode/decode is deterministic! Registering after
        # sandbox ensures a pre_encoded_payload attacker cannot poison the real codec_id.)
        seen_codec_ids[codec_id] = sub.uid

        # Gate 6: Full wire-cost net savings strictly above minimum threshold
        net_bytes = best_base - sb.total_wire_bytes
        net_ratio = net_bytes / best_base if best_base > 0 else 0.0
        if net_ratio <= min_savings_ratio:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    label=sub.label,
                    canonical_codec_id=codec_id,
                    accepted=False,
                    rejection_reason="NO_NET_SAVINGS",
                    total_wire_bytes=sb.total_wire_bytes,
                    net_savings_bytes=net_bytes,
                    net_savings_ratio=net_ratio,
                    sandbox=sb,
                )
            )
            continue

        raw_score = net_ratio ** reward_exponent
        evals.append(
            MinerEvaluation(
                uid=sub.uid,
                label=sub.label,
                canonical_codec_id=codec_id,
                accepted=True,
                rejection_reason="ACCEPTED",
                total_wire_bytes=sb.total_wire_bytes,
                net_savings_bytes=net_bytes,
                net_savings_ratio=net_ratio,
                raw_score=raw_score,
                sandbox=sb,
            )
        )

    # Compute final Yuma weight vector with automatic UID 0 burn when no miner beats baseline
    total_raw = sum(e.raw_score for e in evals if e.accepted)
    weights: Dict[int, float] = {}
    burned = False
    winner_uid: Optional[int] = None
    winner_label: Optional[str] = None

    if total_raw <= 0.0:
        weights = {0: 1.0}
        burned = True
    else:
        for e in evals:
            if e.accepted:
                w = e.raw_score / total_raw
                e.weight = w
                weights[e.uid] = w
        best_eval = max((e for e in evals if e.accepted), key=lambda x: x.raw_score)
        winner_uid = best_eval.uid
        winner_label = best_eval.label

    return EpochResult(
        epoch=epoch,
        domain=domain,
        commit_deadline=commit_deadline,
        baselines=baselines,
        evaluations=evals,
        weights=weights,
        burned_to_uid0=burned,
        winner_uid=winner_uid,
        winner_label=winner_label,
    )
