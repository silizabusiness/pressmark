"""Bittensor Synapse definitions for Pressmark v2 miner-validator communication."""

from __future__ import annotations

from typing import Any, Dict, Optional

try:
    import bittensor as bt
    _BASE_SYNAPSE = bt.Synapse
except Exception:  # pragma: no cover
    class _FallbackSynapse:
        pass
    _BASE_SYNAPSE = _FallbackSynapse


class PressmarkCommitSynapse(_BASE_SYNAPSE):  # type: ignore[misc,valid-type]
    """Phase 1 synapse: validator sends calibration metadata; miner returns pre-reveal commit_hash."""

    epoch: int = 0
    domain: str = ""
    commit_deadline: float = 0.0
    calibration_sha256: str = ""
    # Filled by miner
    commit_hash: Optional[str] = None
    miner_label: Optional[str] = None


class PressmarkRevealSynapse(_BASE_SYNAPSE):  # type: ignore[misc,valid-type]
    """Phase 2 synapse: validator reveals holdout hash; miner returns declarative codec spec + salt."""

    epoch: int = 0
    domain: str = ""
    holdout_sha256: str = ""
    # Filled by miner
    codec_spec: Optional[Dict[str, Any]] = None
    salt: Optional[str] = None
