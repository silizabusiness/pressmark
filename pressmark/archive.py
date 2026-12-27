"""Self-verifying .pmrk binary archive format for Pressmark v2.

Wire Layout (exact total_wire_bytes = 64 + spec_size + payload_size):
  [0..8)    Magic: b"PMRK\x00\x02\x00\x00" (8 bytes)
  [8..40)   Original uncompressed SHA-256 digest (32 bytes)
  [40..48)  Original uncompressed byte length (uint64 LE)
  [48..52)  Canonical spec JSON byte length (uint32 LE)
  [52..56)  Compressed payload byte length (uint32 LE)
  [56..60)  Best baseline compressed byte length (uint32 LE, 0 if omitted)
  [60..64)  Flags (uint32 LE, reserved = 0)
  [64 .. 64+spec_size)                     Canonical codec spec UTF-8 JSON
  [64+spec_size .. 64+spec_size+payload)   Compressed payload bytes
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from pressmark.baselines import BaselineReport, run_baselines
from pressmark.codec import (
    CodecError,
    canonical_codec_id,
    canonical_spec_bytes,
    decode_bytes,
    encode_bytes,
)

PMRK_MAGIC = b"PMRK\x00\x02\x00\x00"
PMRK_HEADER_STRUCT = struct.Struct("<8s32sQIIII")
PMRK_HEADER_SIZE = PMRK_HEADER_STRUCT.size  # 64 bytes
assert PMRK_HEADER_SIZE == 64


@dataclass(frozen=True)
class ArchiveMetadata:
    orig_sha256: str
    orig_size: int
    spec_size: int
    payload_size: int
    total_wire_bytes: int
    best_baseline_size: int
    codec_id: str
    spec: Dict[str, Any]

    @property
    def net_savings_bytes(self) -> int:
        if self.best_baseline_size <= 0:
            return 0
        return self.best_baseline_size - self.total_wire_bytes

    @property
    def net_savings_pct(self) -> float:
        if self.best_baseline_size <= 0:
            return 0.0
        return (self.best_baseline_size - self.total_wire_bytes) / self.best_baseline_size * 100.0

    def to_dict(self) -> dict:
        return {
            "orig_sha256": self.orig_sha256,
            "orig_size": self.orig_size,
            "spec_size": self.spec_size,
            "payload_size": self.payload_size,
            "header_size": PMRK_HEADER_SIZE,
            "total_wire_bytes": self.total_wire_bytes,
            "best_baseline_size": self.best_baseline_size,
            "net_savings_bytes": self.net_savings_bytes,
            "net_savings_pct": round(self.net_savings_pct, 4),
            "codec_id": self.codec_id,
        }


def pack_pmrk(
    raw_bytes: bytes,
    spec: Dict[str, Any],
    *,
    baseline_report: Optional[BaselineReport] = None,
    compute_baselines: bool = True,
) -> Tuple[bytes, ArchiveMetadata]:
    """Compress raw canonical JSON bytes and pack a self-verifying .pmrk archive."""
    orig_sha_bytes = hashlib.sha256(raw_bytes).digest()
    spec_raw = canonical_spec_bytes(spec)
    payload = encode_bytes(raw_bytes, spec)

    # Immediate self-check before emitting archive
    rebuilt = decode_bytes(payload, spec)
    if hashlib.sha256(rebuilt).digest() != orig_sha_bytes or rebuilt != raw_bytes:
        raise CodecError("Internal round-trip verification failed while packing .pmrk")

    best_base = 0
    if baseline_report is not None:
        best_base = baseline_report.best_bytes
    elif compute_baselines:
        best_base = run_baselines(raw_bytes).best_bytes

    header = PMRK_HEADER_STRUCT.pack(
        PMRK_MAGIC,
        orig_sha_bytes,
        len(raw_bytes),
        len(spec_raw),
        len(payload),
        best_base,
        0,
    )
    archive_bytes = header + spec_raw + payload
    meta = ArchiveMetadata(
        orig_sha256=orig_sha_bytes.hex(),
        orig_size=len(raw_bytes),
        spec_size=len(spec_raw),
        payload_size=len(payload),
        total_wire_bytes=len(archive_bytes),
        best_baseline_size=best_base,
        codec_id=canonical_codec_id(spec),
        spec=json.loads(spec_raw.decode("utf-8")),
    )
    return archive_bytes, meta


def inspect_pmrk(archive_bytes: bytes) -> Tuple[ArchiveMetadata, bytes]:
    """Parse header and spec from a .pmrk archive without decompressing yet."""
    if len(archive_bytes) < PMRK_HEADER_SIZE:
        raise CodecError("Archive truncated (shorter than 64-byte header)")
    magic, sha_bytes, orig_size, spec_size, payload_size, best_base, _flags = PMRK_HEADER_STRUCT.unpack(
        archive_bytes[:PMRK_HEADER_SIZE]
    )
    if magic != PMRK_MAGIC:
        raise CodecError(f"Invalid .pmrk magic: {magic!r}")
    expected_len = PMRK_HEADER_SIZE + spec_size + payload_size
    if len(archive_bytes) != expected_len:
        raise CodecError(f"Archive length mismatch: expected {expected_len}, got {len(archive_bytes)}")

    spec_raw = archive_bytes[PMRK_HEADER_SIZE : PMRK_HEADER_SIZE + spec_size]
    payload = archive_bytes[PMRK_HEADER_SIZE + spec_size :]
    spec = json.loads(spec_raw.decode("utf-8"))
    meta = ArchiveMetadata(
        orig_sha256=sha_bytes.hex(),
        orig_size=orig_size,
        spec_size=spec_size,
        payload_size=payload_size,
        total_wire_bytes=len(archive_bytes),
        best_baseline_size=best_base,
        codec_id=canonical_codec_id(spec),
        spec=spec,
    )
    return meta, payload


def verify_and_unpack_pmrk(
    archive_bytes: bytes, *, max_output_bytes: Optional[int] = None
) -> Tuple[bytes, ArchiveMetadata]:
    """Decode and cryptographically verify a .pmrk archive against its embedded SHA-256."""
    meta, payload = inspect_pmrk(archive_bytes)
    cap = max_output_bytes if max_output_bytes is not None else max(meta.orig_size * 2, 4 * 1024 * 1024)
    decoded = decode_bytes(payload, meta.spec, max_output_bytes=cap)
    if len(decoded) != meta.orig_size:
        raise CodecError(f"Decoded size mismatch: expected {meta.orig_size}, got {len(decoded)}")
    got_sha = hashlib.sha256(decoded).hexdigest()
    if got_sha != meta.orig_sha256:
        raise CodecError(f"SHA-256 mismatch: expected {meta.orig_sha256}, got {got_sha}")
    return decoded, meta
