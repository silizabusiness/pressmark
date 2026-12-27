"""Reproducible lossless compression baselines (zstd-19, brotli-11, lzma-9)."""

from __future__ import annotations

import hashlib
import lzma
import time
from dataclasses import dataclass
from typing import Dict

import brotli
import zstandard as zstd


@dataclass(frozen=True)
class BaselineEntry:
    name: str
    compressed_bytes: int
    compress_sec: float
    decompress_sec: float
    verified_lossless: bool


@dataclass(frozen=True)
class BaselineReport:
    raw_bytes: int
    raw_sha256: str
    entries: Dict[str, BaselineEntry]
    best_name: str
    best_bytes: int

    def to_dict(self) -> dict:
        return {
            "raw_bytes": self.raw_bytes,
            "raw_sha256": self.raw_sha256,
            "best_name": self.best_name,
            "best_bytes": self.best_bytes,
            "entries": {
                k: {
                    "name": v.name,
                    "compressed_bytes": v.compressed_bytes,
                    "compress_sec": round(v.compress_sec, 6),
                    "decompress_sec": round(v.decompress_sec, 6),
                    "verified_lossless": v.verified_lossless,
                }
                for k, v in self.entries.items()
            },
        }


def run_baselines(data: bytes) -> BaselineReport:
    """Compress and round-trip verify data against zstd-19, brotli-11, and lzma-9."""
    raw_sha = hashlib.sha256(data).hexdigest()
    entries: Dict[str, BaselineEntry] = {}

    # 1. zstd-19
    t0 = time.perf_counter()
    c_zstd = zstd.ZstdCompressor(level=19).compress(data)
    ct = time.perf_counter() - t0
    t0 = time.perf_counter()
    d_zstd = zstd.ZstdDecompressor().decompress(c_zstd)
    dt = time.perf_counter() - t0
    if d_zstd != data:
        raise RuntimeError("zstd-19 baseline round-trip failed")
    entries["zstd-19"] = BaselineEntry("zstd-19", len(c_zstd), ct, dt, True)

    # 2. brotli-11
    t0 = time.perf_counter()
    c_br = brotli.compress(data, quality=11)
    ct = time.perf_counter() - t0
    t0 = time.perf_counter()
    d_br = brotli.decompress(c_br)
    dt = time.perf_counter() - t0
    if d_br != data:
        raise RuntimeError("brotli-11 baseline round-trip failed")
    entries["brotli-11"] = BaselineEntry("brotli-11", len(c_br), ct, dt, True)

    # 3. lzma-9
    t0 = time.perf_counter()
    c_lz = lzma.compress(data, preset=9)
    ct = time.perf_counter() - t0
    t0 = time.perf_counter()
    d_lz = lzma.decompress(c_lz)
    dt = time.perf_counter() - t0
    if d_lz != data:
        raise RuntimeError("lzma-9 baseline round-trip failed")
    entries["lzma-9"] = BaselineEntry("lzma-9", len(c_lz), ct, dt, True)

    best_entry = min(entries.values(), key=lambda e: (e.compressed_bytes, e.name))
    return BaselineReport(
        raw_bytes=len(data),
        raw_sha256=raw_sha,
        entries=entries,
        best_name=best_entry.name,
        best_bytes=best_entry.compressed_bytes,
    )
