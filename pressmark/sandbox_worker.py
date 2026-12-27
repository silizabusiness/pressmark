"""Isolated subprocess worker for Pressmark v2 sandbox verification."""

from __future__ import annotations

import base64
import hashlib
import json
import resource
import sys
import time

from pressmark.codec import (
    CodecError,
    canonical_spec_bytes,
    decode_bytes,
    encode_bytes,
)

HEADER_BYTES = 64


def _apply_memory_limit(max_mem_mb: int) -> None:
    if max_mem_mb <= 0:
        return
    limit_bytes = max_mem_mb * 1024 * 1024
    try:
        resource.setrlimit(resource.RLIMIT_AS, (limit_bytes, limit_bytes))
    except (ValueError, OSError):
        pass


def main() -> None:
    req = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    max_mem_mb = int(req.get("max_mem_mb", 512))
    max_output_bytes = int(req.get("max_output_bytes", 16 * 1024 * 1024))
    _apply_memory_limit(max_mem_mb)

    holdout = base64.b64decode(req["holdout_b64"])
    expected_sha = hashlib.sha256(holdout).hexdigest()
    spec = req["spec"]
    mode = req.get("mode", "full")

    # Optional red-team hook for deterministic timeout / corruption testing inside the real sandbox
    simulate = req.get("simulate")
    if simulate == "timeout_slow_decode":
        time.sleep(float(req.get("sleep_sec", 10.0)))

    try:
        spec_raw = canonical_spec_bytes(spec)
    except CodecError as exc:
        print(json.dumps({"ok": False, "reason": f"INVALID_SPEC: {exc}"}))
        return

    try:
        if mode == "decode_only":
            payload = base64.b64decode(req["payload_b64"])
            enc_sec = 0.0
        else:
            t0 = time.perf_counter()
            payload = encode_bytes(holdout, spec)
            enc_sec = time.perf_counter() - t0

        t0 = time.perf_counter()
        decoded = decode_bytes(payload, spec, max_output_bytes=max_output_bytes)
        dec_sec = time.perf_counter() - t0

        if simulate == "corrupt_sha256" and len(decoded) > 0:
            corrupted = bytearray(decoded)
            corrupted[-1] ^= 0x01
            decoded = bytes(corrupted)
    except MemoryError:
        print(json.dumps({"ok": False, "reason": "DECOMPRESSION_BOMB_OR_OOM"}))
        return
    except CodecError as exc:
        msg = str(exc)
        if "max_output_bytes" in msg or "bomb" in msg.lower() or "safety limit" in msg.lower():
            print(json.dumps({"ok": False, "reason": f"DECOMPRESSION_BOMB_OR_OOM: {msg}"}))
        else:
            print(json.dumps({"ok": False, "reason": f"CODEC_RUNTIME_ERROR: {msg}"}))
        return
    except Exception as exc:
        print(json.dumps({"ok": False, "reason": f"SANDBOX_ERROR: {exc}"}))
        return

    got_sha = hashlib.sha256(decoded).hexdigest()
    if got_sha != expected_sha or decoded != holdout:
        print(json.dumps({"ok": False, "reason": "SHA256_MISMATCH", "got_sha256": got_sha, "expected_sha256": expected_sha}))
        return

    total_wire = len(payload) + len(spec_raw) + HEADER_BYTES
    print(
        json.dumps(
            {
                "ok": True,
                "reason": "OK",
                "payload_bytes": len(payload),
                "spec_bytes": len(spec_raw),
                "header_bytes": HEADER_BYTES,
                "total_wire_bytes": total_wire,
                "encode_sec": round(enc_sec, 6),
                "decode_sec": round(dec_sec, 6),
                "sha256_verified": True,
                "sha256_hex": got_sha,
            }
        )
    )


if __name__ == "__main__":
    main()
