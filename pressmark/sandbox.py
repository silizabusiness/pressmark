"""Hard-bounded subprocess sandbox for verifying Pressmark v2 miner codecs."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Dict, Optional

HEADER_BYTES = 64


@dataclass(frozen=True)
class SandboxResult:
    ok: bool
    reason: str
    payload_bytes: int = 0
    spec_bytes: int = 0
    header_bytes: int = HEADER_BYTES
    total_wire_bytes: int = 0
    encode_sec: float = 0.0
    decode_sec: float = 0.0
    sha256_verified: bool = False
    sha256_hex: str = ""

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "reason": self.reason,
            "payload_bytes": self.payload_bytes,
            "spec_bytes": self.spec_bytes,
            "header_bytes": self.header_bytes,
            "total_wire_bytes": self.total_wire_bytes,
            "encode_sec": self.encode_sec,
            "decode_sec": self.decode_sec,
            "sha256_verified": self.sha256_verified,
            "sha256_hex": self.sha256_hex,
        }


def verify_in_sandbox(
    holdout_bytes: bytes,
    spec: Dict[str, Any],
    *,
    timeout_sec: float = 10.0,
    max_mem_mb: int = 512,
    max_output_bytes: Optional[int] = None,
    pre_encoded_payload: Optional[bytes] = None,
    simulate: Optional[str] = None,
) -> SandboxResult:
    """Execute codec encode+decode (or decode_only) inside an isolated OS subprocess."""
    if max_output_bytes is None:
        max_output_bytes = max(4 * len(holdout_bytes), 4 * 1024 * 1024)

    req: Dict[str, Any] = {
        "holdout_b64": base64.b64encode(holdout_bytes).decode("ascii"),
        "spec": spec,
        "max_mem_mb": max_mem_mb,
        "max_output_bytes": max_output_bytes,
        "mode": "decode_only" if pre_encoded_payload is not None else "full",
    }
    if pre_encoded_payload is not None:
        req["payload_b64"] = base64.b64encode(pre_encoded_payload).decode("ascii")
    if simulate is not None:
        req["simulate"] = simulate
        if simulate == "timeout_slow_decode":
            req["sleep_sec"] = timeout_sec + 3.0

    env = os.environ.copy()
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{pkg_root}:{existing_pp}" if existing_pp else pkg_root

    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pressmark.sandbox_worker"],
            input=json.dumps(req).encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_sec,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return SandboxResult(ok=False, reason="SANDBOX_TIMEOUT")

    if proc.returncode != 0:
        stderr_txt = proc.stderr.decode("utf-8", errors="replace").strip()
        if "MemoryError" in stderr_txt or proc.returncode in (-9, -11, 137):
            return SandboxResult(ok=False, reason="DECOMPRESSION_BOMB_OR_OOM")
        return SandboxResult(ok=False, reason=f"SANDBOX_CRASH(rc={proc.returncode}): {stderr_txt[:160]}")

    try:
        out = json.loads(proc.stdout.decode("utf-8"))
    except Exception as exc:
        return SandboxResult(ok=False, reason=f"SANDBOX_BAD_OUTPUT: {exc}")

    if not out.get("ok"):
        return SandboxResult(ok=False, reason=str(out.get("reason", "SANDBOX_FAILED")))

    return SandboxResult(
        ok=True,
        reason="OK",
        payload_bytes=int(out["payload_bytes"]),
        spec_bytes=int(out["spec_bytes"]),
        header_bytes=int(out["header_bytes"]),
        total_wire_bytes=int(out["total_wire_bytes"]),
        encode_sec=float(out["encode_sec"]),
        decode_sec=float(out["decode_sec"]),
        sha256_verified=bool(out["sha256_verified"]),
        sha256_hex=str(out["sha256_hex"]),
    )
