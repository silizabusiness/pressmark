"""Declarative, deterministic, strictly lossless codec engine for Pressmark v2.

Security & Determinism Guarantees:
- Pure declarative JSON spec validated against a strict allowlist of transforms.
- ZERO eval(), exec(), pickle, or arbitrary code execution.
- Canonicalization strips cosmetic metadata and normalizes key ordering for Anti-Sybil deduplication.
- Every transform is strictly invertible; any precondition violation raises CodecError cleanly.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import lzma
import math
import struct
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, List, Optional, Tuple

import brotli
import zstandard as zstd

WIRE_MAGIC = b"PMK2"
ALLOWED_BACKENDS = {"zstd", "brotli", "lzma", "none"}
ALLOWED_TRANSFORMS = {
    "const",
    "int_delta",
    "int_const_step",
    "int_step_residual",
    "int_ref_offset",
    "decimal_str_delta",
    "float_scaled_delta",
    "float_ref_diff",
    "ohlc_str_bundle",
    "bool_bitpack",
    "iso_hour_step",
    "dict_varint",
    "raw_json",
}
NON_SEMANTIC_TOP_KEYS = {"name", "description", "author", "notes", "tags", "version_label", "comment"}
MAX_SPEC_BYTES = 16 * 1024


class CodecError(ValueError):
    """Raised when a codec spec is invalid or cannot losslessly encode/decode data."""


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize structured JSON identically (compact, ASCII, deterministic)."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def canonicalize_spec(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Return a semantically normalized, canonical codec specification.

    Cosmetic variations (metadata fields, JSON key order, whitespace, default parameter
    omission, or column spec ordering) normalize to the exact same structure so Sybil
    clones collide on canonical_codec_id().
    """
    if not isinstance(spec, dict):
        raise CodecError("Codec spec must be a JSON object")

    fmt = spec.get("record_format")
    if fmt not in ("array", "object", "raw"):
        raise CodecError(f"Unsupported record_format: {fmt!r}")

    backend = spec.get("backend", "brotli")
    if backend not in ALLOWED_BACKENDS:
        raise CodecError(f"Unsupported backend: {backend!r}")

    default_level = {"zstd": 19, "brotli": 11, "lzma": 9, "none": 0}[backend]
    level = int(spec.get("backend_level", default_level))
    if backend == "zstd" and not (1 <= level <= 19):
        raise CodecError("zstd level must be in 1..19")
    if backend == "brotli" and not (0 <= level <= 11):
        raise CodecError("brotli quality must be in 0..11")
    if backend == "lzma" and not (0 <= level <= 9):
        raise CodecError("lzma preset must be in 0..9")
    if backend == "none":
        level = 0

    if fmt == "raw":
        canon_raw: Dict[str, Any] = {
            "schema_version": 2,
            "record_format": "raw",
            "backend": backend,
            "backend_level": level,
            "transforms": [],
        }
        return canon_raw

    keys = spec.get("keys")
    if fmt == "object":
        if not isinstance(keys, list) or not keys or not all(isinstance(k, str) for k in keys):
            raise CodecError("object record_format requires non-empty string list 'keys'")
        if len(set(keys)) != len(keys):
            raise CodecError("Duplicate key in 'keys'")
        num_cols = len(keys)
    else:
        num_cols = int(spec.get("num_cols", 0))
        if num_cols <= 0:
            raise CodecError("array record_format requires positive integer 'num_cols'")

    raw_transforms = spec.get("transforms")
    if not isinstance(raw_transforms, list) or not raw_transforms:
        raise CodecError("'transforms' must be a non-empty list")

    norm_transforms: List[Dict[str, Any]] = []
    covered_cols: List[Any] = []

    def _col_sort_key(col_ref: Any) -> Tuple[int, str]:
        if fmt == "array":
            return (int(col_ref), "")
        return (keys.index(col_ref), str(col_ref))

    for t in raw_transforms:
        if not isinstance(t, dict):
            raise CodecError("Each transform must be an object")
        op = t.get("op")
        if op not in ALLOWED_TRANSFORMS:
            raise CodecError(f"Unsupported transform op: {op!r}")

        nt: Dict[str, Any] = {"op": op}
        if op == "ohlc_str_bundle":
            cols = t.get("cols")
            if not isinstance(cols, list) or len(cols) != 4:
                raise CodecError("ohlc_str_bundle requires 4-element 'cols' [open, high, low, close]")
            for c in cols:
                _validate_col_ref(c, fmt, num_cols, keys)
            nt["cols"] = list(cols)
            nt["scale"] = int(t.get("scale", 8))
            if not (0 <= nt["scale"] <= 12):
                raise CodecError("scale out of range 0..12")
            covered_cols.extend(cols)
        else:
            col = t.get("col")
            _validate_col_ref(col, fmt, num_cols, keys)
            nt["col"] = col
            covered_cols.append(col)
            if op == "const":
                if "value" not in t:
                    raise CodecError("const transform requires 'value'")
                nt["value"] = t["value"]
            elif op == "int_delta":
                order = int(t.get("order", 1))
                if order not in (1, 2):
                    raise CodecError("int_delta order must be 1 or 2")
                nt["order"] = order
            elif op in ("int_const_step", "int_step_residual"):
                if "step" in t and t["step"] is not None:
                    nt["step"] = int(t["step"])
            elif op == "int_ref_offset":
                ref = t.get("ref_col")
                _validate_col_ref(ref, fmt, num_cols, keys)
                if ref == col:
                    raise CodecError("int_ref_offset ref_col cannot equal col")
                nt["ref_col"] = ref
                order = int(t.get("order", 0))
                if order not in (0, 1):
                    raise CodecError("int_ref_offset order must be 0 or 1")
                nt["order"] = order
            elif op == "decimal_str_delta":
                scale = int(t.get("scale", 8))
                if not (0 <= scale <= 12):
                    raise CodecError("decimal_str_delta scale must be in 0..12")
                order = int(t.get("order", 1))
                if order not in (1, 2):
                    raise CodecError("decimal_str_delta order must be 1 or 2")
                nt["scale"] = scale
                nt["order"] = order
            elif op == "float_scaled_delta":
                scale = int(t.get("scale", 1))
                if not (0 <= scale <= 10):
                    raise CodecError("float_scaled_delta scale must be in 0..10")
                order = int(t.get("order", 1))
                if order not in (1, 2):
                    raise CodecError("float_scaled_delta order must be 1 or 2")
                nt["scale"] = scale
                nt["order"] = order
            elif op == "float_ref_diff":
                ref = t.get("ref_col")
                _validate_col_ref(ref, fmt, num_cols, keys)
                if ref == col:
                    raise CodecError("float_ref_diff ref_col cannot equal col")
                scale = int(t.get("scale", 1))
                if not (0 <= scale <= 10):
                    raise CodecError("float_ref_diff scale must be in 0..10")
                order = int(t.get("order", 1))
                if order not in (0, 1):
                    raise CodecError("float_ref_diff order must be 0 or 1")
                nt["ref_col"] = ref
                nt["scale"] = scale
                nt["order"] = order
            elif op == "iso_hour_step":
                nt["step_minutes"] = int(t.get("step_minutes", 60))
            elif op in ("bool_bitpack", "dict_varint", "raw_json"):
                pass

        norm_transforms.append(nt)

    # Ensure every column is covered exactly once
    expected_cols = list(range(num_cols)) if fmt == "array" else list(keys)
    if len(covered_cols) != len(expected_cols) or set(covered_cols) != set(expected_cols):
        raise CodecError(
            f"Transforms must cover every column exactly once. Expected {expected_cols}, got {covered_cols}"
        )

    # Topologically / canonically sort transforms by primary column index (respecting ref_col dependencies)
    def _primary_col(nt: Dict[str, Any]) -> Any:
        return nt["cols"][0] if nt["op"] == "ohlc_str_bundle" else nt["col"]

    # Sort independent transforms by canonical column order, placing ref-dependent transforms after their ref
    ordered: List[Dict[str, Any]] = []
    remaining = sorted(norm_transforms, key=lambda nt: _col_sort_key(_primary_col(nt)))
    resolved_cols = set()
    while remaining:
        progressed = False
        next_rem = []
        for nt in remaining:
            ref = nt.get("ref_col")
            if ref is None or ref in resolved_cols:
                ordered.append(nt)
                if nt["op"] == "ohlc_str_bundle":
                    resolved_cols.update(nt["cols"])
                else:
                    resolved_cols.add(nt["col"])
                progressed = True
            else:
                next_rem.append(nt)
        if not progressed:
            raise CodecError("Cyclic ref_col dependency in codec transforms")
        remaining = next_rem

    canon: Dict[str, Any] = {
        "schema_version": 2,
        "record_format": fmt,
        "backend": backend,
        "backend_level": level,
    }
    if fmt == "object":
        canon["keys"] = list(keys)
    else:
        canon["num_cols"] = num_cols
    canon["transforms"] = ordered

    encoded_spec = json.dumps(canon, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")
    if len(encoded_spec) > MAX_SPEC_BYTES:
        raise CodecError(f"Canonical spec exceeds {MAX_SPEC_BYTES} bytes")
    return canon


def _validate_col_ref(col: Any, fmt: str, num_cols: int, keys: Optional[List[str]]) -> None:
    if fmt == "array":
        if not isinstance(col, int) or isinstance(col, bool) or not (0 <= col < num_cols):
            raise CodecError(f"Invalid array column index: {col!r}")
    else:
        if not isinstance(col, str) or keys is None or col not in keys:
            raise CodecError(f"Invalid object column key: {col!r}")


def canonical_spec_bytes(spec: Dict[str, Any]) -> bytes:
    """Return canonical UTF-8 JSON bytes of a normalized codec spec."""
    canon = canonicalize_spec(spec)
    return json.dumps(canon, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")


def canonical_codec_id(spec: Dict[str, Any]) -> str:
    """Return deterministic SHA-256 hex digest of the canonicalized codec spec."""
    return hashlib.sha256(canonical_spec_bytes(spec)).hexdigest()


# ---- Primitive varint helpers ----

def _zigzag(n: int) -> int:
    return (n << 1) ^ (-1 if n < 0 else 0) if n < 0 else (n << 1)


def _unzigzag(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


def _put_uvarint(buf: bytearray, n: int) -> None:
    if n < 0:
        raise CodecError("Unsigned varint cannot be negative")
    while n >= 0x80:
        buf.append((n & 0x7F) | 0x80)
        n >>= 7
    buf.append(n)


def _get_uvarint(data: bytes, idx: int) -> Tuple[int, int]:
    shift = 0
    val = 0
    n = len(data)
    while idx < n:
        b = data[idx]
        idx += 1
        val |= (b & 0x7F) << shift
        if b < 0x80:
            return val, idx
        shift += 7
        if shift > 128:
            raise CodecError("Malformed varint")
    raise CodecError("Truncated varint")


def _put_svarint(buf: bytearray, n: int) -> None:
    _put_uvarint(buf, _zigzag(int(n)))


def _get_svarint(data: bytes, idx: int) -> Tuple[int, int]:
    u, idx = _get_uvarint(data, idx)
    return _unzigzag(u), idx


def _scale_decimal_str(s: str, scale: int) -> int:
    if not isinstance(s, str):
        raise CodecError(f"Expected decimal string, got {type(s).__name__}")
    try:
        d = Decimal(s)
    except InvalidOperation as exc:
        raise CodecError(f"Invalid decimal string {s!r}") from exc
    scaled = d * (Decimal(10) ** scale)
    ival = int(scaled)
    if scaled != Decimal(ival):
        raise CodecError(f"Decimal {s!r} loses precision at scale {scale}")
    # Verify exact formatting roundtrip
    if _fmt_decimal_str(ival, scale) != s:
        raise CodecError(f"Decimal formatting mismatch for {s!r} at scale {scale}")
    return ival


def _fmt_decimal_str(val: int, scale: int) -> str:
    if scale == 0:
        return str(val)
    sign = "-" if val < 0 else ""
    av = abs(val)
    mul = 10 ** scale
    return f"{sign}{av // mul}.{av % mul:0{scale}d}"


def _is_neg_zero(v: Any) -> bool:
    return isinstance(v, float) and v == 0.0 and math.copysign(1.0, v) < 0.0


def _scale_float(v: Any, scale: int) -> int:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise CodecError(f"Expected numeric float, got {type(v).__name__}")
    if _is_neg_zero(v):
        return 0
    # Use Decimal(str(v)) to avoid binary float drift
    d = Decimal(str(v))
    scaled = d * (Decimal(10) ** scale)
    ival = int(scaled)
    if scaled != Decimal(ival):
        raise CodecError(f"Float {v!r} loses precision at scale {scale}")
    rebuilt = float(Decimal(ival) / (Decimal(10) ** scale))
    if json.dumps(rebuilt) != json.dumps(v):
        raise CodecError(f"Float JSON mismatch for {v!r} -> {rebuilt!r}")
    return ival


def _unscale_float(ival: int, scale: int) -> float:
    return float(Decimal(ival) / (Decimal(10) ** scale))


def _iso_to_minutes(s: str) -> int:
    if not isinstance(s, str) or len(s) != 16 or s[10] != "T" or s[13] != ":":
        raise CodecError(f"Invalid ISO minute timestamp: {s!r}")
    dt = _dt.datetime.strptime(s, "%Y-%m-%dT%H:%M").replace(tzinfo=_dt.timezone.utc)
    return int(dt.timestamp() // 60)


def _minutes_to_iso(mins: int) -> str:
    dt = _dt.datetime.fromtimestamp(mins * 60, tz=_dt.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M")


def _encode_delta_series(buf: bytearray, vals: List[int], order: int) -> None:
    if order == 0:
        for v in vals:
            _put_svarint(buf, v)
    elif order == 1:
        prev = 0
        for i, v in enumerate(vals):
            _put_svarint(buf, v if i == 0 else v - prev)
            prev = v
    elif order == 2:
        prev1 = 0
        prev_d = 0
        for i, v in enumerate(vals):
            if i == 0:
                _put_svarint(buf, v)
                prev1 = v
            elif i == 1:
                d = v - prev1
                _put_svarint(buf, d)
                prev1 = v
                prev_d = d
            else:
                d = v - prev1
                _put_svarint(buf, d - prev_d)
                prev1 = v
                prev_d = d
    else:
        raise CodecError(f"Unsupported delta order: {order}")


def _decode_delta_series(data: bytes, idx: int, n: int, order: int) -> Tuple[List[int], int]:
    out: List[int] = []
    if order == 0:
        for _ in range(n):
            v, idx = _get_svarint(data, idx)
            out.append(v)
    elif order == 1:
        prev = 0
        for i in range(n):
            d, idx = _get_svarint(data, idx)
            v = d if i == 0 else prev + d
            out.append(v)
            prev = v
    elif order == 2:
        prev1 = 0
        prev_d = 0
        for i in range(n):
            dd, idx = _get_svarint(data, idx)
            if i == 0:
                v = dd
                prev1 = v
            elif i == 1:
                v = prev1 + dd
                prev1 = v
                prev_d = dd
            else:
                d = prev_d + dd
                v = prev1 + d
                prev1 = v
                prev_d = d
            out.append(v)
    else:
        raise CodecError(f"Unsupported delta order: {order}")
    return out, idx


# ---- Entropy backends ----

def _compress_backend(raw: bytes, backend: str, level: int) -> bytes:
    if backend == "zstd":
        return zstd.ZstdCompressor(level=level).compress(raw)
    if backend == "brotli":
        return brotli.compress(raw, quality=level)
    if backend == "lzma":
        return lzma.compress(raw, preset=level)
    if backend == "none":
        return raw
    raise CodecError(f"Unsupported backend: {backend!r}")


def _decompress_backend(payload: bytes, backend: str, max_output_bytes: Optional[int] = None) -> bytes:
    if backend == "none":
        if max_output_bytes is not None and len(payload) > max_output_bytes:
            raise CodecError("Output exceeds max_output_bytes cap")
        return payload
    if backend == "zstd":
        dctx = zstd.ZstdDecompressor()
        if max_output_bytes is not None:
            reader = dctx.stream_reader(payload)
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = reader.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_output_bytes:
                    raise CodecError("Decompression exceeded max_output_bytes cap (bomb defense)")
                chunks.append(chunk)
            return b"".join(chunks)
        return dctx.decompress(payload)
    if backend == "brotli":
        dec = brotli.Decompressor()
        if max_output_bytes is not None:
            chunks = []
            total = 0
            pos = 0
            step = 65536
            while pos < len(payload):
                piece = dec.process(payload[pos : pos + step], max_output_bytes - total + 1)
                total += len(piece)
                if total > max_output_bytes:
                    raise CodecError("Decompression exceeded max_output_bytes cap (bomb defense)")
                if piece:
                    chunks.append(piece)
                pos += step
            return b"".join(chunks)
        return brotli.decompress(payload)
    if backend == "lzma":
        dec = lzma.LZMADecompressor()
        if max_output_bytes is not None:
            out = dec.decompress(payload, max_length=max_output_bytes + 1)
            if len(out) > max_output_bytes or not dec.eof:
                raise CodecError("Decompression exceeded max_output_bytes cap (bomb defense)")
            return out
        return lzma.decompress(payload)
    raise CodecError(f"Unsupported backend: {backend!r}")


# ---- Public encode / decode ----

def encode_bytes(raw_json_bytes: bytes, spec: Dict[str, Any]) -> bytes:
    """Encode canonical JSON array of records using the declarative codec spec."""
    canon = canonicalize_spec(spec)
    if canon["record_format"] == "raw":
        return _compress_backend(raw_json_bytes, canon["backend"], canon["backend_level"])
    try:
        rows = json.loads(raw_json_bytes.decode("utf-8"))
    except Exception as exc:
        raise CodecError(f"Input is not valid UTF-8 JSON: {exc}") from exc

    if not isinstance(rows, list):
        raise CodecError("Input JSON must be a list of records")

    fmt = canon["record_format"]
    n = len(rows)
    if fmt == "array":
        num_cols = canon["num_cols"]
        cols_data: Dict[Any, List[Any]] = {c: [] for c in range(num_cols)}
        for r in rows:
            if not isinstance(r, list) or len(r) != num_cols:
                raise CodecError("Array record length mismatch")
            for c in range(num_cols):
                cols_data[c].append(r[c])
    else:
        keys = canon["keys"]
        key_set = set(keys)
        cols_data = {k: [] for k in keys}
        for r in rows:
            if not isinstance(r, dict) or set(r.keys()) != key_set:
                raise CodecError("Object record keys mismatch")
            # Preserve exact key insertion order check against canonical serialization
            if list(r.keys()) != keys:
                raise CodecError("Object record key order mismatch")
            for k in keys:
                cols_data[k].append(r[k])

    buf = bytearray(WIRE_MAGIC)
    buf += struct.pack("<I", n)

    scaled_cache: Dict[Any, List[int]] = {}

    for t in canon["transforms"]:
        op = t["op"]
        if op == "const":
            col = t["col"]
            expected = t["value"]
            for v in cols_data[col]:
                if v != expected or type(v) is not type(expected):
                    raise CodecError(f"const mismatch in col {col!r}: expected {expected!r}, got {v!r}")

        elif op == "int_delta":
            col = t["col"]
            vals = cols_data[col]
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in vals):
                raise CodecError(f"Non-integer in int_delta col {col!r}")
            _encode_delta_series(buf, vals, t["order"])

        elif op == "int_const_step":
            col = t["col"]
            vals = cols_data[col]
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in vals):
                raise CodecError(f"Non-integer in int_const_step col {col!r}")
            if n > 0:
                t0 = vals[0]
                step = t.get("step", (vals[1] - t0) if n > 1 else 0)
                _put_svarint(buf, t0)
                _put_svarint(buf, step)
                for i, v in enumerate(vals):
                    if v != t0 + i * step:
                        raise CodecError(f"int_const_step violated at row {i} in col {col!r}")

        elif op == "int_step_residual":
            col = t["col"]
            vals = cols_data[col]
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in vals):
                raise CodecError(f"Non-integer in int_step_residual col {col!r}")
            if n > 0:
                t0 = vals[0]
                step = t.get("step", (vals[1] - t0) if n > 1 else 0)
                _put_svarint(buf, t0)
                _put_svarint(buf, step)
                for i, v in enumerate(vals):
                    _put_svarint(buf, v - (t0 + i * step))

        elif op == "int_ref_offset":
            col = t["col"]
            ref = t["ref_col"]
            vals = cols_data[col]
            ref_vals = cols_data[ref]
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in vals):
                raise CodecError(f"Non-integer in int_ref_offset col {col!r}")
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in ref_vals):
                raise CodecError(f"Non-integer in int_ref_offset ref_col {ref!r}")
            diffs = [vals[i] - ref_vals[i] for i in range(n)]
            _encode_delta_series(buf, diffs, t["order"])

        elif op == "decimal_str_delta":
            col = t["col"]
            scale = t["scale"]
            svals = [_scale_decimal_str(v, scale) for v in cols_data[col]]
            scaled_cache[col] = svals
            _encode_delta_series(buf, svals, t["order"])

        elif op == "float_scaled_delta":
            col = t["col"]
            scale = t["scale"]
            neg_zeros = [i for i, v in enumerate(cols_data[col]) if _is_neg_zero(v)]
            svals = [_scale_float(v, scale) for v in cols_data[col]]
            scaled_cache[col] = svals
            _encode_delta_series(buf, svals, t["order"])
            _put_uvarint(buf, len(neg_zeros))
            for nz_idx in neg_zeros:
                _put_uvarint(buf, nz_idx)

        elif op == "float_ref_diff":
            col = t["col"]
            ref = t["ref_col"]
            scale = t["scale"]
            neg_zeros = [i for i, v in enumerate(cols_data[col]) if _is_neg_zero(v)]
            svals = [_scale_float(v, scale) for v in cols_data[col]]
            ref_svals = scaled_cache.get(ref)
            if ref_svals is None:
                ref_svals = [_scale_float(v, scale) for v in cols_data[ref]]
            diffs = [svals[i] - ref_svals[i] for i in range(n)]
            scaled_cache[col] = svals
            _encode_delta_series(buf, diffs, t["order"])
            _put_uvarint(buf, len(neg_zeros))
            for nz_idx in neg_zeros:
                _put_uvarint(buf, nz_idx)

        elif op == "ohlc_str_bundle":
            o_col, h_col, l_col, c_col = t["cols"]
            scale = t["scale"]
            o = [_scale_decimal_str(v, scale) for v in cols_data[o_col]]
            h = [_scale_decimal_str(v, scale) for v in cols_data[h_col]]
            l = [_scale_decimal_str(v, scale) for v in cols_data[l_col]]
            c = [_scale_decimal_str(v, scale) for v in cols_data[c_col]]
            prev_c = 0
            for i in range(n):
                _put_svarint(buf, o[i] if i == 0 else o[i] - prev_c)
                _put_svarint(buf, c[i] - o[i])
                _put_svarint(buf, h[i] - max(o[i], c[i]))
                _put_svarint(buf, min(o[i], c[i]) - l[i])
                prev_c = c[i]

        elif op == "bool_bitpack":
            col = t["col"]
            vals = cols_data[col]
            if not all(isinstance(v, bool) for v in vals):
                raise CodecError(f"Non-boolean in bool_bitpack col {col!r}")
            packed = bytearray((n + 7) // 8)
            for i, v in enumerate(vals):
                if v:
                    packed[i >> 3] |= 1 << (i & 7)
            buf += packed

        elif op == "iso_hour_step":
            col = t["col"]
            step_min = t["step_minutes"]
            mins = [_iso_to_minutes(v) for v in cols_data[col]]
            if n > 0:
                t0 = mins[0]
                _put_svarint(buf, t0)
                for i, m in enumerate(mins):
                    _put_svarint(buf, m - (t0 + i * step_min))

        elif op == "dict_varint":
            col = t["col"]
            vals = cols_data[col]
            vocab: List[Any] = []
            index: Dict[str, int] = {}
            ids: List[int] = []
            for v in vals:
                key = json.dumps(v, separators=(",", ":"), ensure_ascii=True)
                if key not in index:
                    index[key] = len(vocab)
                    vocab.append(v)
                ids.append(index[key])
            vocab_bytes = canonical_json_bytes(vocab)
            _put_uvarint(buf, len(vocab_bytes))
            buf += vocab_bytes
            for idx_val in ids:
                _put_uvarint(buf, idx_val)

        elif op == "raw_json":
            col = t["col"]
            raw_col = canonical_json_bytes(cols_data[col])
            _put_uvarint(buf, len(raw_col))
            buf += raw_col

        else:
            raise CodecError(f"Unhandled transform op: {op!r}")

    return _compress_backend(bytes(buf), canon["backend"], canon["backend_level"])


def decode_bytes(payload: bytes, spec: Dict[str, Any], max_output_bytes: Optional[int] = None) -> bytes:
    """Decode compressed payload using the declarative codec spec back to exact UTF-8 JSON bytes."""
    canon = canonicalize_spec(spec)
    raw = _decompress_backend(payload, canon["backend"], max_output_bytes=max_output_bytes)
    if canon["record_format"] == "raw":
        return raw
    if len(raw) < 8 or raw[:4] != WIRE_MAGIC:
        raise CodecError("Invalid wire magic header")

    n = struct.unpack("<I", raw[4:8])[0]
    if max_output_bytes is not None and n > max_output_bytes:
        raise CodecError("Declared row count exceeds safety limit")
    idx = 8
    cols_out: Dict[Any, List[Any]] = {}
    scaled_cache: Dict[Any, List[int]] = {}

    for t in canon["transforms"]:
        op = t["op"]
        if op == "const":
            cols_out[t["col"]] = [t["value"]] * n

        elif op == "int_delta":
            vals, idx = _decode_delta_series(raw, idx, n, t["order"])
            cols_out[t["col"]] = vals

        elif op == "int_const_step":
            if n == 0:
                cols_out[t["col"]] = []
            else:
                t0, idx = _get_svarint(raw, idx)
                step, idx = _get_svarint(raw, idx)
                cols_out[t["col"]] = [t0 + i * step for i in range(n)]

        elif op == "int_step_residual":
            if n == 0:
                cols_out[t["col"]] = []
            else:
                t0, idx = _get_svarint(raw, idx)
                step, idx = _get_svarint(raw, idx)
                vals = []
                for i in range(n):
                    res, idx = _get_svarint(raw, idx)
                    vals.append(t0 + i * step + res)
                cols_out[t["col"]] = vals

        elif op == "int_ref_offset":
            diffs, idx = _decode_delta_series(raw, idx, n, t["order"])
            ref_vals = cols_out[t["ref_col"]]
            cols_out[t["col"]] = [ref_vals[i] + diffs[i] for i in range(n)]

        elif op == "decimal_str_delta":
            scale = t["scale"]
            svals, idx = _decode_delta_series(raw, idx, n, t["order"])
            scaled_cache[t["col"]] = svals
            cols_out[t["col"]] = [_fmt_decimal_str(v, scale) for v in svals]

        elif op == "float_scaled_delta":
            scale = t["scale"]
            svals, idx = _decode_delta_series(raw, idx, n, t["order"])
            nz_count, idx = _get_uvarint(raw, idx)
            out_f = [_unscale_float(v, scale) for v in svals]
            for _ in range(nz_count):
                nz_i, idx = _get_uvarint(raw, idx)
                if nz_i >= n:
                    raise CodecError("neg_zero index out of bounds")
                out_f[nz_i] = -0.0
            scaled_cache[t["col"]] = svals
            cols_out[t["col"]] = out_f

        elif op == "float_ref_diff":
            scale = t["scale"]
            diffs, idx = _decode_delta_series(raw, idx, n, t["order"])
            nz_count, idx = _get_uvarint(raw, idx)
            ref_svals = scaled_cache.get(t["ref_col"])
            if ref_svals is None:
                ref_svals = [_scale_float(v, scale) for v in cols_out[t["ref_col"]]]
            svals = [ref_svals[i] + diffs[i] for i in range(n)]
            out_f = [_unscale_float(v, scale) for v in svals]
            for _ in range(nz_count):
                nz_i, idx = _get_uvarint(raw, idx)
                if nz_i >= n:
                    raise CodecError("neg_zero index out of bounds")
                out_f[nz_i] = -0.0
            scaled_cache[t["col"]] = svals
            cols_out[t["col"]] = out_f

        elif op == "ohlc_str_bundle":
            o_col, h_col, l_col, c_col = t["cols"]
            scale = t["scale"]
            o_list: List[str] = []
            h_list: List[str] = []
            l_list: List[str] = []
            c_list: List[str] = []
            prev_c = 0
            for i in range(n):
                od, idx = _get_svarint(raw, idx)
                ov = od if i == 0 else prev_c + od
                cd, idx = _get_svarint(raw, idx)
                cv = ov + cd
                hd, idx = _get_svarint(raw, idx)
                ld, idx = _get_svarint(raw, idx)
                hv = max(ov, cv) + hd
                lv = min(ov, cv) - ld
                o_list.append(_fmt_decimal_str(ov, scale))
                h_list.append(_fmt_decimal_str(hv, scale))
                l_list.append(_fmt_decimal_str(lv, scale))
                c_list.append(_fmt_decimal_str(cv, scale))
                prev_c = cv
            cols_out[o_col] = o_list
            cols_out[h_col] = h_list
            cols_out[l_col] = l_list
            cols_out[c_col] = c_list

        elif op == "bool_bitpack":
            nbytes = (n + 7) // 8
            if idx + nbytes > len(raw):
                raise CodecError("Truncated bool_bitpack")
            packed = raw[idx : idx + nbytes]
            idx += nbytes
            cols_out[t["col"]] = [bool((packed[i >> 3] >> (i & 7)) & 1) for i in range(n)]

        elif op == "iso_hour_step":
            step_min = t["step_minutes"]
            if n == 0:
                cols_out[t["col"]] = []
            else:
                t0, idx = _get_svarint(raw, idx)
                vals = []
                for i in range(n):
                    res, idx = _get_svarint(raw, idx)
                    vals.append(_minutes_to_iso(t0 + i * step_min + res))
                cols_out[t["col"]] = vals

        elif op == "dict_varint":
            vlen, idx = _get_uvarint(raw, idx)
            if idx + vlen > len(raw):
                raise CodecError("Truncated dict_varint vocab")
            vocab = json.loads(raw[idx : idx + vlen].decode("utf-8"))
            idx += vlen
            vals = []
            for _ in range(n):
                vid, idx = _get_uvarint(raw, idx)
                if vid >= len(vocab):
                    raise CodecError("dict_varint index out of bounds")
                vals.append(vocab[vid])
            cols_out[t["col"]] = vals

        elif op == "raw_json":
            rlen, idx = _get_uvarint(raw, idx)
            if idx + rlen > len(raw):
                raise CodecError("Truncated raw_json column")
            cols_out[t["col"]] = json.loads(raw[idx : idx + rlen].decode("utf-8"))
            idx += rlen

        else:
            raise CodecError(f"Unhandled transform op: {op!r}")

    if idx != len(raw):
        raise CodecError(f"Trailing bytes in decoded stream: {len(raw) - idx}")

    fmt = canon["record_format"]
    if fmt == "array":
        num_cols = canon["num_cols"]
        rows = [[cols_out[c][i] for c in range(num_cols)] for i in range(n)]
    else:
        keys = canon["keys"]
        rows = [{k: cols_out[k][i] for k in keys} for i in range(n)]

    out_bytes = canonical_json_bytes(rows)
    if max_output_bytes is not None and len(out_bytes) > max_output_bytes:
        raise CodecError("Reconstructed output exceeds max_output_bytes cap")
    return out_bytes


# ---- Reference domain codecs (for calibration/benchmarking & baseline miners) ----

def klines_basic_spec(backend: str = "zstd", level: int = 19) -> Dict[str, Any]:
    """Basic columnar delta codec for Binance OHLCV klines (Epoch 1 incumbent)."""
    return {
        "name": "klines-basic-delta",
        "record_format": "array",
        "num_cols": 12,
        "backend": backend,
        "backend_level": level,
        "transforms": [
            {"col": 0, "op": "int_delta", "order": 1},
            {"col": 1, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 2, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 3, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 4, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 5, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 6, "op": "int_delta", "order": 1},
            {"col": 7, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 8, "op": "int_delta", "order": 1},
            {"col": 9, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 10, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 11, "op": "const", "value": "0"},
        ],
    }


def klines_structural_spec(backend: str = "brotli", level: int = 11) -> Dict[str, Any]:
    """Structural OHLC residual + step-time + ref-close codec for Binance OHLCV klines."""
    return {
        "name": "klines-structural-ohlc",
        "record_format": "array",
        "num_cols": 12,
        "backend": backend,
        "backend_level": level,
        "transforms": [
            {"col": 0, "op": "int_step_residual", "step": 60000},
            {"op": "ohlc_str_bundle", "cols": [1, 2, 3, 4], "scale": 8},
            {"col": 5, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 6, "op": "int_ref_offset", "ref_col": 0, "order": 1},
            {"col": 7, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 8, "op": "int_delta", "order": 1},
            {"col": 9, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 10, "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": 11, "op": "const", "value": "0"},
        ],
    }


def aggtrades_structural_spec(backend: str = "brotli", level: int = 11) -> Dict[str, Any]:
    """Structural columnar codec for Binance aggTrades JSON objects."""
    return {
        "name": "aggtrades-structural-v2",
        "record_format": "object",
        "keys": ["a", "p", "q", "f", "l", "T", "m", "M"],
        "backend": backend,
        "backend_level": level,
        "transforms": [
            {"col": "a", "op": "int_step_residual", "step": 1},
            {"col": "p", "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": "q", "op": "decimal_str_delta", "scale": 8, "order": 1},
            {"col": "f", "op": "int_delta", "order": 1},
            {"col": "l", "op": "int_ref_offset", "ref_col": "f", "order": 0},
            {"col": "T", "op": "int_delta", "order": 1},
            {"col": "m", "op": "bool_bitpack"},
            {"col": "M", "op": "const", "value": True},
        ],
    }


def weather_telemetry_spec(backend: str = "brotli", level: int = 11) -> Dict[str, Any]:
    """Structural columnar codec for Open-Meteo hourly meteorological sensor telemetry."""
    return {
        "name": "weather-telemetry-v2",
        "record_format": "object",
        "keys": [
            "time",
            "temperature_2m",
            "relative_humidity_2m",
            "dew_point_2m",
            "surface_pressure",
            "wind_speed_10m",
            "wind_direction_10m",
            "shortwave_radiation",
            "precipitation",
        ],
        "backend": backend,
        "backend_level": level,
        "transforms": [
            {"col": "time", "op": "iso_hour_step", "step_minutes": 60},
            {"col": "temperature_2m", "op": "float_scaled_delta", "scale": 1, "order": 2},
            {"col": "relative_humidity_2m", "op": "int_delta", "order": 2},
            {"col": "dew_point_2m", "op": "float_ref_diff", "ref_col": "temperature_2m", "scale": 1, "order": 1},
            {"col": "surface_pressure", "op": "float_scaled_delta", "scale": 1, "order": 2},
            {"col": "wind_speed_10m", "op": "float_scaled_delta", "scale": 1, "order": 1},
            {"col": "wind_direction_10m", "op": "int_delta", "order": 1},
            {"col": "shortwave_radiation", "op": "float_scaled_delta", "scale": 1, "order": 2},
            {"col": "precipitation", "op": "float_scaled_delta", "scale": 1, "order": 1},
        ],
    }
