"""Pressmark v2 command-line interface (compress, verify, benchmark)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict

from pressmark.archive import pack_pmrk, verify_and_unpack_pmrk
from pressmark.baselines import run_baselines
from pressmark.codec import (
    aggtrades_structural_spec,
    canonical_json_bytes,
    klines_basic_spec,
    klines_structural_spec,
    weather_telemetry_spec,
)

BUILTIN_SPECS = {
    "klines-basic": lambda: klines_basic_spec("zstd", 19),
    "klines-structural": lambda: klines_structural_spec("brotli", 11),
    "aggtrades-structural": lambda: aggtrades_structural_spec("brotli", 11),
    "weather-telemetry": lambda: weather_telemetry_spec("brotli", 11),
}


def _load_spec(spec_arg: str) -> Dict[str, Any]:
    if spec_arg in BUILTIN_SPECS:
        return BUILTIN_SPECS[spec_arg]()
    return json.loads(Path(spec_arg).read_text(encoding="utf-8"))


def _load_canonical_input(path: Path, split_from: int = 0) -> bytes:
    rows = json.loads(path.read_text(encoding="utf-8"))
    if split_from > 0:
        rows = rows[split_from:]
    return canonical_json_bytes(rows)


def cmd_compress(args: argparse.Namespace) -> int:
    raw = _load_canonical_input(Path(args.input), split_from=args.split_from)
    spec = _load_spec(args.spec)
    archive_bytes, meta = pack_pmrk(raw, spec, compute_baselines=not args.no_baselines)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(archive_bytes)
    if args.json:
        print(json.dumps({"output": str(out_path), **meta.to_dict()}, indent=2))
    else:
        print(
            f"Packed {out_path} | raw={meta.orig_size:,} B -> wire={meta.total_wire_bytes:,} B "
            f"(payload={meta.payload_size:,} + spec={meta.spec_size} + hdr=64) | "
            f"net vs best baseline={meta.net_savings_pct:+.2f}% | sha256={meta.orig_sha256[:16]}..."
        )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    archive_bytes = Path(args.archive).read_bytes()
    decoded, meta = verify_and_unpack_pmrk(archive_bytes)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(decoded)
    if args.json:
        print(json.dumps({"verified": True, **meta.to_dict()}, indent=2))
    else:
        print(
            f"VERIFIED OK | sha256={meta.orig_sha256} | orig={meta.orig_size:,} B | "
            f"wire={meta.total_wire_bytes:,} B | net savings={meta.net_savings_pct:+.2f}%"
        )
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    raw = _load_canonical_input(Path(args.input), split_from=args.split_from)
    spec = _load_spec(args.spec)
    base = run_baselines(raw)
    archive_bytes, meta = pack_pmrk(raw, spec, baseline_report=base)
    # Full unpack verification
    decoded, _ = verify_and_unpack_pmrk(archive_bytes)
    assert decoded == raw
    report = {
        "input": args.input,
        "split_from": args.split_from,
        "baselines": base.to_dict(),
        "pressmark": meta.to_dict(),
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Input: {args.input} (raw={base.raw_bytes:,} B, sha256={base.raw_sha256[:16]}...)")
        for k, v in base.entries.items():
            print(f"  {k:10s}: {v.compressed_bytes:10,d} B (dec {v.decompress_sec*1000:.2f} ms)")
        print(
            f"  Pressmark : {meta.total_wire_bytes:10,d} B "
            f"(payload {meta.payload_size:,} + spec {meta.spec_size} + hdr 64) "
            f"-> {meta.net_savings_pct:+.2f}% net vs {base.best_name}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pressmark", description="Pressmark v2 lossless compression CLI")
    sub = p.add_subparsers(dest="command", required=True)

    p_comp = sub.add_parser("compress", help="Compress a structured JSON dataset into a self-verifying .pmrk archive")
    p_comp.add_argument("input", help="Input JSON file (array of records)")
    p_comp.add_argument("-o", "--output", required=True, help="Output .pmrk archive path")
    p_comp.add_argument(
        "--spec",
        required=True,
        help=f"Path to codec spec JSON or builtin ({', '.join(sorted(BUILTIN_SPECS))})",
    )
    p_comp.add_argument("--split-from", type=int, default=0, help="Optional holdout start row index")
    p_comp.add_argument("--no-baselines", action="store_true", help="Skip baseline comparison in header")
    p_comp.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_comp.set_defaults(func=cmd_compress)

    p_ver = sub.add_parser("verify", help="Verify and optionally unpack a .pmrk archive")
    p_ver.add_argument("archive", help="Input .pmrk archive path")
    p_ver.add_argument("-o", "--output", help="Optional output path for reconstructed JSON")
    p_ver.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_ver.set_defaults(func=cmd_verify)

    p_bench = sub.add_parser("benchmark", help="Benchmark a codec spec against zstd-19, brotli-11, and lzma-9")
    p_bench.add_argument("input", help="Input JSON file (array of records)")
    p_bench.add_argument("--spec", required=True, help="Path to codec spec JSON or builtin name")
    p_bench.add_argument("--split-from", type=int, default=0, help="Optional holdout start row index")
    p_bench.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_bench.set_defaults(func=cmd_benchmark)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
