"""Tests for .pmrk self-verifying archive format and pressmark CLI."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pressmark.archive import PMRK_HEADER_SIZE, inspect_pmrk, pack_pmrk, verify_and_unpack_pmrk
from pressmark.cli import main as cli_main
from pressmark.codec import CodecError, canonical_json_bytes, klines_structural_spec

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def test_pmrk_pack_unpack_and_tamper_detection() -> None:
    rows = json.loads((DATA_DIR / "btc_klines_1m.json").read_text(encoding="utf-8"))[3000:3200]
    raw = canonical_json_bytes(rows)
    spec = klines_structural_spec("brotli", 11)

    archive, meta = pack_pmrk(raw, spec, compute_baselines=True)
    assert len(archive) == PMRK_HEADER_SIZE + meta.spec_size + meta.payload_size
    assert meta.total_wire_bytes == len(archive)
    assert meta.orig_sha256 == hashlib.sha256(raw).hexdigest()

    parsed_meta, _ = inspect_pmrk(archive)
    assert parsed_meta.codec_id == meta.codec_id

    decoded, ver_meta = verify_and_unpack_pmrk(archive)
    assert decoded == raw
    assert ver_meta.orig_sha256 == meta.orig_sha256

    # Flip 1 bit in the embedded SHA-256 -> must fail verification
    tampered = bytearray(archive)
    tampered[10] ^= 0x01
    with pytest.raises(CodecError):
        verify_and_unpack_pmrk(bytes(tampered))


def test_cli_compress_verify_benchmark(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    inp = str(DATA_DIR / "btc_aggtrades.json")
    out_pmrk = tmp_path / "ticks.pmrk"
    out_json = tmp_path / "ticks_rebuilt.json"

    rc1 = cli_main(["compress", inp, "-o", str(out_pmrk), "--spec", "aggtrades-structural", "--split-from", "3000", "--json"])
    assert rc1 == 0
    comp_report = json.loads(capsys.readouterr().out)
    assert out_pmrk.exists()
    assert comp_report["net_savings_pct"] > 20.0

    rc2 = cli_main(["verify", str(out_pmrk), "-o", str(out_json), "--json"])
    assert rc2 == 0
    ver_report = json.loads(capsys.readouterr().out)
    assert ver_report["verified"] is True
    assert hashlib.sha256(out_json.read_bytes()).hexdigest() == comp_report["orig_sha256"]

    rc3 = cli_main(["benchmark", inp, "--spec", "aggtrades-structural", "--split-from", "3000", "--json"])
    assert rc3 == 0
    bench_report = json.loads(capsys.readouterr().out)
    assert bench_report["pressmark"]["total_wire_bytes"] < bench_report["baselines"]["best_bytes"]
