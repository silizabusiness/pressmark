"""Export verified multi-domain benchmark data, multi-epoch simulation, and sample .pmrk archives to docs/data/."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from neurons.validator import run_multi_epoch_simulation
from pressmark.archive import pack_pmrk
from pressmark.baselines import run_baselines
from pressmark.codec import (
    aggtrades_structural_spec,
    canonical_json_bytes,
    klines_structural_spec,
    weather_telemetry_spec,
)

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
OUT_DIR = ROOT / "docs" / "data"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    domains_cfg = [
        ("btcusdt_1m_candles", "BTCUSDT 1m Candles (Binance)", "btc_klines_1m.json", 3000, klines_structural_spec("brotli", 11)),
        ("ethusdt_1m_candles", "ETHUSDT 1m Candles (Binance)", "eth_klines_1m.json", 3000, klines_structural_spec("brotli", 11)),
        ("btcusdt_aggtrades", "BTCUSDT Trade Ticks / aggTrades (Binance)", "btc_aggtrades.json", 3000, aggtrades_structural_spec("brotli", 11)),
        ("weather_telemetry", "Meteorological Sensor Telemetry (Open-Meteo ERA5)", "weather_telemetry.json", 3312, weather_telemetry_spec("brotli", 11)),
    ]

    benchmarks = []
    for key, title, fname, split_idx, spec in domains_cfg:
        rows = json.loads((DATA_DIR / fname).read_text(encoding="utf-8"))
        cal_rows = rows[:split_idx]
        hold_rows = rows[split_idx:]
        hold_bytes = canonical_json_bytes(hold_rows)
        base = run_baselines(hold_bytes)
        archive_bytes, meta = pack_pmrk(hold_bytes, spec, baseline_report=base)

        pmrk_path = OUT_DIR / f"{key}_holdout.pmrk"
        pmrk_path.write_bytes(archive_bytes)

        # Also export a compact 50-row sample .pmrk (base64 + raw JSON) for instant 1-click browser demo
        sample_bytes = canonical_json_bytes(hold_rows[:50])
        sample_archive, sample_meta = pack_pmrk(sample_bytes, spec, compute_baselines=True)
        (OUT_DIR / f"{key}_sample50.json").write_text(
            json.dumps(
                {
                    "domain": key,
                    "title": title,
                    "sample_rows": 50,
                    "pmrk_b64": base64.b64encode(sample_archive).decode("ascii"),
                    "meta": sample_meta.to_dict(),
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        benchmarks.append(
            {
                "domain": key,
                "title": title,
                "source_file": fname,
                "calibration_rows": len(cal_rows),
                "holdout_rows": len(hold_rows),
                "baselines": base.to_dict(),
                "pressmark": meta.to_dict(),
                "pmrk_file": f"data/{pmrk_path.name}",
            }
        )

    (OUT_DIR / "benchmarks.json").write_text(json.dumps({"domains": benchmarks}, indent=2), encoding="utf-8")

    epochs = run_multi_epoch_simulation(DATA_DIR, timeout_sec=3.0)
    (OUT_DIR / "epochs.json").write_text(
        json.dumps({"epochs": [e.to_dict() for e in epochs]}, indent=2),
        encoding="utf-8",
    )
    print(f"Exported {len(benchmarks)} domain benchmarks and {len(epochs)} epochs to {OUT_DIR}")


if __name__ == "__main__":
    main()
