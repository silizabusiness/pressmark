# Pressmark — Pitch Summary (2026 Bittensor Global Hackathon, Track 1)

## 1. The Problem
Data-intensive industries (exchanges, IoT/telemetry fleets, scientific archives, AI data lakes) store petabytes of structured time-series data using general-purpose compressors (`zstd`, `brotli`, `lzma`) that leave **20%–55% of lossless compression on the table**. Hand-crafting domain-specific lossless codecs is expensive, fragile, and rarely maintained as data schemas evolve.

## 2. The Solution: Pressmark (Bittensor Testnet NetUID 804)
Pressmark turns lossless codec discovery into a **permissionless, objectively verifiable Bittensor market**:
- Miners commit a **reusable declarative codec** *before* the validator reveals an unseen future holdout block (**commit-before-holdout**).
- Validators verify **exact SHA-256 byte-for-byte reconstruction** inside a memory-, time-, and output-capped sandbox.
- Miners are paid **strictly for net wire savings** (counting the 64-byte `.pmrk` header and codec spec bytes) above the best of `zstd-19`, `brotli-11`, and `lzma-9`.
- If no miner beats the baseline, **100% of emissions burn to UID 0**.

## 3. Why It Wins on Mechanism Design (30% of Rubric)
- **Zero subjective judging:** Either `SHA-256(decode(payload)) == SHA-256(raw)` and `wire_bytes < best_baseline`, or score is `0.0`.
- **Anti-Copycat & Anti-Overfit:** Commit-before-holdout prevents post-reveal copying and per-file memorization.
- **Exact Anti-Sybil:** Canonical `codec_id = SHA-256(canonical_spec_json)` awards credit only to the earliest committer; identical Sybil clones score `0.0`.
- **Hardened Sandbox:** Decompression bombs, timeouts, OOMs, and corrupted outputs are deterministically zeroed.
- **Automatic UID 0 Burn:** Regime shifts or incompressible streams never leak emissions to useless miners.

## 4. Real Measured Results (100% CPU, 0 € Cost, Reproducible)
- **BTCUSDT 1m Candles (Binance):** `+22.78%` net wire savings vs `brotli-11` (90,078 B vs 116,654 B)
- **ETHUSDT 1m Candles (Binance):** `+24.04%` net wire savings vs `brotli-11` (79,769 B vs 105,013 B)
- **BTCUSDT Trade Ticks (`aggTrades`):** `+25.12%` net wire savings vs `lzma-9` (5,394 B vs 7,204 B)
- **Meteorological Telemetry (Open-Meteo ERA5):** `+52.29%` net wire savings vs `brotli-11` (6,408 B vs 13,431 B)
- **7/7 labeled red-team attackers scored `0.0`**, **11/11 `pytest` passing**, and **live Bittensor Testnet NetUID 804** deployed with on-chain identity, stake, and weight submission.

## 5. Immediate Utility & Path to Production
Every winning codec emits standalone, self-verifying **`.pmrk` archives** usable today via the `pressmark` CLI (`pressmark compress` / `pressmark verify`) and inspectable in 1 click inside our browser verifier at [https://silizabusiness.github.io/pressmark/](https://silizabusiness.github.io/pressmark/).
