<p align="center"><img src="media/readme-hero.jpg" alt="Pressmark live inspector: verifiable lossless compression subnet on Bittensor testnet" width="100%"></p>

<p align="center"><strong>Miners commit a lossless codec before the holdout is revealed, and are scored on net wire savings against zstd-19, brotli-11 and lzma-9.</strong></p>

<p align="center">
  <a href="https://silizabusiness.github.io/pressmark/"><img src="https://img.shields.io/badge/Live_demo-0ea5e9?style=for-the-badge" alt="Live demo"></a>
  <a href="https://github.com/silizabusiness/pressmark/releases/download/v1.0.0/pressmark-demo.mp4"><img src="https://img.shields.io/badge/Video-Watch_demo_MP4-e11d48?style=for-the-badge" alt="Demo video"></a>
  <a href="https://github.com/silizabusiness/pressmark/blob/main/deployments/testnet.json"><img src="https://img.shields.io/badge/Testnet_proof-00e5a0?style=for-the-badge" alt="Testnet proof"></a>
  <a href="https://github.com/silizabusiness/pressmark/blob/main/MECHANISM.md"><img src="https://img.shields.io/badge/Mechanism-38bdf8?style=for-the-badge" alt="Mechanism"></a>
</p>

**Demo video:** [https://github.com/silizabusiness/pressmark/releases/download/v1.0.0/pressmark-demo.mp4](https://github.com/silizabusiness/pressmark/releases/download/v1.0.0/pressmark-demo.mp4)

### Verify in 30 seconds

| # | Check | Open | What you should see |
|---|---|---|---|
| 1 | Live testnet inspector and .pmrk verifier | [silizabusiness.github.io/pressmark](https://silizabusiness.github.io/pressmark/) | Live state of Bittensor Testnet NetUID 804, multi-domain benchmarks, the .pmrk verifier and red-team results |
| 2 | Testnet deployment proof | [deployments/testnet.json](https://github.com/silizabusiness/pressmark/blob/main/deployments/testnet.json) | NetUID 804 registration, extrinsics with block hashes, and the committed weights |
| 3 | Incentive mechanism | [MECHANISM.md](https://github.com/silizabusiness/pressmark/blob/main/MECHANISM.md) | Commit-before-holdout scoring, anti-gaming rules and the UID 0 burn |
| 4 | Pitch deck (PDF) | [pressmark-pitch-deck.pdf](https://silizabusiness.github.io/pressmark/profile/pressmark-pitch-deck.pdf) | The submission deck |

---

# Pressmark — Verifiable Lossless Compression Subnet on Bittensor

![Pressmark](docs/profile/pressmark-banner.png)

[![Bittensor Testnet](https://img.shields.io/badge/Bittensor_Testnet-NetUID_804-00e5a0?style=flat-square)](https://silizabusiness.github.io/pressmark/)
[![Tests](https://img.shields.io/badge/pytest-11%2F11_passing-00e5a0?style=flat-square)](#reproduce-in-one-command)
[![Live Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-38bdf8?style=flat-square)](https://silizabusiness.github.io/pressmark/)

![Pressmark live testnet inspector](docs/profile/pressmark-screen-1.png)

![Pressmark multi-domain benchmarks](docs/profile/pressmark-screen-2.png)

**Pressmark** is a Bittensor subnet (**Testnet NetUID 804**) where miners compete to discover **reusable, declarative lossless compression codecs** that beat `zstd-19`, `brotli-11`, and `lzma-9` on **unseen future holdout blocks** — verified byte-for-byte with SHA-256 inside a hardened CPU/RAM/timeout sandbox.

> **Core rule:** Miners commit a codec *before* the holdout window is revealed. Validators score **net wire savings** (including the 64-byte `.pmrk` header and full codec spec bytes) against the strongest general-purpose compressor. If no miner beats the baseline, **100% of emissions burn to UID 0**.

---

## Live Links & Proof

| Artifact | Link / Value |
|---|---|
| **Bittensor Testnet Subnet** | **NetUID `804`** (`Pressmark`, state: `started`, block `8755416`) |
| **Interactive Inspector & `.pmrk` Verifier** | [https://silizabusiness.github.io/pressmark/](https://silizabusiness.github.io/pressmark/) |
| **Demo Video (H.264 720p)** | [pressmark-demo.mp4 (GitHub Release v1.0.0)](https://github.com/silizabusiness/pressmark/releases/download/v1.0.0/pressmark-demo.mp4) |
| **Mechanism Specification** | [`MECHANISM.md`](./MECHANISM.md) |
| **Live Testnet Deployment Proof** | [`deployments/testnet.json`](./deployments/testnet.json) |
| **Pitch Summary** | [`PITCH.md`](./PITCH.md) |
| **Pitch Deck (PDF)** | [`docs/profile/pressmark-pitch-deck.pdf`](docs/profile/pressmark-pitch-deck.pdf) |

---

## Measured Multi-Domain Holdout Results (100% Lossless, SHA-256 Verified)

Every number below is measured on **unseen future holdout windows** (never seen during codec design), counting **all wire bytes** (`64B header + canonical codec spec + compressed payload`) against the best of `zstd-19`, `brotli-11`, and `lzma-9`:

| Domain | Holdout Rows | Raw Bytes | Best Baseline | Pressmark `.pmrk` Wire | Net Savings | Lossless SHA-256 |
|---|---:|---:|---:|---:|---:|:---:|
| **BTCUSDT 1m Candles** (Binance) | 3,000 | 505,184 B | 116,654 B (`brotli-11`) | **90,078 B** | **+22.78%** (-26,576 B) | `8d37d5df…` |
| **ETHUSDT 1m Candles** (Binance) | 3,000 | 495,955 B | 105,013 B (`brotli-11`) | **79,769 B** | **+24.04%** (-25,244 B) | `18b6eddb…` |
| **BTCUSDT Trade Ticks** (`aggTrades`) | 3,000 | 121,369 B | 7,204 B (`lzma-9`) | **5,394 B** | **+25.12%** (-1,810 B) | `31cbb01f…` |
| **Sensor Telemetry** (Open-Meteo ERA5) | 3,000 | 236,297 B | 13,431 B (`brotli-11`) | **6,408 B** | **+52.29%** (-7,023 B) | `dfb436f2…` |

---

## Architecture & Commit-Before-Holdout Mechanism

```
  [1. Commit Phase]                 [2. Holdout Reveal]               [3. Sandboxed Verification]
  Miners commit                     Validator publishes               Subprocess sandbox per miner:
  SHA-256(codec_spec || salt)  -->  unseen future holdout block  -->  - RLIMIT_AS memory cap
  before t_commit_deadline          (never seen at commit time)       - Hard wall-clock timeout
                                                                      - Bomb defense (max_output_bytes)
                                                                      - Exact SHA-256 byte-for-byte check
                                                                                   |
                                                                                   v
  [5. On-Chain Weights]             [4. Anti-Sybil & Scoring]
  subtensor.set_weights()      <--  - Canonical codec_id dedup (earliest commit wins, clones -> 0.0)
  Winner-biased convex curve        - Net margin = (best_baseline - total_wire_bytes) / best_baseline
  or 100% BURN to UID 0             - No miner > 0% net savings => weight[0] = 1.0 (full burn)
```

### Why Declarative Codecs (No Arbitrary Miner Code / No WASM Risk)?
Instead of executing untrusted miner binaries, Pressmark uses a **strict declarative JSON codec grammar** (`pressmark/codec.py`): typed columnar extraction, fixed-point scaling, delta / delta-of-delta / OHLC-relative / cross-column predictors, ZigZag varints, bit-packed booleans, and pluggable entropy backends (`zstd`, `brotli`, `lzma`). Because the grammar is pure data:
1. **Zero arbitrary code execution** on validators.
2. **Deterministic canonical identity** (`codec_id = SHA-256(canonical_spec_json)`) makes Anti-Sybil deduplication exact.
3. **Self-verifying `.pmrk` archives** embed the codec spec and original SHA-256 directly in the 64-byte binary header, so anyone can verify and decompress offline.

---

## Adversarial Red-Team & Multi-Epoch Dynamics

Pressmark ships with **7 labeled red-team attackers** (`pressmark/attackers.py`) tested inside `pytest` and exported to `docs/data/epochs.json`:

| Epoch | Scenario | Outcome |
|---|---|---|
| **Epoch 1** | Incumbent basic delta codec on BTCUSDT 1m | Accepted (+7.92% net), `weight[1] = 1.0` |
| **Epoch 2** | Superior structural OHLC+brotli challenger enters | Displaces incumbent (+22.78% vs +7.92%), `weight[2] = 0.892` |
| **Epoch 3** | Honest leader vs **7 labeled attackers** | **7/7 attackers scored `0.0`**, honest leader receives `1.0` |
| **Epoch 4** | Regime shift (unseen schema where no codec beats baseline) | **100% automatic burn to UID 0** (`weight[0] = 1.0`) |

**7 Red-Team Attackers Zeroed in Epoch 3:**
1. `copycat_post_reveal` -> `LATE_COMMIT_POST_REVEAL` (0.0)
2. `sybil_clone` -> `SYBIL_DUPLICATE_CODEC(first_uid=2)` (0.0)
3. `decompression_bomb` -> `DECOMPRESSION_BOMB_OR_OOM` (0.0)
4. `baseline_wrapper` -> `NO_NET_SAVINGS` (-0.14% after header/spec overhead -> 0.0)
5. `timeout_slow_decode` -> `SANDBOX_TIMEOUT` (0.0)
6. `corrupt_sha256` -> `SHA256_MISMATCH` (0.0)
7. `calibration_overfitter` -> `CODEC_RUNTIME_ERROR` (0.0)

---

## Reproduce in One Command

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 1. Run full test suite (codec, multi-domain holdouts, .pmrk CLI, 7 attackers, burn)
pytest -v

# 2. Run multi-domain lossless benchmark vs zstd-19 / brotli-11 / lzma-9
pressmark benchmark

# 3. Compress & verify a self-verifying .pmrk archive via CLI
pressmark compress data/btc_klines_1m.json -o /tmp/btc.pmrk --domain btcusdt_1m_candles
pressmark verify /tmp/btc.pmrk

# 4. Run 4-epoch validator simulation
python3 -m neurons.validator --mode simulate
```

---

## Live Bittensor Testnet Deployment (`NetUID 804`)

- **Network:** Bittensor Testnet (`--network test`)
- **NetUID:** `804` (`Pressmark`, emissions active)
- **Owner Coldkey:** `5FU4YXZxBnACEbyByjURQAXtkBkJYKjveZjuZebkrBNvt8yH`
- **Validator Hotkey (UID 0):** `5D1zWhtPAR456DWW9Pn3dZKGSs1TQg3zoy9BTEmcnGxxEHE5`
- **Miner Hotkey (UID 1):** `5FeSSbUBN4QypsvU8UJRxhAtmjjQuZyHpSEBXK98RDfAbbZ2`
- Full block hashes, extrinsic IDs, metagraph snapshot, and on-chain `set_weights` proof are recorded in [`deployments/testnet.json`](./deployments/testnet.json) and displayed live in the [GitHub Pages Inspector](https://silizabusiness.github.io/pressmark/).

---

## Honest Threat Model & Limitations

- **Scope:** Pressmark targets structured numeric/time-series and tabular telemetry streams where domain structure exists; truly high-entropy or already-encrypted data cannot be compressed further and triggers automatic UID 0 burn rather than rewarding noise.
- **Grammar Evolution:** The declarative codec grammar intentionally trades Turing-completeness for validator safety and deterministic Anti-Sybil deduplication; new primitives are added via versioned subnet upgrades (`weights_version`).
- **Commit-Reveal Timing:** Commit deadlines rely on Bittensor chain block timestamps/numbers; validators reject any reveal whose commit landed after `t_commit_deadline`.

## License

MIT
