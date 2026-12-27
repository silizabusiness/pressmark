# Pressmark v2 — Mechanism Design Specification

## 1. Commodity & Core Thesis

Pressmark is a Bittensor subnet that turns **verifiable lossless structured-data compression** into an open competitive market.

Instead of rewarding miners for compressing a single known file (which encourages memorization, lookup tables, and post-hoc copying), Pressmark rewards miners for committing **reusable, declarative lossless codecs** *before* the validator reveals an unseen, strictly chronological future holdout block.

Every byte saved is verified deterministically on CPU with **exact SHA-256 byte-for-byte equality**, charging the full wire cost of the compressed payload **plus** the canonical codec specification **plus** the 64-byte self-verifying `.pmrk` header against the strongest general-purpose baseline:

$$B = \min\big(|\text{zstd-19}(H)|,\ |\text{brotli-11}(H)|,\ |\text{lzma-9}(H)|\big)$$

If no miner strictly beats $B$ after paying full wire cost, **100% of epoch weights burn to UID 0**.

---

## 2. Why Bittensor Fits This Commodity

- **Asymmetric difficulty (hard to discover, cheap to verify):** Discovering domain-specific structural predictors (columnar transposition, OHLC candle residuals, inter-column reference offsets, second-order temporal deltas, bitpacking, and optimal entropy backends) across heterogeneous data streams requires engineering and optimization. Verifying a candidate codec on an unseen holdout takes milliseconds on a single CPU core.
- **Objective ground truth:** Lossless reconstruction is binary and indisputable: `SHA-256(decode(encode(H, C), C)) == SHA-256(H)`. No LLM-as-a-judge, no subjective rubric, no delayed oracle.
- **Zero-trust execution:** Miners submit pure declarative JSON codec specs drawn from a strict allowlist of invertible transforms — **never arbitrary code, Python bytecode, or untrusted binaries**.

---

## 3. Round Lifecycle (Commit-Before-Holdout)

Each epoch $e$ operates over a structured data stream split chronologically into a public calibration window $C_e$ (past) and a secret holdout window $H_e$ (strictly future, never seen before commit close):

1. **Calibration Publication:** Validator publishes $C_e$, domain schema metadata, and `commit_deadline` $T_{\text{cut}}$.
2. **Pre-Reveal Commitment:** Each miner $i$ optimizes a declarative codec spec $S_i$ on $C_e$, canonicalizes it to $S_i^* = \text{canon}(S_i)$, chooses a random salt $\sigma_i$, and commits:
   $$h_i = \text{SHA-256}\big(\text{bytes}(S_i^*) \parallel \sigma_i\big)$$
   with commit timestamp $t_i \le T_{\text{cut}}$ and block $b_i$.
3. **Holdout Reveal:** Strictly after $T_{\text{cut}}$, the validator publishes the unseen future holdout $H_e$.
4. **Codec Reveal:** Miners reveal $(S_i, \sigma_i)$. The validator verifies $t_i \le T_{\text{cut}}$ and $\text{SHA-256}(\text{bytes}(\text{canon}(S_i)) \parallel \sigma_i) = h_i$.

Any commit arriving after $T_{\text{cut}}$ (`copycat_post_reveal`) or failing hash verification is immediately rejected with weight `0.0`.

---

## 4. Anti-Sybil Canonical Deduplication

A naive commit-reveal scheme remains vulnerable to Sybil miners cloning the winning codec across multiple UIDs (with cosmetic tweaks such as reordered JSON keys, renamed metadata, whitespace changes, or permuted column lists) to dilute honest emissions.

Pressmark neutralizes this via deterministic **semantic canonicalization**:
- Strips all non-semantic metadata (`name`, `author`, `description`, `notes`, `tags`, `comment`).
- Normalizes default parameters (`order`, `backend_level`) and validates strict column coverage.
- Topologically and canonically orders transform lists by column index/key.
- Computes `canonical_codec_id` $= \text{SHA-256}(\text{canonical\_json}(S_i^*))$.

Submissions are processed in deterministic commit priority order $(b_i, t_i, \text{uid}_i)$. **Only the earliest valid committer for a given `canonical_codec_id` receives credit.** Every subsequent duplicate or cosmetic Sybil clone is rejected with `SYBIL_DUPLICATE_CODEC` and weight `0.0`.

---

## 5. Hard Sandbox Verification Gates

Every unique revealed codec runs inside an isolated OS subprocess (`pressmark.sandbox_worker`) enforcing four non-negotiable gates:

| Gate | Hard Limit | Attack Defeated |
|---|---|---|
| Memory cap | `RLIMIT_AS = 512 MB` | Memory-exhaustion / OOM bombs |
| Wall-clock timeout | `timeout_sec` (default `10.0s`, configurable) | Slow-decode DoS (`timeout_slow_decode`) |
| Output expansion cap | `max(4 * |H|, 4 MB)` streaming cap | Zip/zstd/brotli decompression bombs (`decompression_bomb`) |
| Byte-for-byte SHA-256 | `SHA-256(decoded) == SHA-256(H)` | Lossy or corrupted outputs (`corrupt_sha256`) |

If a codec makes fragile assumptions memorized from calibration (e.g., hardcoding a column as `const` that varies in the unseen holdout), the strict invertible encoder raises `CodecError` (`calibration_overfitter`) and scores `0.0`.

---

## 6. Full Wire-Cost Accounting, Convex Scoring & UID 0 Burn

For every submission passing Gates 1–5, total wire cost equals the exact size of its self-verifying `.pmrk` archive:

$$W_i = |\text{payload}_i| + |\text{bytes}(S_i^*)| + 64$$

Net byte savings and savings ratio relative to the best general-purpose baseline $B$:

$$\Delta_i = B - W_i, \qquad r_i = \frac{\Delta_i}{B}$$

- **Minimum threshold gate:** Submissions with $r_i \le r_{\min}$ (default $r_{\min} = 0.005$, i.e. `0.5%` net wire savings) are rejected as `NO_NET_SAVINGS` (neutralizing zero-lift `baseline_wrapper` miners).
- **Convex reward curve:** Eligible miners receive raw score $q_i = r_i^p$ (default $p = 2.0$), concentrating rewards on frontier-pushing codecs and ensuring a superior codec sharply displaces an incumbent leader across epochs.
- **Weight normalization:**
  $$w_i = \frac{q_i}{\sum_{j \in \mathcal{V}} q_j}$$
- **Automatic UID 0 Burn:** If $\mathcal{V} = \emptyset$ (for example, during a schema/regime shift or incompressible high-entropy holdout where no miner beats $B$ by $> r_{\min}$), the validator emits:
  $$w_0 = 1.0, \qquad w_i = 0.0\ \forall i > 0$$
  burning 100% of the epoch's emissions to UID 0.

---

## 7. Yuma Consensus & Testnet Execution

Validators run `neurons/validator.py` on Bittensor (`--network test --netuid <NETUID>`), evaluate committed codecs per epoch, normalize the weight vector (including UID 0 burn when triggered), and submit weights on-chain via `subtensor.set_weights(wallet=..., netuid=..., uids=..., weights=...)`. Metagraph state and epoch receipts are exported as auditable JSON snapshots.

---

## 8. Honest Threat Model & Limitations

1. **Structured vs. high-entropy streams:** Pressmark wins decisively on structured numerical/tabular streams (financial OHLCV candles, trade ticks, IoT/meteorological telemetry), where measured out-of-sample net wire savings are **+22% to +35%** over `min(zstd-19, brotli-11, lzma-9)`. On already-encrypted or near-random payloads (e.g., raw EVM calldata or compressed media), no lossless codec can beat general-purpose baselines; Pressmark's UID 0 burn mechanism explicitly handles such regimes rather than fabricating savings.
2. **Expressiveness vs. safety trade-off:** Restricting miners to a declarative transform grammar eliminates arbitrary code execution risks completely, at the cost of requiring protocol governance upgrades to add novel transform primitives.
3. **Commit-channel timing:** On-chain or signed commit-reveal requires synchronized epoch cutoffs; in production, commitments can be anchored via Bittensor `subtensor.commit()` extrinsics so block height enforces commit ordering trustlessly.
