"""Pressmark v2 Bittensor Subnet Miner.

Supports:
- Live Bittensor testnet mode: python -m neurons.miner --network test --netuid <ID> --wallet.name ... --wallet.hotkey ...
- Local dry-run inspection mode: python -m neurons.miner --dry-run --domain klines
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import time
from typing import Any, Dict

from pressmark.codec import (
    aggtrades_structural_spec,
    canonical_codec_id,
    klines_basic_spec,
    klines_structural_spec,
    weather_telemetry_spec,
)
from pressmark.mechanism import make_commit_hash

DOMAIN_SPECS: Dict[str, Dict[str, Any]] = {
    "klines_basic": klines_basic_spec("zstd", 19),
    "klines": klines_structural_spec("brotli", 11),
    "aggtrades": aggtrades_structural_spec("brotli", 11),
    "weather": weather_telemetry_spec("brotli", 11),
}


class PressmarkMiner:
    def __init__(self, domain: str = "klines", label: str = "pressmark-miner") -> None:
        if domain not in DOMAIN_SPECS:
            raise ValueError(f"Unknown domain {domain!r}; choose from {sorted(DOMAIN_SPECS)}")
        self.domain = domain
        self.label = label
        self.spec = DOMAIN_SPECS[domain]
        self._salts: Dict[int, str] = {}

    def commit(self, epoch: int) -> Dict[str, Any]:
        salt = self._salts.setdefault(epoch, secrets.token_hex(16))
        ch = make_commit_hash(self.spec, salt)
        return {
            "epoch": epoch,
            "label": self.label,
            "commit_hash": ch,
            "canonical_codec_id": canonical_codec_id(self.spec),
            "timestamp": time.time(),
        }

    def reveal(self, epoch: int) -> Dict[str, Any]:
        salt = self._salts.get(epoch)
        if salt is None:
            raise RuntimeError(f"No prior commitment recorded for epoch {epoch}")
        return {
            "epoch": epoch,
            "label": self.label,
            "spec": self.spec,
            "salt": salt,
        }


def run_live_miner(args: argparse.Namespace) -> int:
    import bittensor as bt
    from neurons.protocol import PressmarkCommitSynapse, PressmarkRevealSynapse

    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey, path=args.wallet_path)
    subtensor = bt.Subtensor(network=args.network)
    metagraph = subtensor.metagraph(netuid=args.netuid)
    miner = PressmarkMiner(domain=args.domain, label=args.label)

    if wallet.hotkey.ss58_address not in metagraph.hotkeys:
        print(f"ERROR: Hotkey {wallet.hotkey.ss58_address} is not registered on netuid {args.netuid}")
        return 1

    axon = bt.Axon(wallet=wallet, port=args.axon_port)

    def handle_commit(synapse: PressmarkCommitSynapse) -> PressmarkCommitSynapse:
        res = miner.commit(synapse.epoch)
        synapse.commit_hash = res["commit_hash"]
        synapse.miner_label = miner.label
        return synapse

    def handle_reveal(synapse: PressmarkRevealSynapse) -> PressmarkRevealSynapse:
        res = miner.reveal(synapse.epoch)
        synapse.codec_spec = res["spec"]
        synapse.salt = res["salt"]
        return synapse

    axon.attach(forward_fn=handle_commit).attach(forward_fn=handle_reveal)
    axon.serve(netuid=args.netuid, subtensor=subtensor)
    axon.start()
    print(
        f"Pressmark Miner live | network={args.network} netuid={args.netuid} "
        f"hotkey={wallet.hotkey.ss58_address} port={args.axon_port} domain={args.domain}"
    )

    try:
        steps = 0
        while args.max_steps == 0 or steps < args.max_steps:
            time.sleep(args.poll_interval)
            steps += 1
    except KeyboardInterrupt:
        pass
    finally:
        axon.stop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Pressmark v2 Bittensor Subnet Miner")
    p.add_argument("--network", default="test", help="Bittensor network (test, finney, local)")
    p.add_argument("--netuid", type=int, default=0, help="Subnet NetUID")
    p.add_argument("--wallet.name", dest="wallet_name", default="pressmark-owner")
    p.add_argument("--wallet.hotkey", dest="wallet_hotkey", default="miner")
    p.add_argument("--wallet.path", dest="wallet_path", default="~/.bittensor/wallets")
    p.add_argument("--axon.port", dest="axon_port", type=int, default=8091)
    p.add_argument("--domain", default="klines", choices=sorted(DOMAIN_SPECS))
    p.add_argument("--label", default="pressmark-miner")
    p.add_argument("--dry-run", action="store_true", help="Run local commit-reveal self-check without network")
    p.add_argument("--max-steps", type=int, default=0, help="Optional loop cap for automated runs")
    p.add_argument("--poll-interval", type=float, default=12.0)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.dry_run:
        m = PressmarkMiner(domain=args.domain, label=args.label)
        c = m.commit(epoch=1)
        r = m.reveal(epoch=1)
        verify_hash = hashlib.sha256(
            json.dumps(r["spec"], separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).hexdigest()
        print(json.dumps({"dry_run": True, "commit": c, "spec_keys_sha256": verify_hash}, indent=2))
        return 0
    return run_live_miner(args)


if __name__ == "__main__":
    raise SystemExit(main())
