"""Command line entry point for the wallet.dat recovery tool."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from app.windows import RecoveryEngine, WalletFile, WalletFormatError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wallet-dat-recovery",
        description="Offline Bitcoin wallet.dat recovery and repair tool",
    )
    parser.add_argument(
        "source",
        type=Path,
        help="path to the damaged wallet.dat file",
    )
    parser.add_argument(
        "output",
        type=Path,
        help="path for the repaired wallet.dat image",
    )
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=Path.cwd(),
        help="directory that both paths must stay inside",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="optional JSON report destination inside the base directory",
    )
    parser.add_argument(
        "--passphrase-file",
        type=Path,
        default=None,
        help="file holding a passphrase for key verification",
    )
    return parser


def run(args: argparse.Namespace) -> int:
    engine = RecoveryEngine(args.base_dir)
    try:
        report = engine.recover(args.source, args.output)
    except (OSError, WalletFormatError, ValueError) as exc:
        print("recovery failed: {0}".format(exc), file=sys.stderr)
        return 2

    if args.passphrase_file is not None:
        material = Path(args.passphrase_file).read_text(encoding="utf-8").strip()
        wallet = WalletFile.from_path(report.output and Path(report.output))
        verified = sum(1 for _ in engine.decrypt_records(wallet, material))
        report.keys_recovered = verified
        if verified == 0:
            report.warnings.append("no key record verified with the supplied passphrase")

    payload = report.to_dict()
    if args.report is not None:
        destination = (Path(args.base_dir) / args.report).resolve()
        root = Path(args.base_dir).resolve()
        if root != destination and root not in destination.parents:
            print("recovery failed: report path escapes base directory", file=sys.stderr)
            return 2
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
