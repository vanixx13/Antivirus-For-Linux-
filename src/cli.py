"""Command-line interface for the ML Antivirus.

Usage:
    python -m src.cli scan <file|dir>
    python -m src.cli scan <file|dir> --api
    python -m src.cli train <data.csv>
    python -m src.cli quarantine list
    python -m src.cli quarantine restore <name>
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from .config import TRAINING_DATA, THREAT_THRESHOLD
from .detector import MalwareDetector
from .api_scanner import scan_with_external_api
from .quarantine import quarantine_file, list_quarantined, restore


def _print_scan_result(result: dict, show_api: bool = False) -> None:
    status = "THREAT" if result["is_threat"] else "clean"
    print(
        f"{result['file']}  [{status}]  "
        f"threat={result['threat_probability']:.3f}  "
        f"size={result['size']} bytes"
    )
    if show_api:
        api = scan_with_external_api(result["file"])
        if api:
            print(f"    VirusTotal: {api.to_dict()}")
        else:
            print("    VirusTotal: not available (no API key)")


def cmd_scan(args: argparse.Namespace) -> int:
    detector = MalwareDetector()
    target = Path(args.target)

    if not target.exists():
        print(f"Error: {target} does not exist", file=sys.stderr)
        return 1

    if target.is_file():
        result = detector.scan_file(target)
        _print_scan_result(result, show_api=args.api)
        if result["is_threat"] and args.quarantine:
            qpath = quarantine_file(
                target,
                reason="ml_threat",
                threat_probability=result["threat_probability"],
            )
            print(f"    Quarantined to: {qpath}")
        return 0 if not result["is_threat"] else 2

    results = detector.scan_directory(target, recursive=args.recursive)
    threats = [r for r in results if r["is_threat"]]
    print(f"Scanned {len(results)} files, {len(threats)} threats found\n")
    for r in results:
        _print_scan_result(r, show_api=args.api)

    if args.quarantine:
        for r in threats:
            qpath = quarantine_file(
                Path(r["file"]),
                reason="ml_threat",
                threat_probability=r["threat_probability"],
            )
            print(f"    Quarantined: {r['file']} -> {qpath}")

    return 2 if threats else 0


def cmd_train(args: argparse.Namespace) -> int:
    data_path = Path(args.data) if args.data else TRAINING_DATA
    if not data_path.exists():
        print(f"Error: training data not found: {data_path}", file=sys.stderr)
        return 1

    samples = []
    with open(data_path, newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            path = row.get("path") or row.get("file")
            label = int(row.get("label", "0"))
            if path:
                samples.append((path, label))

    detector = MalwareDetector()
    detector.train(samples)
    print(f"Trained on {len(samples)} samples. Model saved to {detector.model_path}")
    return 0


def cmd_quarantine_list(args: argparse.Namespace) -> int:
    entries = list_quarantined()
    if not entries:
        print("Quarantine is empty.")
        return 0
    for e in entries:
        print(
            f"{e.get('quarantined_name','?')}  "
            f"reason={e.get('reason','?')}  "
            f"prob={e.get('threat_probability','?')}  "
            f"original={e.get('original_path','?')}"
        )
    return 0


def cmd_quarantine_restore(args: argparse.Namespace) -> int:
    try:
        target = restore(args.name, args.destination)
        print(f"Restored to: {target}")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ml-antivirus",
        description="ML-based malware detector with optional VirusTotal API.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a file or directory")
    p_scan.add_argument("target", help="File or directory to scan")
    p_scan.add_argument(
        "--api", action="store_true", help="Also check with VirusTotal API"
    )
    p_scan.add_argument(
        "--quarantine",
        action="store_true",
        help="Quarantine detected threats",
    )
    p_scan.add_argument(
        "--no-recursive",
        action="store_true",
        help="Do not recurse into subdirectories",
    )
    p_scan.set_defaults(func=cmd_scan, recursive=True)

    p_train = sub.add_parser("train", help="Train the ML model")
    p_train.add_argument("data", nargs="?", help="Path to training CSV (path,label)")
    p_train.set_defaults(func=cmd_train)

    p_q = sub.add_parser("quarantine", help="Manage quarantined files")
    q_sub = p_q.add_subparsers(dest="quarantine_cmd", required=True)
    p_ql = q_sub.add_parser("list", help="List quarantined files")
    p_ql.set_defaults(func=cmd_quarantine_list)
    p_qr = q_sub.add_parser("restore", help="Restore a quarantined file")
    p_qr.add_argument("name", help="Quarantined file name")
    p_qr.add_argument("destination", nargs="?", help="Restore destination")
    p_qr.set_defaults(func=cmd_quarantine_restore)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # Handle the --no-recursive flag (store_false override)
    if hasattr(args, "recursive") and args.no_recursive:
        args.recursive = False

    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
