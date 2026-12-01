from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import (
    ScopeError,
    build_manifest,
    compare_manifests,
    load_manifest,
    scan,
    validate_scope,
    write_manifest,
)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="clfa",
        description="Task-scoped local read-only file inventory and comparison.",
    )
    sub = root.add_subparsers(dest="command", required=True)

    inventory = sub.add_parser("inventory", help="Create JSON and CSV inventory manifests.")
    inventory.add_argument("source", type=Path, help="One explicitly authorised source directory.")
    inventory.add_argument("--output", required=True, type=Path, help="Output directory outside source.")
    inventory.add_argument("--task-id", required=True, help="Task identifier recorded in the manifest.")
    inventory.add_argument(
        "--hash", action="store_true", help="Read file bytes to calculate SHA-256 and duplicates."
    )

    compare = sub.add_parser("compare", help="Compare two previously generated JSON manifests.")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    compare.add_argument("--output", required=True, type=Path)
    return root


def run_inventory(args: argparse.Namespace) -> int:
    source, output = validate_scope(args.source, args.output)
    records, warnings = scan(source, hash_files=args.hash)
    manifest = build_manifest(args.task_id, source, records, warnings)
    json_path, csv_path = write_manifest(manifest, output)
    print(json.dumps({"manifest": str(json_path), "csv": str(csv_path), **manifest["summary"]}))
    return 0 if manifest["summary"]["errors"] == 0 else 2


def run_compare(args: argparse.Namespace) -> int:
    before = load_manifest(args.before)
    after = load_manifest(args.after)
    result = compare_manifests(before, after)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"comparison": str(args.output), **result["summary"]}))
    return 0


def main() -> None:
    args = parser().parse_args()
    try:
        code = run_inventory(args) if args.command == "inventory" else run_compare(args)
    except (ScopeError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        code = 1
    raise SystemExit(code)


if __name__ == "__main__":
    main()

