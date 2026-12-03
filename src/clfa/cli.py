from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .audit import new_evidence_id, write_audit_record
from .contract import (
    ContractError,
    contract_redaction_key,
    create_contract,
    load_contract,
    write_contract,
)
from .core import (
    CancelledError,
    LimitError,
    ScopeError,
    build_manifest,
    compare_manifests,
    load_manifest,
    scan,
    validate_scope,
    write_manifest,
)
from .privacy import (
    PrivacyError,
    create_redaction_key,
    load_redaction_key,
    path_encoder,
    write_redaction_key,
)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="clfa",
        description="Task-scoped local read-only file inventory and comparison.",
    )
    sub = root.add_subparsers(dest="command", required=True)

    privacy = sub.add_parser("create-redaction-key", help="Create a reusable private path key.")
    privacy.add_argument("--output", required=True, type=Path)

    contract = sub.add_parser("create-contract", help="Create a checksummed task contract.")
    contract.add_argument("source", type=Path, help="One explicitly authorised source directory.")
    contract.add_argument("--output", required=True, type=Path, help="Contract JSON outside source.")
    contract.add_argument("--task-id", required=True, help="Task identifier.")
    contract.add_argument("--valid-hours", type=float, default=24.0, help="Validity window (default: 24).")
    contract.add_argument("--max-files", type=int, default=100_000)
    contract.add_argument("--max-bytes-read", type=int, default=100 * 1024**3)
    contract.add_argument(
        "--hash", action="store_true", help="Authorise content reads for SHA-256 only."
    )
    contract.add_argument(
        "--path-mode", choices=("relative", "tokenized"), default="relative"
    )
    contract.add_argument(
        "--redaction-key", type=Path, help="Required for tokenized path mode."
    )

    inventory = sub.add_parser("inventory", help="Run an inventory authorised by a contract.")
    inventory.add_argument("contract", type=Path, help="Checksummed task-contract JSON.")
    inventory.add_argument("--output", required=True, type=Path, help="Output directory outside source.")

    compare = sub.add_parser("compare", help="Compare two previously generated JSON manifests.")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    compare.add_argument("--output", required=True, type=Path)
    return root


def run_create_redaction_key(args: argparse.Namespace) -> int:
    payload = create_redaction_key()
    path = write_redaction_key(payload, args.output)
    print(json.dumps({
        "redaction_key": str(path),
        "fingerprint_sha256": payload["fingerprint_sha256"],
    }))
    return 0


def run_create_contract(args: argparse.Namespace) -> int:
    if args.valid_hours <= 0:
        raise ContractError("valid-hours must be greater than zero.")
    source, _ = validate_scope(args.source, args.output.parent)
    if args.path_mode == "tokenized" and args.redaction_key is None:
        raise PrivacyError("--redaction-key is required when --path-mode tokenized is used.")
    if args.path_mode == "relative" and args.redaction_key is not None:
        raise PrivacyError("--redaction-key is only valid with --path-mode tokenized.")
    redaction_key = load_redaction_key(args.redaction_key) if args.redaction_key else None
    contract = create_contract(
        task_id=args.task_id,
        source_root=source,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=args.valid_hours),
        hash_files=args.hash,
        max_files=args.max_files,
        max_bytes_read=args.max_bytes_read,
        path_mode=args.path_mode,
        redaction_key=redaction_key,
    )
    path = write_contract(contract, args.output)
    print(json.dumps({
        "contract": str(path),
        "task_id": contract["task_id"],
        "expires_utc": contract["expires_utc"],
        "checksum_sha256": contract["checksum_sha256"],
    }))
    return 0


def run_inventory(args: argparse.Namespace) -> int:
    output = args.output.expanduser().resolve(strict=False)
    evidence_id = new_evidence_id()
    contract: dict | None = None
    source: Path | None = None
    output_is_safe = False
    try:
        contract = load_contract(args.contract)
        source, output = validate_scope(Path(contract["source_root"]), output)
        output_is_safe = True
        limits = contract["limits"]
        hash_files = contract["permissions"]["read_file_content_for_sha256"]
        privacy = contract["path_privacy"]
        redaction_key = contract_redaction_key(contract)
        progress: dict = {}
        checkpoint_path = output / "hash-checkpoint.json" if hash_files else None
        records, warnings = scan(
            source,
            hash_files=hash_files,
            max_files=limits["max_files"],
            max_bytes_read=limits["max_bytes_read"],
            cancel_path=output / "CANCEL",
            path_transform=path_encoder(privacy["mode"], redaction_key),
            checkpoint_path=checkpoint_path,
            checkpoint_contract_checksum=contract["checksum_sha256"] if hash_files else None,
            progress=progress,
        )
        manifest = build_manifest(
            contract["task_id"],
            source,
            records,
            warnings,
            contract_checksum_sha256=contract["checksum_sha256"],
            evidence_id=evidence_id,
            path_mode=privacy["mode"],
            path_key_fingerprint_sha256=privacy["key_fingerprint_sha256"],
            runtime_stats=progress,
        )
        json_path, csv_path = write_manifest(manifest, output)
        audit_path = write_audit_record(
            output,
            evidence_id=evidence_id,
            task_id=contract["task_id"],
            contract_checksum_sha256=contract["checksum_sha256"],
            source_root_label=source.name,
            status="completed" if manifest["summary"]["errors"] == 0 else "completed-with-errors",
            result=manifest["summary"],
        )
        print(json.dumps({
            "manifest": str(json_path),
            "csv": str(csv_path),
            "audit": str(audit_path),
            "checkpoint": str(checkpoint_path) if checkpoint_path else None,
            "evidence_id": evidence_id,
            **manifest["summary"],
        }))
        return 0 if manifest["summary"]["errors"] == 0 else 2
    except Exception as error:
        if output_is_safe:
            write_audit_record(
                output,
                evidence_id=evidence_id,
                task_id=contract.get("task_id") if contract else None,
                contract_checksum_sha256=contract.get("checksum_sha256") if contract else None,
                source_root_label=source.name if source else None,
                status="cancelled" if isinstance(error, CancelledError) else "blocked",
                error_type=type(error).__name__,
            )
        raise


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
        if args.command == "create-redaction-key":
            code = run_create_redaction_key(args)
        elif args.command == "create-contract":
            code = run_create_contract(args)
        elif args.command == "inventory":
            code = run_inventory(args)
        else:
            code = run_compare(args)
    except (
        ContractError,
        PrivacyError,
        ScopeError,
        LimitError,
        CancelledError,
        ValueError,
        OSError,
    ) as error:
        print(f"error: {error}", file=sys.stderr)
        code = 1
    raise SystemExit(code)


if __name__ == "__main__":
    main()

