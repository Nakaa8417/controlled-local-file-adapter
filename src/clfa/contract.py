from __future__ import annotations

import hashlib
import json
import base64
from datetime import datetime, timezone
from pathlib import Path

from .privacy import key_fingerprint


CONTRACT_SCHEMA_VERSION = "1.0"


class ContractError(ValueError):
    """Raised when a task contract is invalid, expired, or has been changed."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        raise ContractError("Expiry must include a timezone.")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ContractError("Invalid contract expiry timestamp.") from error
    if parsed.tzinfo is None:
        raise ContractError("Contract expiry must include a timezone.")
    return parsed.astimezone(timezone.utc)


def canonical_contract_bytes(contract: dict) -> bytes:
    payload = {key: value for key, value in contract.items() if key != "checksum_sha256"}
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def contract_checksum(contract: dict) -> str:
    return hashlib.sha256(canonical_contract_bytes(contract)).hexdigest()


def create_contract(
    *,
    task_id: str,
    source_root: Path,
    expires_at: datetime,
    hash_files: bool,
    max_files: int,
    max_bytes_read: int,
    path_mode: str = "relative",
    redaction_key: bytes | None = None,
) -> dict:
    source_root = source_root.expanduser().resolve(strict=True)
    if not source_root.is_dir():
        raise ContractError("The authorised source root must be a directory.")
    if not task_id.strip():
        raise ContractError("Task ID cannot be empty.")
    if expires_at.tzinfo is None:
        raise ContractError("Expiry must include a timezone.")
    if expires_at.astimezone(timezone.utc) <= _utc_now():
        raise ContractError("Contract expiry must be in the future.")
    if max_files < 1 or max_bytes_read < 0:
        raise ContractError("Limits must use max_files >= 1 and max_bytes_read >= 0.")
    if path_mode not in {"relative", "tokenized"}:
        raise ContractError("Path mode must be relative or tokenized.")
    if path_mode == "tokenized" and redaction_key is None:
        raise ContractError("Tokenized path mode requires a redaction key.")
    if redaction_key is not None and len(redaction_key) != 32:
        raise ContractError("Redaction key must contain 32 bytes.")

    contract = {
        "schema_version": CONTRACT_SCHEMA_VERSION,
        "tool": "Controlled Local File Adapter",
        "tool_version": "0.3.1",
        "task_id": task_id.strip(),
        "created_utc": _iso_utc(_utc_now()),
        "expires_utc": _iso_utc(expires_at),
        "operation": "read-only-inventory",
        "source_root": str(source_root),
        "permissions": {
            "read_metadata": True,
            "read_file_content_for_sha256": bool(hash_files),
            "follow_directory_symlinks": False,
            "write_source": False,
            "network": False,
        },
        "limits": {
            "max_files": max_files,
            "max_bytes_read": max_bytes_read,
        },
        "path_privacy": {
            "mode": path_mode,
            "key_base64": (
                base64.b64encode(redaction_key).decode("ascii")
                if path_mode == "tokenized" and redaction_key is not None
                else None
            ),
            "key_fingerprint_sha256": (
                key_fingerprint(redaction_key)
                if path_mode == "tokenized" and redaction_key is not None
                else None
            ),
        },
    }
    contract["checksum_sha256"] = contract_checksum(contract)
    return contract


def write_contract(contract: dict, path: Path) -> Path:
    path = path.expanduser().resolve(strict=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(contract, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def load_contract(path: Path, *, now: datetime | None = None) -> dict:
    contract = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(contract, dict):
        raise ContractError("Task contract must be a JSON object.")
    if contract.get("schema_version") != CONTRACT_SCHEMA_VERSION:
        raise ContractError("Unsupported task contract schema.")
    expected = contract.get("checksum_sha256")
    if not expected or expected != contract_checksum(contract):
        raise ContractError("Task contract checksum mismatch; the contract was changed.")
    if contract.get("operation") != "read-only-inventory":
        raise ContractError("Task contract operation is not authorised.")
    if not isinstance(contract.get("task_id"), str) or not contract["task_id"].strip():
        raise ContractError("Task contract ID is invalid.")
    if not isinstance(contract.get("source_root"), str) or not contract["source_root"]:
        raise ContractError("Task contract source root is invalid.")
    if not isinstance(contract.get("expires_utc"), str):
        raise ContractError("Task contract expiry is invalid.")

    permissions = contract.get("permissions", {})
    if permissions.get("write_source") is not False or permissions.get("network") is not False:
        raise ContractError("Task contract requests a forbidden capability.")
    if permissions.get("follow_directory_symlinks") is not False:
        raise ContractError("Directory symlink traversal is forbidden.")
    if permissions.get("read_metadata") is not True:
        raise ContractError("Metadata reading is not authorised.")

    current = (now or _utc_now()).astimezone(timezone.utc)
    if current >= _parse_utc(contract["expires_utc"]):
        raise ContractError("Task contract has expired.")

    limits = contract.get("limits", {})
    if not isinstance(limits.get("max_files"), int) or limits["max_files"] < 1:
        raise ContractError("Task contract max_files is invalid.")
    if not isinstance(limits.get("max_bytes_read"), int) or limits["max_bytes_read"] < 0:
        raise ContractError("Task contract max_bytes_read is invalid.")
    contract_redaction_key(contract)
    return contract


def contract_redaction_key(contract: dict) -> bytes | None:
    privacy = contract.get("path_privacy", {})
    mode = privacy.get("mode")
    if mode == "relative":
        if privacy.get("key_base64") is not None or privacy.get("key_fingerprint_sha256") is not None:
            raise ContractError("Relative path mode must not contain a redaction key.")
        return None
    if mode != "tokenized":
        raise ContractError("Task contract path mode is invalid.")
    try:
        key = base64.b64decode(privacy["key_base64"], validate=True)
    except (KeyError, ValueError) as error:
        raise ContractError("Task contract redaction key is invalid.") from error
    if len(key) != 32 or privacy.get("key_fingerprint_sha256") != key_fingerprint(key):
        raise ContractError("Task contract redaction key fingerprint mismatch.")
    return key

