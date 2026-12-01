from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def new_evidence_id() -> str:
    return f"EV-{uuid.uuid4()}"


def write_audit_record(
    output_dir: Path,
    *,
    evidence_id: str,
    task_id: str | None,
    contract_checksum_sha256: str | None,
    source_root_label: str | None,
    status: str,
    result: dict | None = None,
    error_type: str | None = None,
) -> Path:
    """Write a path-minimised evidence record outside the authorised source."""
    output_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "schema_version": "1.0",
        "evidence_id": evidence_id,
        "created_utc": utc_now(),
        "task_id": task_id,
        "contract_checksum_sha256": contract_checksum_sha256,
        "source_root_label": source_root_label,
        "status": status,
        "result": result,
        "error_type": error_type,
        "read_only_source": True,
        "network_used": False,
    }
    path = output_dir / "audit.json"
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path

