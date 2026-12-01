from __future__ import annotations

import csv
import hashlib
import json
import os
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


SCHEMA_VERSION = "1.0"


class ScopeError(ValueError):
    """Raised when a request would escape the task's declared read-only scope."""


@dataclass(frozen=True)
class FileRecord:
    relative_path: str
    kind: str
    size_bytes: int | None
    modified_utc: str | None
    extension: str
    sha256: str | None
    error: str | None = None


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _resolved(path: Path) -> Path:
    return path.expanduser().resolve(strict=False)


def is_within(candidate: Path, parent: Path) -> bool:
    try:
        _resolved(candidate).relative_to(_resolved(parent))
        return True
    except ValueError:
        return False


def validate_scope(root: Path, output_dir: Path) -> tuple[Path, Path]:
    root = _resolved(root)
    output_dir = _resolved(output_dir)
    if not root.exists() or not root.is_dir():
        raise ScopeError(f"Source root is not an existing directory: {root}")
    if root == output_dir or is_within(output_dir, root):
        raise ScopeError("Output directory must be outside the scanned source root.")
    return root, output_dir


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def scan(root: Path, *, hash_files: bool = False) -> tuple[list[FileRecord], list[str]]:
    """Inventory one root without following directory symlinks or changing source files."""
    records: list[FileRecord] = []
    warnings: list[str] = []

    def onerror(error: OSError) -> None:
        warnings.append(f"walk_error: {error}")

    for current, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=onerror):
        current_path = Path(current)

        symlink_dirs = [name for name in dirs if (current_path / name).is_symlink()]
        dirs[:] = sorted(name for name in dirs if name not in symlink_dirs)
        for name in sorted(symlink_dirs):
            path = current_path / name
            records.append(
                FileRecord(path.relative_to(root).as_posix(), "symlink", None, None, "", None)
            )

        for name in sorted(files):
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                records.append(FileRecord(relative, "symlink", None, None, path.suffix.lower(), None))
                continue
            try:
                stat = path.stat()
                modified = datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat().replace(
                    "+00:00", "Z"
                )
                digest = sha256_file(path) if hash_files else None
                records.append(
                    FileRecord(relative, "file", stat.st_size, modified, path.suffix.lower(), digest)
                )
            except (OSError, PermissionError) as error:
                records.append(
                    FileRecord(relative, "file", None, None, path.suffix.lower(), None, str(error))
                )
    return records, warnings


def duplicate_groups(records: Iterable[FileRecord]) -> list[dict]:
    groups: dict[tuple[str, int], list[str]] = defaultdict(list)
    for record in records:
        if record.kind == "file" and record.sha256 and record.size_bytes is not None:
            groups[(record.sha256, record.size_bytes)].append(record.relative_path)
    return [
        {"sha256": digest, "size_bytes": size, "paths": sorted(paths)}
        for (digest, size), paths in sorted(groups.items())
        if len(paths) > 1
    ]


def build_manifest(task_id: str, root: Path, records: list[FileRecord], warnings: list[str]) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "Controlled Local File Adapter",
        "tool_version": "0.1.0",
        "task_id": task_id,
        "created_utc": utc_now(),
        "source_root_label": root.name,
        "source_root_disclosure": "basename-only",
        "read_only": True,
        "records": [asdict(record) for record in records],
        "duplicate_groups": duplicate_groups(records),
        "warnings": warnings,
        "summary": {
            "records": len(records),
            "files": sum(record.kind == "file" for record in records),
            "symlinks_not_followed": sum(record.kind == "symlink" for record in records),
            "errors": sum(record.error is not None for record in records),
        },
    }


def write_manifest(manifest: dict, output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "manifest.json"
    csv_path = output_dir / "manifest.csv"
    json_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    fieldnames = [
        "relative_path",
        "kind",
        "size_bytes",
        "modified_utc",
        "extension",
        "sha256",
        "error",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(manifest["records"])
    return json_path, csv_path


def load_manifest(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != SCHEMA_VERSION or not isinstance(data.get("records"), list):
        raise ValueError(f"Unsupported or invalid manifest: {path}")
    return data


def compare_manifests(before: dict, after: dict) -> dict:
    old = {record["relative_path"]: record for record in before["records"]}
    new = {record["relative_path"]: record for record in after["records"]}
    shared = sorted(old.keys() & new.keys())

    changed: list[dict] = []
    unchanged: list[str] = []
    for path in shared:
        left, right = old[path], new[path]
        comparable = ["kind", "size_bytes"]
        if left.get("sha256") and right.get("sha256"):
            comparable.append("sha256")
        else:
            comparable.append("modified_utc")
        if any(left.get(key) != right.get(key) for key in comparable):
            changed.append({"relative_path": path, "before": left, "after": right})
        else:
            unchanged.append(path)

    return {
        "schema_version": SCHEMA_VERSION,
        "created_utc": utc_now(),
        "read_only": True,
        "before_task_id": before.get("task_id"),
        "after_task_id": after.get("task_id"),
        "only_in_before": sorted(old.keys() - new.keys()),
        "only_in_after": sorted(new.keys() - old.keys()),
        "changed": changed,
        "unchanged": unchanged,
        "summary": {
            "only_in_before": len(old.keys() - new.keys()),
            "only_in_after": len(new.keys() - old.keys()),
            "changed": len(changed),
            "unchanged": len(unchanged),
        },
    }

