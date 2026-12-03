from __future__ import annotations

import csv
import hashlib
import json
import os
import stat
import uuid
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable


SCHEMA_VERSION = "1.0"


class ScopeError(ValueError):
    """Raised when a request would escape the task's declared read-only scope."""


class LimitError(ValueError):
    """Raised before an authorised task limit would be exceeded."""


class CancelledError(RuntimeError):
    """Raised when the operator creates the task cancellation marker."""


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


def _check_cancel(cancel_path: Path | None) -> None:
    if cancel_path is not None and cancel_path.exists():
        raise CancelledError("Task cancelled by operator marker.")


def _is_linklike(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def _checkpoint_checksum(payload: dict) -> str:
    controlled = {key: value for key, value in payload.items() if key != "checksum_sha256"}
    encoded = json.dumps(
        controlled, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def load_checkpoint(path: Path, contract_checksum: str) -> dict:
    if not path.exists():
        return {
            "schema_version": "1.0",
            "contract_checksum_sha256": contract_checksum,
            "entries": {},
        }
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schema_version") != "1.0":
        raise ValueError("Invalid hashing checkpoint.")
    if payload.get("contract_checksum_sha256") != contract_checksum:
        raise ValueError("Hashing checkpoint belongs to a different task contract.")
    if payload.get("checksum_sha256") != _checkpoint_checksum(payload):
        raise ValueError("Hashing checkpoint checksum mismatch.")
    if not isinstance(payload.get("entries"), dict):
        raise ValueError("Hashing checkpoint entries are invalid.")
    return payload


def write_checkpoint(path: Path, payload: dict) -> None:
    payload["checksum_sha256"] = _checkpoint_checksum(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def sha256_file(
    path: Path,
    chunk_size: int = 1024 * 1024,
    *,
    cancel_path: Path | None = None,
    expected_size: int | None = None,
) -> str:
    digest = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode):
            raise OSError("Refusing to hash a non-regular file.")
        remaining = expected_size
        while remaining is None or remaining > 0:
            _check_cancel(cancel_path)
            read_size = chunk_size if remaining is None else min(chunk_size, remaining)
            chunk = stream.read(read_size)
            if not chunk:
                break
            digest.update(chunk)
            if remaining is not None:
                remaining -= len(chunk)
        if remaining not in (None, 0):
            raise OSError("File changed size during hashing.")
    return digest.hexdigest()


def scan(
    root: Path,
    *,
    hash_files: bool = False,
    max_files: int | None = None,
    max_bytes_read: int | None = None,
    cancel_path: Path | None = None,
    path_transform: Callable[[str], str] | None = None,
    checkpoint_path: Path | None = None,
    checkpoint_contract_checksum: str | None = None,
    progress: dict | None = None,
) -> tuple[list[FileRecord], list[str]]:
    """Inventory one root without following directory symlinks or changing source files."""
    records: list[FileRecord] = []
    warnings: list[str] = []
    source_paths: dict[str, Path] = {}
    transform = path_transform or (lambda relative: relative)
    progress = progress if progress is not None else {}
    progress.update({"resumed_hashes": 0, "hashed_this_run": 0, "bytes_read_this_run": 0})
    if checkpoint_path is not None:
        checkpoint_path = _resolved(checkpoint_path)
        if is_within(checkpoint_path, root):
            raise ScopeError("Hashing checkpoint must be outside the scanned source root.")
        if not checkpoint_contract_checksum:
            raise ValueError("Checkpoint use requires a task-contract checksum.")

    def onerror(error: OSError) -> None:
        warnings.append(f"walk_error: {error}")

    for current, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=onerror):
        _check_cancel(cancel_path)
        current_path = Path(current)

        symlink_dirs = [name for name in dirs if _is_linklike(current_path / name)]
        dirs[:] = sorted(name for name in dirs if name not in symlink_dirs)
        for name in sorted(symlink_dirs):
            path = current_path / name
            public_path = transform(path.relative_to(root).as_posix())
            records.append(
                FileRecord(public_path, "symlink", None, None, "", None)
            )
            if max_files is not None and len(records) > max_files:
                raise LimitError("Authorised file-count limit would be exceeded.")

        for name in sorted(files):
            _check_cancel(cancel_path)
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            public_path = transform(relative)
            if public_path in source_paths:
                raise ValueError("Path transformation produced a duplicate identifier.")
            source_paths[public_path] = path
            if _is_linklike(path):
                records.append(
                    FileRecord(public_path, "symlink", None, None, path.suffix.lower(), None)
                )
                if max_files is not None and len(records) > max_files:
                    raise LimitError("Authorised file-count limit would be exceeded.")
                continue
            try:
                stat = path.stat()
                modified = datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat().replace(
                    "+00:00", "Z"
                )
                records.append(
                    FileRecord(public_path, "file", stat.st_size, modified, path.suffix.lower(), None)
                )
            except (OSError, PermissionError) as error:
                records.append(
                    FileRecord(public_path, "file", None, None, path.suffix.lower(), None, str(error))
                )
            if max_files is not None and len(records) > max_files:
                raise LimitError("Authorised file-count limit would be exceeded.")

    if hash_files:
        readable = [record for record in records if record.kind == "file" and record.error is None]
        checkpoint = (
            load_checkpoint(checkpoint_path, checkpoint_contract_checksum)
            if checkpoint_path is not None and checkpoint_contract_checksum is not None
            else {"entries": {}}
        )
        entries = checkpoint["entries"]
        cache_hits: dict[str, str] = {}
        for record in readable:
            cached = entries.get(record.relative_path)
            if (
                isinstance(cached, dict)
                and cached.get("size_bytes") == record.size_bytes
                and cached.get("modified_utc") == record.modified_utc
                and isinstance(cached.get("sha256"), str)
                and len(cached["sha256"]) == 64
            ):
                cache_hits[record.relative_path] = cached["sha256"]
        planned_bytes = sum(
            record.size_bytes or 0
            for record in readable
            if record.relative_path not in cache_hits
        )
        if max_bytes_read is not None and planned_bytes > max_bytes_read:
            raise LimitError("Authorised byte-read limit would be exceeded.")

        hashed: list[FileRecord] = []
        for record in records:
            _check_cancel(cancel_path)
            if record.kind != "file" or record.error is not None:
                hashed.append(record)
                continue
            cached_digest = cache_hits.get(record.relative_path)
            if cached_digest is not None:
                progress["resumed_hashes"] += 1
                hashed.append(
                    FileRecord(
                        record.relative_path,
                        record.kind,
                        record.size_bytes,
                        record.modified_utc,
                        record.extension,
                        cached_digest,
                    )
                )
                continue
            path = source_paths[record.relative_path]
            try:
                if _is_linklike(path):
                    raise OSError("File became a link during hashing.")
                digest = sha256_file(
                    path,
                    cancel_path=cancel_path,
                    expected_size=record.size_bytes,
                )
                final_stat = path.stat()
                final_modified = datetime.fromtimestamp(
                    final_stat.st_mtime, timezone.utc
                ).isoformat().replace("+00:00", "Z")
                if final_stat.st_size != record.size_bytes or final_modified != record.modified_utc:
                    raise OSError("File changed during hashing.")
                progress["hashed_this_run"] += 1
                progress["bytes_read_this_run"] += record.size_bytes or 0
                if checkpoint_path is not None:
                    entries[record.relative_path] = {
                        "size_bytes": record.size_bytes,
                        "modified_utc": record.modified_utc,
                        "sha256": digest,
                    }
                    write_checkpoint(checkpoint_path, checkpoint)
                hashed.append(
                    FileRecord(
                        record.relative_path,
                        record.kind,
                        record.size_bytes,
                        record.modified_utc,
                        record.extension,
                        digest,
                    )
                )
            except (OSError, PermissionError) as error:
                hashed.append(
                    FileRecord(
                        record.relative_path,
                        record.kind,
                        record.size_bytes,
                        record.modified_utc,
                        record.extension,
                        None,
                        str(error),
                    )
                )
        records = hashed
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


def build_manifest(
    task_id: str,
    root: Path,
    records: list[FileRecord],
    warnings: list[str],
    *,
    contract_checksum_sha256: str | None = None,
    evidence_id: str | None = None,
    path_mode: str = "relative",
    path_key_fingerprint_sha256: str | None = None,
    runtime_stats: dict | None = None,
) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "Controlled Local File Adapter",
        "tool_version": "0.2.1",
        "task_id": task_id,
        "evidence_id": evidence_id or f"EV-{uuid.uuid4()}",
        "contract_checksum_sha256": contract_checksum_sha256,
        "created_utc": utc_now(),
        "source_root_label": root.name,
        "source_root_disclosure": "basename-only",
        "path_mode": path_mode,
        "path_key_fingerprint_sha256": path_key_fingerprint_sha256,
        "read_only": True,
        "records": [asdict(record) for record in records],
        "duplicate_groups": duplicate_groups(records),
        "warnings": warnings,
        "summary": {
            "records": len(records),
            "files": sum(record.kind == "file" for record in records),
            "symlinks_not_followed": sum(record.kind == "symlink" for record in records),
            "errors": sum(record.error is not None for record in records),
            **(runtime_stats or {}),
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
    if before.get("path_mode") == "tokenized" or after.get("path_mode") == "tokenized":
        if before.get("path_mode") != after.get("path_mode"):
            raise ValueError("Cannot compare tokenized and non-tokenized manifests.")
        if before.get("path_key_fingerprint_sha256") != after.get(
            "path_key_fingerprint_sha256"
        ):
            raise ValueError("Tokenized manifests require the same path-redaction key.")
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

