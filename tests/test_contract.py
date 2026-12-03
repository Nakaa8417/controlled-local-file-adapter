import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from clfa.contract import (
    ContractError,
    contract_redaction_key,
    create_contract,
    load_contract,
    write_contract,
)
from clfa.core import CancelledError, LimitError, compare_manifests, scan
from clfa.privacy import create_redaction_key, decode_redaction_key, path_encoder


class ContractTests(unittest.TestCase):
    def test_contract_round_trip_and_checksum(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "مصدر"
            source.mkdir()
            contract = create_contract(
                task_id="TASK-01",
                source_root=source,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                hash_files=True,
                max_files=10,
                max_bytes_read=1000,
            )
            path = write_contract(contract, base / "contract.json")
            loaded = load_contract(path)
            self.assertEqual(loaded["task_id"], "TASK-01")
            self.assertTrue(loaded["permissions"]["read_file_content_for_sha256"])

    def test_tampered_contract_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            contract = create_contract(
                task_id="TASK-02",
                source_root=source,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                hash_files=False,
                max_files=2,
                max_bytes_read=0,
            )
            contract["limits"]["max_files"] = 999
            path = base / "contract.json"
            path.write_text(json.dumps(contract), encoding="utf-8")
            with self.assertRaises(ContractError):
                load_contract(path)

    def test_expired_contract_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
            contract = create_contract(
                task_id="TASK-03",
                source_root=source,
                expires_at=expiry,
                hash_files=False,
                max_files=2,
                max_bytes_read=0,
            )
            path = write_contract(contract, base / "contract.json")
            with self.assertRaises(ContractError):
                load_contract(path, now=expiry + timedelta(seconds=1))

    def test_file_count_limit_blocks_scan(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            (source / "a.txt").write_text("a", encoding="utf-8")
            (source / "b.txt").write_text("b", encoding="utf-8")
            with self.assertRaises(LimitError):
                scan(source, max_files=1)

    def test_byte_limit_blocks_before_hashing(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            (source / "a.txt").write_text("12345", encoding="utf-8")
            with self.assertRaises(LimitError):
                scan(source, hash_files=True, max_files=10, max_bytes_read=4)

    def test_operator_cancel_marker_blocks_scan(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            (source / "a.txt").write_text("a", encoding="utf-8")
            cancel = base / "CANCEL"
            cancel.touch()
            with self.assertRaises(CancelledError):
                scan(source, cancel_path=cancel)

    def test_hashing_checkpoint_resumes_without_rereading(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            (source / "a.txt").write_text("alpha", encoding="utf-8")
            (source / "b.txt").write_text("beta", encoding="utf-8")
            checkpoint = base / "result" / "hash-checkpoint.json"
            first_progress = {}
            first, _ = scan(
                source,
                hash_files=True,
                max_files=10,
                max_bytes_read=100,
                checkpoint_path=checkpoint,
                checkpoint_contract_checksum="contract-a",
                progress=first_progress,
            )
            second_progress = {}
            second, _ = scan(
                source,
                hash_files=True,
                max_files=10,
                max_bytes_read=0,
                checkpoint_path=checkpoint,
                checkpoint_contract_checksum="contract-a",
                progress=second_progress,
            )
            self.assertEqual([r.sha256 for r in first], [r.sha256 for r in second])
            self.assertEqual(first_progress["hashed_this_run"], 2)
            self.assertEqual(second_progress["resumed_hashes"], 2)
            self.assertEqual(second_progress["bytes_read_this_run"], 0)

    def test_checkpoint_is_bound_to_contract(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            (source / "a.txt").write_text("alpha", encoding="utf-8")
            checkpoint = base / "checkpoint.json"
            scan(
                source,
                hash_files=True,
                checkpoint_path=checkpoint,
                checkpoint_contract_checksum="contract-a",
            )
            with self.assertRaises(ValueError):
                scan(
                    source,
                    hash_files=True,
                    checkpoint_path=checkpoint,
                    checkpoint_contract_checksum="contract-b",
                )

    def test_tokenized_paths_are_stable_and_private(self):
        payload = create_redaction_key()
        key = decode_redaction_key(payload)
        encode = path_encoder("tokenized", key)
        token = encode("صور/واجهة خاصة.png")
        self.assertEqual(token, encode("صور/واجهة خاصة.png"))
        self.assertTrue(token.startswith("PATH-"))
        self.assertNotIn("واجهة", token)

    def test_tokenized_contract_and_comparison_key_guard(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            key = decode_redaction_key(create_redaction_key())
            contract = create_contract(
                task_id="PRIVATE",
                source_root=source,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                hash_files=False,
                max_files=10,
                max_bytes_read=0,
                path_mode="tokenized",
                redaction_key=key,
            )
            self.assertEqual(contract_redaction_key(contract), key)
            before = {
                "schema_version": "1.0",
                "path_mode": "tokenized",
                "path_key_fingerprint_sha256": "key-a",
                "records": [],
            }
            after = {
                "schema_version": "1.0",
                "path_mode": "tokenized",
                "path_key_fingerprint_sha256": "key-b",
                "records": [],
            }
            with self.assertRaises(ValueError):
                compare_manifests(before, after)


if __name__ == "__main__":
    unittest.main()

