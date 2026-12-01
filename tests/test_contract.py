import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from clfa.contract import ContractError, create_contract, load_contract, write_contract
from clfa.core import CancelledError, LimitError, scan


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


if __name__ == "__main__":
    unittest.main()

