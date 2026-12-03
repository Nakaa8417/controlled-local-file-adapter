import tempfile
import unittest
from pathlib import Path

from clfa.gui import TEXT, contract_slot, self_check


class GuiSupportTests(unittest.TestCase):
    def test_arabic_and_english_have_matching_labels(self):
        self.assertEqual(set(TEXT["ar"]), set(TEXT["en"]))
        self.assertTrue(self_check()["translation_keys_match"])

    def test_contract_slot_is_stable_without_exposing_source_name(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "ملفات خاصة"
            output = base / "results"
            source.mkdir()
            first = contract_slot(source, output, True, "tokenized")
            second = contract_slot(source, output, True, "tokenized")
            different = contract_slot(source, output, False, "tokenized")
            self.assertEqual(first, second)
            self.assertNotEqual(first, different)
            self.assertNotIn("ملفات", first.name)


if __name__ == "__main__":
    unittest.main()

