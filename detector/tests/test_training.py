import tempfile
from pathlib import Path

import pandas as pd
from django.test import SimpleTestCase

from detector.management.commands.train_spam_model import load_dataset


class DatasetCleaningTests(SimpleTestCase):
    def test_removes_duplicate_rows_and_conflicting_labels(self):
        rows = [
            {"text": f"ham email message number {index} with enough detail", "label": "ham"}
            for index in range(6)
        ]
        rows.extend(
            {
                "text": f"spam marketing message number {index} with an offer",
                "label": "spam",
            }
            for index in range(5)
        )
        rows.extend(
            [
                {"text": rows[0]["text"], "label": "ham"},
                {"text": rows[1]["text"], "label": "spam"},
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            dataset_path = Path(directory) / "emails.csv"
            pd.DataFrame(rows).to_csv(dataset_path, index=False)
            cleaned = load_dataset(dataset_path)

        self.assertEqual(len(cleaned), 10)
        self.assertEqual(cleaned["label"].value_counts().to_dict(), {"ham": 5, "spam": 5})
