import json
import os
import tempfile
from pathlib import Path

import joblib
import pandas as pd
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.naive_bayes import MultinomialNB

from spam_ml.pipeline import build_pipeline


LABEL_MAP = {
    "ham": "ham",
    "not spam": "ham",
    "safe": "ham",
    "legitimate": "ham",
    "0": "ham",
    "spam": "spam",
    "1": "spam",
}


def load_dataset(path):
    try:
        frame = pd.read_csv(path)
    except (OSError, pd.errors.ParserError, UnicodeError) as exc:
        raise CommandError(f"Could not read dataset {path}: {exc}") from exc
    text_column = next((name for name in ("text", "message", "email") if name in frame), None)
    label_column = next((name for name in ("label", "category", "class") if name in frame), None)
    if text_column is None or label_column is None:
        raise CommandError(
            "Dataset must have a text/message/email column and a label/category/class column."
        )
    frame = frame[[text_column, label_column]].dropna()
    frame.columns = ["text", "label"]
    frame["text"] = frame["text"].astype(str).str.strip()
    frame["label"] = frame["label"].astype(str).str.strip().str.lower().map(LABEL_MAP)
    frame = frame.dropna(subset=["label"])
    frame = frame[frame["text"].str.len() >= 20]
    frame = frame.drop_duplicates(subset=["text", "label"], keep="first")
    ambiguous_texts = frame.groupby("text")["label"].nunique()
    ambiguous_texts = ambiguous_texts[ambiguous_texts > 1].index
    frame = frame[~frame["text"].isin(ambiguous_texts)].reset_index(drop=True)
    if frame["label"].nunique() != 2 or frame["label"].value_counts().min() < 5:
        raise CommandError("Need at least five distinct labeled messages in each of spam and ham.")
    return frame


class Command(BaseCommand):
    help = "Train, compare, evaluate, and save the spam classification pipeline."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dataset",
            default="data/spamassassin.csv",
            help="CSV file with text/label columns (default: data/spamassassin.csv).",
        )
        parser.add_argument("--test-size", type=float, default=0.2)
        parser.add_argument("--random-state", type=int, default=42)

    def handle(self, *args, **options):
        if not 0.1 <= options["test_size"] <= 0.4:
            raise CommandError("--test-size must be between 0.1 and 0.4.")
        frame = load_dataset(options["dataset"])
        features, labels = frame["text"], frame["label"]
        try:
            x_train, x_test, y_train, y_test = train_test_split(
                features,
                labels,
                test_size=options["test_size"],
                random_state=options["random_state"],
                stratify=labels,
            )
        except ValueError as exc:
            raise CommandError(f"Unable to create a stratified train/test split: {exc}") from exc
        smallest_class = int(y_train.value_counts().min())
        folds = min(5, smallest_class)
        cross_validation = StratifiedKFold(
            n_splits=folds, shuffle=True, random_state=options["random_state"]
        )
        candidates = {
            "Multinomial Naive Bayes": MultinomialNB(alpha=0.5),
            "Logistic Regression": LogisticRegression(
                max_iter=1_000, class_weight="balanced", random_state=options["random_state"]
            ),
        }
        scores = {}
        pipelines = {}
        for name, classifier in candidates.items():
            pipeline = build_pipeline(classifier)
            try:
                fold_scores = cross_val_score(
                    pipeline, x_train, y_train, cv=cross_validation, scoring="f1_macro", n_jobs=1
                )
            except ValueError as exc:
                raise CommandError(f"Unable to evaluate {name}: {exc}") from exc
            scores[name] = float(fold_scores.mean())
            pipelines[name] = pipeline
            self.stdout.write(f"{name} cross-validation macro F1: {scores[name]:.4f}")
        best_name = max(scores, key=scores.get)
        best_pipeline = pipelines[best_name]
        best_pipeline.fit(x_train, y_train)
        predictions = best_pipeline.predict(x_test)
        report = {
            "selected_model": best_name,
            "cross_validation_macro_f1": scores,
            "test_set": {
                "accuracy": float(accuracy_score(y_test, predictions)),
                "precision": float(precision_score(y_test, predictions, pos_label="spam")),
                "recall": float(recall_score(y_test, predictions, pos_label="spam")),
                "f1": float(f1_score(y_test, predictions, pos_label="spam")),
                "macro_f1": float(f1_score(y_test, predictions, average="macro")),
                "confusion_matrix_labels": ["ham", "spam"],
                "confusion_matrix": confusion_matrix(
                    y_test, predictions, labels=["ham", "spam"]
                ).tolist(),
                "classification_report": classification_report(
                    y_test, predictions, labels=["ham", "spam"], output_dict=True, zero_division=0
                ),
            },
            "dataset_rows_after_cleaning": int(len(frame)),
            "test_rows": int(len(y_test)),
        }

        artifact_dir = Path(settings.BASE_DIR) / "artifacts"
        artifact_dir.mkdir(parents=True, exist_ok=True)
        model_path = artifact_dir / "email_spam_pipeline.joblib"
        report_path = artifact_dir / "evaluation.json"
        for destination, writer in (
            (model_path, lambda path: joblib.dump(best_pipeline, path)),
            (report_path, lambda path: Path(path).write_text(json.dumps(report, indent=2))),
        ):
            with tempfile.NamedTemporaryFile(
                dir=artifact_dir, prefix=f".{destination.name}.", delete=False
            ) as temporary:
                temporary_path = Path(temporary.name)
            try:
                writer(temporary_path)
                os.replace(temporary_path, destination)
            finally:
                temporary_path.unlink(missing_ok=True)
        self.stdout.write(self.style.SUCCESS(f"Selected {best_name}; model saved to {model_path}"))
        self.stdout.write(json.dumps(report["test_set"], indent=2))
