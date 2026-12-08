from functools import lru_cache
from pathlib import Path

import joblib
from django.conf import settings


MODEL_PATH = Path(settings.BASE_DIR) / "artifacts" / "email_spam_pipeline.joblib"


@lru_cache(maxsize=1)
def _load_pipeline(model_path, modified_at):
    del modified_at
    if not Path(model_path).is_file():
        raise FileNotFoundError(
            "The spam classifier has not been trained. Run "
            "`python manage.py download_spamassassin` and "
            "`python manage.py train_spam_model` first."
        )
    return joblib.load(model_path)


def predict_message(text):
    pipeline = _load_pipeline(str(MODEL_PATH), MODEL_PATH.stat().st_mtime_ns if MODEL_PATH.exists() else 0)
    probabilities = pipeline.predict_proba([text])[0]
    classes = list(pipeline.classes_)
    if "spam" not in classes or "ham" not in classes:
        raise ValueError("The saved classifier does not contain both spam and ham classes.")
    spam_probability = float(probabilities[classes.index("spam")])
    ham_probability = float(probabilities[classes.index("ham")])
    return {
        "is_spam": spam_probability >= ham_probability,
        "spam_probability": spam_probability,
        "confidence": max(spam_probability, ham_probability),
    }
