import html
import re
from urllib.parse import urlparse

from nltk.tokenize import wordpunct_tokenize
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline


_URL_PATTERN = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)
_EMAIL_PATTERN = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_HTML_PATTERN = re.compile(r"<[^>]+>")


def preprocess_email(value):
    """Normalize common email markup while retaining useful URL and address signals."""
    text = html.unescape(str(value))
    text = _HTML_PATTERN.sub(" ", text)
    text = _URL_PATTERN.sub(" URLTOKEN ", text)
    text = _EMAIL_PATTERN.sub(" EMAILTOKEN ", text)
    return " ".join(token.lower() for token in wordpunct_tokenize(text) if token.strip())


def build_pipeline(classifier):
    features = FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    preprocessor=preprocess_email,
                    token_pattern=r"(?u)\b\w\w+\b",
                    stop_words="english",
                    ngram_range=(1, 2),
                    max_features=80_000,
                    sublinear_tf=True,
                ),
            ),
            (
                "character",
                TfidfVectorizer(
                    preprocessor=preprocess_email,
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=100_000,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    return Pipeline([("features", features), ("classifier", classifier)])
