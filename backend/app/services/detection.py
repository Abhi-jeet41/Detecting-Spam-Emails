import re
import time
from functools import lru_cache
from html import unescape
from pathlib import Path
from urllib.parse import urlparse

import joblib

try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None


MODEL_PATH = Path(__file__).resolve().parents[3] / "artifacts" / "email_spam_pipeline.joblib"
URL_PATTERN = re.compile(r"https?://[^\s<>'\")\]}]+|www\.[^\s<>'\")\]}]+", re.I)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}
URGENT = re.compile(
    r"\b(urgent|immediately|verify|verification|suspend|suspended|password reset|"
    r"account locked|login now|confirm identity)\b",
    re.I,
)
FINANCIAL = re.compile(
    r"\b(bank account|wire transfer|payment|credit card|gift card|bitcoin|refund|"
    r"cash prize|lottery|free reward|million dollars)\b",
    re.I,
)
SENSITIVE = re.compile(
    r"\b(password|social security|ssn|date of birth|passport|credit card number|pin)\b",
    re.I,
)


@lru_cache(maxsize=1)
def load_model():
    if not MODEL_PATH.exists():
        return None
    return joblib.load(MODEL_PATH)


def strip_html(value: str) -> str:
    value = unescape(value)
    if BeautifulSoup:
        return BeautifulSoup(value, "html.parser").get_text(" ", strip=True)
    return re.sub(r"<[^>]+>", " ", value)


def extract_urls(subject: str, body: str, headers: str) -> list[str]:
    text = f"{subject}\n{body}\n{headers}"
    seen = set()
    urls = []
    for match in URL_PATTERN.findall(text):
        normalized = match if match.lower().startswith("http") else f"http://{match}"
        if normalized not in seen:
            seen.add(normalized)
            urls.append(normalized)
    return urls


def sender_mismatch(sender: str, urls: list[str]) -> bool:
    if "@" not in sender:
        return False
    sender_domain = sender.rsplit("@", 1)[-1].lower().strip(">")
    claimed = sender_domain
    for url in urls:
        host = urlparse(url).hostname or ""
        if host and host != sender_domain and sender_domain not in host:
            return True
    return claimed == ""


def analyze_email(subject: str, sender: str, recipient: str, body: str, headers: str) -> dict:
    started = time.perf_counter()
    plain_body = strip_html(body)
    text = f"{subject}\n{plain_body}\n{sender}".strip()
    urls = extract_urls(subject, plain_body, headers)
    indicators = []
    explanation = []

    urgent = bool(URGENT.search(text))
    financial = bool(FINANCIAL.search(text))
    sensitive = bool(SENSITIVE.search(text))
    excessive_caps = sum(1 for word in plain_body.split() if len(word) > 3 and word.isupper()) >= 3

    if urgent:
        indicators.append({"code": "urgent_language", "label": "Urgent account or verification language", "severity": "high", "evidence": "Urgency or verification wording was detected."})
        explanation.append("The message contains urgent or verification language.")
    if financial:
        indicators.append({"code": "financial_scam", "label": "Financial or prize scam language", "severity": "high", "evidence": "Financial or reward terms were detected."})
        explanation.append("The message contains financial, prize, or payment-related wording.")
    if sensitive:
        indicators.append({"code": "sensitive_request", "label": "Sensitive information request", "severity": "critical", "evidence": "Password or identity information terms were detected."})
        explanation.append("The message requests sensitive account or identity information.")
    if excessive_caps:
        indicators.append({"code": "excessive_caps", "label": "Excessive capital letters", "severity": "medium", "evidence": "Several capitalized words were detected."})
        explanation.append("Several words use excessive capitalization.")

    suspicious_urls = []
    for url in urls:
        host = (urlparse(url).hostname or "").lower()
        ip_address = bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))
        shortener = host in SHORTENERS
        suspicious_domain = shortener or ip_address or "-" in host
        if suspicious_domain:
            reason = "URL shortener" if shortener else "IP-based URL" if ip_address else "Hyphenated or unusually structured domain"
            indicators.append({"code": "suspicious_url", "label": "Suspicious URL", "severity": "high", "evidence": reason})
            suspicious_urls.append(url)
    if sender_mismatch(sender, urls):
        indicators.append({"code": "sender_mismatch", "label": "Possible sender/domain mismatch", "severity": "high", "evidence": "The sender domain differs from domains linked in the message."})
        explanation.append("The sender domain does not match a link domain in the message.")

    html_risk = "<script" in body.lower() or "javascript:" in body.lower() or "data:text/html" in body.lower()
    if html_risk:
        indicators.append({"code": "suspicious_html", "label": "Suspicious HTML content", "severity": "high", "evidence": "Potential script or executable HTML content was detected."})
        explanation.append("The message contains suspicious HTML or script-like content.")

    spam_probability = 0.5
    model_version = "not-trained"
    if MODEL_PATH.exists():
        try:
            model = load_model()
            if model is None:
                raise ValueError("Model file missing")
            probabilities = model.predict_proba([text])[0]
            classes = list(model.classes_)
            if "spam" in classes:
                spam_probability = float(probabilities[classes.index("spam")])
            model_version = "spam-logistic-v1"
        except Exception:
            spam_probability = 0.5

    phishing_score = max(
        [0.0]
        + [
            {"urgent_language": 0.18, "financial_scam": 0.18, "sensitive_request": 0.24,
             "excessive_caps": 0.08, "suspicious_url": 0.22, "sender_mismatch": 0.24,
             "suspicious_html": 0.18}.get(item["code"], 0.0)
            for item in indicators
        ]
    )
    if sensitive and urgent:
        phishing_score = max(phishing_score, 0.72)
    phishing_score = min(1.0, phishing_score)

    rule_score = len(indicators) * 0.08 + phishing_score * 0.55
    combined = 0.65 * spam_probability + 0.35 * rule_score
    confidence = max(combined, 1 - combined)
    if phishing_score >= 0.72:
        classification = "PHISHING"
        risk_level = "CRITICAL" if phishing_score >= 0.88 else "HIGH"
    elif combined >= 0.72 or spam_probability >= 0.72:
        classification = "SPAM"
        risk_level = "HIGH" if combined >= 0.82 else "MEDIUM"
    elif combined >= 0.55 or suspicious_urls:
        classification = "SUSPICIOUS"
        risk_level = "MEDIUM"
    else:
        classification = "HAM"
        risk_level = "LOW"

    if not explanation:
        explanation = ["No strong rule-based threat indicators were detected."]

    elapsed = int((time.perf_counter() - started) * 1000)
    return {
        "classification": classification,
        "risk_level": risk_level,
        "spam_probability": round(spam_probability, 4),
        "phishing_score": round(phishing_score, 4),
        "confidence": round(confidence, 4),
        "processing_ms": elapsed,
        "word_count": len(plain_body.split()),
        "character_count": len(plain_body),
        "url_count": len(urls),
        "indicators": indicators,
        "suspicious_urls": suspicious_urls,
        "explanation": explanation,
        "model_version": model_version,
    }
