from email.message import EmailMessage

from django.test import SimpleTestCase
from sklearn.naive_bayes import MultinomialNB

from spam_ml.email_content import extract_message_text
from spam_ml.pipeline import build_pipeline, preprocess_email


class EmailContentTests(SimpleTestCase):
    def test_preprocessor_normalizes_html_urls_and_addresses(self):
        processed = preprocess_email(
            "<p>Visit https://example.com and email offers@example.com</p>"
        )
        self.assertIn("urltoken", processed)
        self.assertIn("emailtoken", processed)
        self.assertNotIn("<p>", processed)

    def test_extracts_plain_text_from_multipart_message(self):
        message = EmailMessage()
        message["Subject"] = "Example"
        message.set_content("The plain text email body.")
        message.add_alternative("<p>HTML email body.</p>", subtype="html")
        extracted = extract_message_text(message.as_bytes())
        self.assertIn("The plain text email body.", extracted)
        self.assertIn("HTML email body.", extracted)

    def test_extracts_text_when_charset_header_is_invalid(self):
        raw_message = (
            b"Subject: Test\r\n"
            b"Content-Type: text/plain; charset=not-a-real-charset\r\n"
            b"\r\n"
            b"Readable message text.\r\n"
        )
        self.assertIn("Readable message text.", extract_message_text(raw_message))

    def test_tfidf_and_classifier_pipeline_produces_both_class_probabilities(self):
        messages = [
            "Claim your prize now and receive a free cash reward.",
            "Limited offer, win a free voucher today.",
            "Congratulations, claim your cash prize now.",
            "The team meeting is scheduled for Thursday morning.",
            "Please review the project notes before our meeting.",
            "Your appointment is confirmed for next Tuesday.",
        ]
        labels = ["spam", "spam", "spam", "ham", "ham", "ham"]
        model = build_pipeline(MultinomialNB(alpha=0.5)).fit(messages, labels)
        probabilities = model.predict_proba(["Claim your free cash prize today."])[0]
        self.assertEqual(set(model.classes_), {"ham", "spam"})
        self.assertAlmostEqual(float(probabilities.sum()), 1.0)
        self.assertTrue(all(0 <= probability <= 1 for probability in probabilities))
