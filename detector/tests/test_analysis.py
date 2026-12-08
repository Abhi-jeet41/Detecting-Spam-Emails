from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from detector.forms import EmailAnalysisForm
from detector.models import EmailPrediction


class EmailAnalysisTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username="analyst", password="SecurePass!234"
        )
        self.client.force_login(self.user)

    def test_analysis_form_enforces_message_length(self):
        self.assertFalse(EmailAnalysisForm(data={"message": "short"}).is_valid())
        self.assertFalse(EmailAnalysisForm(data={"message": "x" * 20_001}).is_valid())
        self.assertTrue(
            EmailAnalysisForm(data={"message": "A message long enough to check."}).is_valid()
        )

    @patch(
        "spam_ml.inference.predict_message",
        return_value={
            "is_spam": True,
            "spam_probability": 0.91,
            "confidence": 0.91,
        },
    )
    def test_analysis_saves_result_but_not_full_message(self, predict_message):
        email_text = "Important offer " + ("claim your reward today. " * 100)
        response = self.client.post(
            reverse("analyze"), {"message": email_text}
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Likely spam")
        self.assertContains(response, "91.0%")
        predict_message.assert_called_once_with(email_text.strip())
        prediction = EmailPrediction.objects.get()
        self.assertEqual(prediction.user, self.user)
        self.assertTrue(prediction.is_spam)
        self.assertLessEqual(len(prediction.message_excerpt), 280)
        self.assertNotEqual(prediction.message_excerpt, email_text)

    def test_untrained_model_displays_setup_guidance(self):
        with patch(
            "spam_ml.inference.predict_message",
            side_effect=FileNotFoundError("Run the model training commands."),
        ):
            response = self.client.post(
                reverse("analyze"),
                {"message": "A message long enough to run through the analysis form."},
            )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Run the model training commands.")
        self.assertFalse(EmailPrediction.objects.exists())
