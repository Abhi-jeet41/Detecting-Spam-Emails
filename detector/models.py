from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


class EmailPrediction(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="email_predictions",
    )
    is_spam = models.BooleanField()
    spam_probability = models.FloatField(
        validators=[MinValueValidator(0), MaxValueValidator(1)]
    )
    confidence = models.FloatField(
        validators=[MinValueValidator(0), MaxValueValidator(1)]
    )
    message_excerpt = models.CharField(max_length=280, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["user", "-created_at"])]

    def __str__(self):
        label = "Spam" if self.is_spam else "Safe"
        return f"{label} prediction for {self.user} at {self.created_at:%Y-%m-%d %H:%M}"
