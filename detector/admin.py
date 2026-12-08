from django.contrib import admin

from .models import EmailPrediction


@admin.register(EmailPrediction)
class EmailPredictionAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "is_spam", "confidence", "created_at")
    list_filter = ("is_spam", "created_at")
    search_fields = ("user__username",)
    readonly_fields = (
        "user",
        "is_spam",
        "spam_probability",
        "confidence",
        "message_excerpt",
        "created_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
