from django import forms
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User


class SignUpForm(UserCreationForm):
    email = forms.EmailField(max_length=254, required=True)

    class Meta:
        model = User
        fields = ("username", "email", "password1", "password2")

    def clean_email(self):
        email = self.cleaned_data["email"].strip().lower()
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("An account with this email already exists.")
        return email


class EmailAnalysisForm(forms.Form):
    message = forms.CharField(
        min_length=20,
        max_length=20_000,
        strip=True,
        widget=forms.Textarea(
            attrs={
                "rows": 12,
                "placeholder": "Paste the email subject and body here...",
                "autocomplete": "off",
            }
        ),
        error_messages={
            "min_length": "Enter at least 20 characters so the message can be analyzed.",
            "max_length": "Email text must be 20,000 characters or fewer.",
        },
    )
