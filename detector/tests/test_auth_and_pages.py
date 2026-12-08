from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from detector.models import EmailPrediction


class AuthenticationAndPageTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username="alex",
            email="alex@example.com",
            password="SecurePass!234",
        )

    def test_public_pages_render(self):
        for name in ("home", "about", "contact", "login", "register"):
            with self.subTest(page=name):
                response = self.client.get(reverse(name))
                self.assertEqual(response.status_code, 200)

    def test_signup_creates_user_and_logs_them_in(self):
        response = self.client.post(
            reverse("register"),
            {
                "username": "new-user",
                "email": "new@example.com",
                "password1": "AnotherSecurePass!783",
                "password2": "AnotherSecurePass!783",
            },
        )
        self.assertRedirects(response, reverse("dashboard"))
        self.assertTrue(User.objects.filter(username="new-user").exists())
        self.assertTrue(response.wsgi_request.user.is_authenticated)

    def test_login_accepts_valid_credentials(self):
        response = self.client.post(
            reverse("login"),
            {"username": "alex", "password": "SecurePass!234"},
        )
        self.assertRedirects(response, reverse("dashboard"))
        self.assertTrue(response.wsgi_request.user.is_authenticated)

    def test_duplicate_email_is_rejected(self):
        response = self.client.post(
            reverse("register"),
            {
                "username": "second-user",
                "email": self.user.email.upper(),
                "password1": "AnotherSecurePass!783",
                "password2": "AnotherSecurePass!783",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "An account with this email already exists.")

    def test_private_pages_require_authentication(self):
        for name in ("dashboard", "analyze", "history"):
            with self.subTest(page=name):
                response = self.client.get(reverse(name))
                self.assertRedirects(
                    response,
                    f"{reverse('login')}?next={reverse(name)}",
                )

    def test_history_and_dashboard_are_scoped_to_signed_in_user(self):
        another_user = User.objects.create_user(
            username="sam", password="AnotherSecurePass!783"
        )
        own_prediction = EmailPrediction.objects.create(
            user=self.user,
            is_spam=True,
            spam_probability=0.93,
            confidence=0.93,
            message_excerpt="My private message",
        )
        EmailPrediction.objects.create(
            user=another_user,
            is_spam=False,
            spam_probability=0.08,
            confidence=0.92,
            message_excerpt="Another user's private message",
        )
        self.client.force_login(self.user)
        history_response = self.client.get(reverse("history"))
        dashboard_response = self.client.get(reverse("dashboard"))
        self.assertContains(history_response, "My private message")
        self.assertNotContains(history_response, "Another user's private message")
        self.assertEqual(len(history_response.context["page_obj"].object_list), 1)
        self.assertEqual(dashboard_response.context["stats"]["total"], 1)
        self.assertEqual(dashboard_response.context["latest_predictions"][0], own_prediction)

    def test_logout_requires_post(self):
        self.client.force_login(self.user)
        self.client.get(reverse("logout"))
        self.assertTrue(self.client.session.get("_auth_user_id"))
        self.client.post(reverse("logout"))
        self.assertNotIn("_auth_user_id", self.client.session)
