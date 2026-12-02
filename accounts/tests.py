# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse

User = get_user_model()

PASSWORD = "correct-horse-battery-9"


class RegisterTests(TestCase):
    def register(self, **changes):
        """Submit the register form with valid data, plus any changes."""
        data = {"username": "gage", "password1": PASSWORD, "password2": PASSWORD}
        data.update(changes)
        return self.client.post(reverse("register"), data)

    def test_register_page_loads(self):
        response = self.client.get(reverse("register"))
        self.assertEqual(response.status_code, 200)

    def test_register_creates_user_and_logs_in(self):
        response = self.register()
        self.assertRedirects(response, reverse("home"))
        user = User.objects.get(username="gage")
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))

    def test_password_is_stored_as_a_hash(self):
        self.register()
        user = User.objects.get(username="gage")
        self.assertNotIn(PASSWORD, user.password)
        self.assertTrue(user.check_password(PASSWORD))

    def test_duplicate_username_is_rejected(self):
        original_password = "the-first-password-7"
        user = User.objects.create_user("gage", password=original_password)
        response = self.register()
        self.assertEqual(response.status_code, 200)
        self.assertIn("username", response.context["form"].errors)
        self.assertEqual(User.objects.count(), 1)

        # The existing account is unchanged and the visitor isn't logged in
        user.refresh_from_db()
        self.assertTrue(user.check_password(original_password))
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_mismatched_passwords_are_rejected(self):
        response = self.register(password2="something-else-9")
        self.assertIn("password2", response.context["form"].errors)
        self.assertEqual(User.objects.count(), 0)

    def test_weak_password_is_rejected(self):
        response = self.register(password1="password", password2="password")
        self.assertIn("password2", response.context["form"].errors)
        self.assertEqual(User.objects.count(), 0)

    def test_extra_form_data_cannot_make_an_admin(self):
        self.register(is_staff="on", is_superuser="on")
        user = User.objects.get(username="gage")
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)

    def test_logged_in_user_is_sent_home(self):
        self.client.force_login(User.objects.create_user("gage", password=PASSWORD))
        response = self.client.get(reverse("register"))
        self.assertRedirects(response, reverse("home"))


class LoginLogoutTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage", password=PASSWORD)

    def login(self, password):
        return self.client.post(reverse("login"), {"username": "gage", "password": password})

    def test_login_works(self):
        response = self.login(PASSWORD)
        self.assertRedirects(response, reverse("home"))
        self.assertEqual(self.client.session["_auth_user_id"], str(self.user.pk))

    def test_wrong_password_fails(self):
        response = self.login("wrong-password-9")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_logout_by_post(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("logout"))
        self.assertRedirects(response, reverse("home"))
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_logout_by_get_is_refused(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("logout"))
        self.assertEqual(response.status_code, 405)
        self.assertIn("_auth_user_id", self.client.session)


class CsrfTests(TestCase):
    def test_forms_without_a_csrf_token_are_refused(self):
        # Django's test client skips the CSRF check unless told not to
        client = Client(enforce_csrf_checks=True)
        for name in ["register", "login", "logout"]:
            response = client.post(reverse(name))
            self.assertEqual(response.status_code, 403)
