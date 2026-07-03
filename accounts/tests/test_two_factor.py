"""TOTP two-factor authentication tests."""

import pyotp
from django.test import TestCase

from accounts.models import TOTPDevice, User

PASSWORD = "Str0ng!pass2026"


def unwrap(payload):
    return payload.get("data", payload)


class TwoFactorTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            email="mfa@corp.com", username="mfa", password=PASSWORD, role="HR"
        )
        login = self.client.post(
            "/api/auth/login/",
            {"email": "mfa@corp.com", "password": PASSWORD},
            content_type="application/json",
        )
        self.token = unwrap(login.json())["tokens"]["access"]
        self.auth = {"HTTP_AUTHORIZATION": f"Bearer {self.token}"}

    def _setup_and_activate(self):
        setup = self.client.post("/api/auth/2fa/setup/", **self.auth)
        secret = unwrap(setup.json())["secret"]
        otp = pyotp.TOTP(secret).now()
        activate = self.client.post(
            "/api/auth/2fa/activate/",
            {"otp": otp},
            content_type="application/json",
            **self.auth,
        )
        return secret, activate

    def test_setup_returns_provisioning_uri(self):
        resp = self.client.post("/api/auth/2fa/setup/", **self.auth)
        self.assertEqual(resp.status_code, 201, resp.content)
        body = unwrap(resp.json())
        self.assertIn("otpauth://totp/", body["otpauth_uri"])
        self.assertFalse(TOTPDevice.objects.get(user=self.user).confirmed)

    def test_activate_requires_valid_otp(self):
        self.client.post("/api/auth/2fa/setup/", **self.auth)
        bad = self.client.post(
            "/api/auth/2fa/activate/", {"otp": "000000"},
            content_type="application/json", **self.auth,
        )
        self.assertEqual(bad.status_code, 400)

        _, activate = self._setup_and_activate()
        self.assertEqual(activate.status_code, 200, activate.content)
        self.assertTrue(TOTPDevice.objects.get(user=self.user).confirmed)

    def test_login_enforces_otp_once_enabled(self):
        secret, _ = self._setup_and_activate()

        # credentials alone are no longer enough
        no_otp = self.client.post(
            "/api/auth/login/",
            {"email": "mfa@corp.com", "password": PASSWORD},
            content_type="application/json",
        )
        self.assertEqual(no_otp.status_code, 401)
        self.assertEqual(unwrap(no_otp.json())["detail"], "otp_required")

        wrong = self.client.post(
            "/api/auth/login/",
            {"email": "mfa@corp.com", "password": PASSWORD, "otp": "123456"},
            content_type="application/json",
        )
        self.assertEqual(wrong.status_code, 401)

        ok = self.client.post(
            "/api/auth/login/",
            {"email": "mfa@corp.com", "password": PASSWORD,
             "otp": pyotp.TOTP(secret).now()},
            content_type="application/json",
        )
        self.assertEqual(ok.status_code, 200, ok.content)
        self.assertIn("access", unwrap(ok.json())["tokens"])

    def test_disable_requires_valid_otp_then_login_is_plain(self):
        secret, _ = self._setup_and_activate()
        denied = self.client.post(
            "/api/auth/2fa/disable/", {"otp": "000000"},
            content_type="application/json", **self.auth,
        )
        self.assertEqual(denied.status_code, 400)

        ok = self.client.post(
            "/api/auth/2fa/disable/", {"otp": pyotp.TOTP(secret).now()},
            content_type="application/json", **self.auth,
        )
        self.assertEqual(ok.status_code, 200)
        self.assertFalse(TOTPDevice.objects.filter(user=self.user).exists())

        plain = self.client.post(
            "/api/auth/login/",
            {"email": "mfa@corp.com", "password": PASSWORD},
            content_type="application/json",
        )
        self.assertEqual(plain.status_code, 200)
