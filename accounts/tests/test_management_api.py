"""Role management, GDPR erasure and registration provisioning."""

from unittest import mock

from django.test import TestCase, override_settings

from accounts.models import RoleChange, User

PASSWORD = "Str0ng!pass2026"


def unwrap(payload):
    return payload.get("data", payload)


class BaseUsers(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user(
            email="admin@corp.com", username="admin", password=PASSWORD,
            role="ADMIN",
        )
        self.hr = User.objects.create_user(
            email="hr@corp.com", username="hr", password=PASSWORD, role="HR"
        )
        self.emp = User.objects.create_user(
            email="emp@corp.com", username="emp", password=PASSWORD,
            role="EMPLOYEE",
        )

    def token(self, email):
        resp = self.client.post(
            "/api/auth/login/", {"email": email, "password": PASSWORD},
            content_type="application/json",
        )
        return unwrap(resp.json())["tokens"]["access"]

    def auth(self, email):
        return {"HTTP_AUTHORIZATION": f"Bearer {self.token(email)}"}


class RoleManagementTests(BaseUsers):
    def _change(self, actor_email, target, role):
        return self.client.patch(
            f"/api/auth/users/{target.pk}/role/", {"role": role},
            content_type="application/json", **self.auth(actor_email),
        )

    def test_admin_promotes_employee_to_manager_with_audit(self):
        resp = self._change("admin@corp.com", self.emp, "MANAGER")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.emp.refresh_from_db()
        self.assertEqual(self.emp.role, "MANAGER")
        log = RoleChange.objects.get()
        self.assertEqual((log.old_role, log.new_role), ("EMPLOYEE", "MANAGER"))
        self.assertEqual(log.changed_by, self.admin)
        # role->group sync fired
        self.assertTrue(self.emp.groups.filter(name="MANAGER").exists())

    def test_hr_cannot_manage_roles(self):
        # Identity/role management is ADMIN-only (separation of duties):
        # HR may not assign ANY role, not even a non-admin one.
        self.assertEqual(
            self._change("hr@corp.com", self.emp, "MANAGER").status_code, 403
        )
        self.assertEqual(
            self._change("hr@corp.com", self.emp, "ADMIN").status_code, 403
        )
        self.assertEqual(RoleChange.objects.count(), 0)

    def test_user_list_is_admin_only(self):
        self.assertEqual(
            self.client.get("/api/auth/users/", **self.auth("admin@corp.com")).status_code,
            200,
        )
        self.assertEqual(
            self.client.get("/api/auth/users/", **self.auth("hr@corp.com")).status_code,
            403,
        )
        self.assertEqual(
            self.client.get("/api/auth/users/", **self.auth("emp@corp.com")).status_code,
            403,
        )

    def test_admin_can_grant_admin(self):
        resp = self._change("admin@corp.com", self.emp, "ADMIN")
        self.assertEqual(resp.status_code, 200)
        self.emp.refresh_from_db()
        self.assertEqual(self.emp.role, "ADMIN")

    def test_nobody_changes_own_role_and_employee_blocked(self):
        self.assertEqual(
            self._change("admin@corp.com", self.admin, "EMPLOYEE").status_code,
            403,
        )
        self.assertEqual(
            self._change("emp@corp.com", self.hr, "EMPLOYEE").status_code, 403
        )

    def test_invalid_role_rejected(self):
        self.assertEqual(
            self._change("admin@corp.com", self.emp, "SUPERSTAR").status_code,
            400,
        )


class AuditLogTests(BaseUsers):
    def test_audit_log_lists_role_changes_for_admin(self):
        # A role change generates an audit entry.
        self.client.patch(
            f"/api/auth/users/{self.emp.pk}/role/",
            {"role": "MANAGER"},
            content_type="application/json",
            **self.auth("admin@corp.com"),
        )
        resp = self.client.get("/api/auth/audit/", **self.auth("admin@corp.com"))
        self.assertEqual(resp.status_code, 200, resp.content)
        data = unwrap(resp.json())
        self.assertGreaterEqual(len(data["role_changes"]), 1)
        rc = data["role_changes"][0]
        self.assertEqual(rc["new_role"], "MANAGER")
        self.assertEqual(rc["actor_email"], "admin@corp.com")
        self.assertIn("login_events", data)

    def test_audit_log_forbidden_for_hr_and_employee(self):
        self.assertEqual(
            self.client.get("/api/auth/audit/", **self.auth("hr@corp.com")).status_code,
            403,
        )
        self.assertEqual(
            self.client.get("/api/auth/audit/", **self.auth("emp@corp.com")).status_code,
            403,
        )


class ErasureTests(BaseUsers):
    def test_self_erase_requires_password_then_anonymizes(self):
        denied = self.client.post(
            "/api/auth/me/erase/", {"password": "wrong"},
            content_type="application/json", **self.auth("emp@corp.com"),
        )
        self.assertEqual(denied.status_code, 403)

        headers = self.auth("emp@corp.com")
        ok = self.client.post(
            "/api/auth/me/erase/", {"password": PASSWORD},
            content_type="application/json", **headers,
        )
        self.assertEqual(ok.status_code, 200, ok.content)

        self.emp.refresh_from_db()
        self.assertFalse(self.emp.is_active)
        self.assertIn("anonymized.invalid", self.emp.email)
        self.assertEqual(self.emp.first_name, "")
        self.assertFalse(self.emp.has_usable_password())

        # login with old credentials is dead
        relogin = self.client.post(
            "/api/auth/login/",
            {"email": "emp@corp.com", "password": PASSWORD},
            content_type="application/json",
        )
        self.assertIn(relogin.status_code, (400, 401, 403))

    def test_admin_erases_user_but_not_self(self):
        resp = self.client.delete(
            f"/api/auth/users/{self.emp.pk}/", **self.auth("admin@corp.com")
        )
        self.assertEqual(resp.status_code, 200, resp.content)
        self.emp.refresh_from_db()
        self.assertFalse(self.emp.is_active)

        own = self.client.delete(
            f"/api/auth/users/{self.admin.pk}/", **self.auth("admin@corp.com")
        )
        self.assertEqual(own.status_code, 400)

    def test_hr_cannot_admin_erase(self):
        resp = self.client.delete(
            f"/api/auth/users/{self.emp.pk}/", **self.auth("hr@corp.com")
        )
        self.assertEqual(resp.status_code, 403)


class ProvisioningTests(TestCase):
    REGISTER = {
        "email": "new@corp.com", "username": "new", "first_name": "N",
        "last_name": "U", "password": PASSWORD, "role": "EMPLOYEE",
    }

    @override_settings(AUTH_PROVISIONING_URLS="http://core-hr:8000/api/hr/employees/me/")
    @mock.patch("accounts.provisioning.urllib.request.urlopen")
    def test_register_calls_provisioning_with_user_token(self, mock_open):
        ctx = mock.MagicMock()
        ctx.__enter__.return_value.status = 200
        mock_open.return_value = ctx

        resp = self.client.post(
            "/api/auth/register/", self.REGISTER,
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 201, resp.content)
        body = unwrap(resp.json())
        self.assertEqual(
            body["provisioned"], ["http://core-hr:8000/api/hr/employees/me/"]
        )
        sent = mock_open.call_args[0][0]
        self.assertEqual(
            sent.get_header("Authorization"),
            f"Bearer {body['tokens']['access']}",
        )

    @override_settings(AUTH_PROVISIONING_URLS="http://core-hr:8000/api/hr/employees/me/")
    @mock.patch("accounts.provisioning.urllib.request.urlopen",
                side_effect=OSError("down"))
    def test_sibling_outage_never_breaks_registration(self, _):
        resp = self.client.post(
            "/api/auth/register/", self.REGISTER,
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(unwrap(resp.json())["provisioned"], [])

    @override_settings(AUTH_PROVISIONING_URLS="")
    def test_disabled_when_no_urls_configured(self):
        # Deterministic regardless of the container env (which may set
        # AUTH_PROVISIONING_URLS): with no URLs, registration provisions nothing.
        resp = self.client.post(
            "/api/auth/register/", self.REGISTER,
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(unwrap(resp.json())["provisioned"], [])


class MultiKeyJWKSTests(TestCase):
    def test_jwks_serves_current_and_retiring_keys(self):
        import tempfile

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        old_pub = (
            rsa.generate_private_key(public_exponent=65537, key_size=2048)
            .public_key()
            .public_bytes(serialization.Encoding.PEM,
                          serialization.PublicFormat.SubjectPublicKeyInfo)
            .decode()
        )
        with tempfile.NamedTemporaryFile("w", suffix=".pem") as fh:
            fh.write(old_pub)
            fh.flush()
            with override_settings(JWT_ADDITIONAL_PUBLIC_KEYS=[old_pub]):
                resp = self.client.get("/.well-known/jwks.json")
        self.assertEqual(resp.status_code, 200)
        keys = resp.json()["keys"]
        self.assertEqual(len(keys), 2)          # current + retiring
        self.assertEqual(len({k["kid"] for k in keys}), 2)
