from django.contrib.auth.models import Group
from rest_framework import status
from rest_framework.test import APITestCase

from accounts.models import User


class AuthFlowTests(APITestCase):
    """
    Tests for:
    - register
    - login
    - me
    - refresh
    - change-password
    - logout (blacklist)
    - /users/ visibility by role
    """

    def setUp(self):
        self.register_url = "/api/auth/register/"
        self.login_url = "/api/auth/login/"
        self.refresh_url = "/api/auth/refresh/"
        self.me_url = "/api/auth/me/"
        self.change_password_url = "/api/auth/change-password/"
        self.logout_url = "/api/auth/logout/"
        self.user_list_url = "/api/auth/users/"

        # Create HR user via REGISTER endpoint
        hr_payload = {
            "email": "hr@example.com",
            "username": "hr_user",
            "first_name": "HR",
            "last_name": "User",
            "password": "HrPass123!",
            "role": "HR",
        }
        resp_hr = self.client.post(self.register_url, hr_payload, format="json")
        self.assertEqual(resp_hr.status_code, status.HTTP_201_CREATED)

        # Create EMPLOYEE user via REGISTER endpoint
        emp_payload = {
            "email": "emp@example.com",
            "username": "emp_user",
            "first_name": "Emp",
            "last_name": "User",
            "password": "EmpPass123!",
            "role": "EMPLOYEE",
        }
        resp_emp = self.client.post(self.register_url, emp_payload, format="json")
        self.assertEqual(resp_emp.status_code, status.HTTP_201_CREATED)

        self.support_user = User.objects.create_user(
            email="support@example.com",
            password="SupportPass123!",
            role=User.Role.EMPLOYEE,
            first_name="Support",
            last_name="User",
        )
        support_group, _ = Group.objects.get_or_create(name="SUPPORT")
        self.support_user.groups.add(support_group)

    # ---------- Helpers ----------

    def login(self, email, password):
        response = self.client.post(
            self.login_url,
            {"email": email, "password": password},
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        # Envelope-aware: {"data": {"user": ..., "tokens": {...}}, "meta": {...}}
        envelope = response.data
        data = envelope.get("data", envelope)

        tokens = data.get("tokens") or {}
        access = tokens.get("access")
        refresh = tokens.get("refresh")

        self.assertIsNotNone(
            access,
            f"No access token in login response: {response.data}",
        )
        self.assertIsNotNone(
            refresh,
            f"No refresh token in login response: {response.data}",
        )

        return access, refresh

    def login_with_username(self, username, password):
        response = self.client.post(
            self.login_url,
            {"username": username, "password": password},
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        envelope = response.data
        data = envelope.get("data", envelope)

        tokens = data.get("tokens") or {}
        access = tokens.get("access")
        refresh = tokens.get("refresh")

        self.assertIsNotNone(
            access,
            f"No access token in login response: {response.data}",
        )
        self.assertIsNotNone(
            refresh,
            f"No refresh token in login response: {response.data}",
        )

        return access, refresh

    # ---------- Tests ----------

    def test_register_employee_success(self):
        payload = {
            "email": "newemp@example.com",
            "username": "new_emp",
            "first_name": "New",
            "last_name": "Employee",
            "password": "NewPass123!",
            "role": "EMPLOYEE",
        }
        response = self.client.post(self.register_url, payload, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

        # Envelope-aware
        envelope = response.data
        data = envelope.get("data", envelope)

        self.assertIn("user", data)
        user = data["user"]
        self.assertEqual(user["email"], payload["email"])
        self.assertEqual(user["role"], "EMPLOYEE")
        self.assertEqual(user["username"], payload["username"])
        self.assertIn("tokens", data)

    def test_register_with_username_sets_username(self):
        payload = {
            "email": "userwithname@example.com",
            "username": "userwithname",
            "first_name": "User",
            "last_name": "WithName",
            "password": "UserName123!",
            "role": "EMPLOYEE",
        }
        response = self.client.post(self.register_url, payload, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

        envelope = response.data
        data = envelope.get("data", envelope)
        user = data["user"]
        self.assertEqual(user["email"], payload["email"])
        self.assertEqual(user["username"], payload["username"])

    def test_login_returns_tokens(self):
        access, refresh = self.login("emp@example.com", "EmpPass123!")
        self.assertTrue(isinstance(access, str) and len(access) > 10)
        self.assertTrue(isinstance(refresh, str) and len(refresh) > 10)

    def test_login_with_username_returns_tokens(self):
        payload = {
            "email": "username_login@example.com",
            "username": "username_login",
            "first_name": "User",
            "last_name": "Name",
            "password": "UserName123!",
            "role": "EMPLOYEE",
        }
        response = self.client.post(self.register_url, payload, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

        access, refresh = self.login_with_username("username_login", "UserName123!")
        self.assertTrue(isinstance(access, str) and len(access) > 10)
        self.assertTrue(isinstance(refresh, str) and len(refresh) > 10)

    def test_me_requires_authentication(self):
        response = self.client.get(self.me_url)
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_me_with_valid_token(self):
        access, _ = self.login("emp@example.com", "EmpPass123!")
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")
        response = self.client.get(self.me_url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        envelope = response.data
        data = envelope.get("data", envelope)
        self.assertEqual(data["email"], "emp@example.com")

    def test_refresh_token_returns_new_access(self):
        _, refresh = self.login("emp@example.com", "EmpPass123!")
        response = self.client.post(
            self.refresh_url,
            {"refresh": refresh},
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        envelope = response.data
        data = envelope.get("data", envelope)

        # Support either {"access": "..."} or {"tokens": {"access": "..."}}
        tokens = data.get("tokens")
        if tokens is not None:
            access = tokens.get("access")
        else:
            access = data.get("access")

        self.assertIsNotNone(
            access,
            f"No access token in refresh response: {response.data}",
        )
        self.assertTrue(isinstance(access, str) and len(access) > 10)

    def test_change_password_flow(self):
        # login with old password
        access, _ = self.login("emp@example.com", "EmpPass123!")

        # call change-password
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")
        response = self.client.post(
            self.change_password_url,
            {
                "old_password": "EmpPass123!",
                "new_password": "EmpNewPass123!",
            },
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        # old password no longer works
        response_old = self.client.post(
            self.login_url,
            {"email": "emp@example.com", "password": "EmpPass123!"},
            format="json",
        )
        # Depending on implementation, invalid credentials may return 400 or 401
        self.assertIn(
            response_old.status_code,
            (status.HTTP_400_BAD_REQUEST, status.HTTP_401_UNAUTHORIZED),
        )

        # new password works
        response_new = self.client.post(
            self.login_url,
            {"email": "emp@example.com", "password": "EmpNewPass123!"},
            format="json",
        )
        self.assertEqual(response_new.status_code, status.HTTP_200_OK)

    def test_logout_blacklists_refresh_token(self):
        access, refresh = self.login("emp@example.com", "EmpPass123!")
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

        # logout → blacklist refresh
        response = self.client.post(
            self.logout_url,
            {"refresh": refresh},
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        # using same refresh again must fail (401 or 400 depending on JWT setup)
        response2 = self.client.post(
            self.refresh_url,
            {"refresh": refresh},
            format="json",
        )
        self.assertIn(
            response2.status_code,
            (status.HTTP_400_BAD_REQUEST, status.HTTP_401_UNAUTHORIZED),
        )

    def test_user_list_is_admin_only(self):
        # Identity administration is ADMIN-only (separation of duties):
        # employees, support and even HR may NOT list accounts.
        for email, pw in (
            ("emp@example.com", "EmpPass123!"),
            ("support@example.com", "SupportPass123!"),
            ("hr@example.com", "HrPass123!"),
        ):
            access, _ = self.login(email, pw)
            self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")
            self.assertEqual(
                self.client.get(self.user_list_url).status_code,
                status.HTTP_403_FORBIDDEN,
                f"{email} should not be able to list users",
            )

        # Only ADMIN can list users.
        User.objects.create_user(
            email="admin@example.com",
            password="AdminPass123!",
            role=User.Role.ADMIN,
            first_name="Admin",
            last_name="User",
        )
        admin_access, _ = self.login("admin@example.com", "AdminPass123!")
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {admin_access}")
        response_admin = self.client.get(self.user_list_url)
        self.assertEqual(response_admin.status_code, status.HTTP_200_OK)

        # Envelope + pagination: expect a dict with "results"
        envelope = response_admin.data
        data = envelope.get("data", envelope)
        self.assertIsInstance(data, dict)
        self.assertIn("results", data)
        self.assertGreaterEqual(len(data["results"]), 2)
