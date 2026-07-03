"""User management endpoints: role changes and GDPR erasure.

Role rules:
  - nobody changes their own role;
  - ADMIN may assign any role to anyone;
  - HR may assign EMPLOYEE / MANAGER / HR, but may not touch ADMINs
    nor grant ADMIN.
Every change is audit-logged (RoleChange) and takes effect in tokens
at the next refresh (claims are embedded at issue time).

Erasure (GDPR right-to-erasure, cahier des charges compliance):
personal data is ANONYMIZED rather than row-deleted so that
cross-service `user_id` references stay consistent; all outstanding
refresh tokens are blacklisted and the account is deactivated.
"""

from __future__ import annotations

from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from config.api_mixins import ApiResponseMixin

from .access import has_hr_access, is_admin
from .models import RoleChange, TOTPDevice, User
from .serializers import UserSerializer


def _blacklist_all_tokens(user) -> int:
    from rest_framework_simplejwt.token_blacklist.models import (
        BlacklistedToken,
        OutstandingToken,
    )

    count = 0
    for outstanding in OutstandingToken.objects.filter(user=user):
        _, created = BlacklistedToken.objects.get_or_create(token=outstanding)
        count += int(created)
    return count


def _anonymize(user) -> None:
    user.email = f"deleted-{user.id}@anonymized.invalid"
    user.username = f"deleted-{user.id}"
    user.first_name = ""
    user.last_name = ""
    user.is_active = False
    user.set_unusable_password()
    user.save()

    TOTPDevice.objects.filter(user=user).delete()
    user.password_reset_tokens.all().delete()
    user.email_verification_tokens.all().delete()
    _blacklist_all_tokens(user)


class RoleUpdateView(ApiResponseMixin, APIView):
    """PATCH /api/auth/users/<id>/role/ {role}"""

    permission_classes = [permissions.IsAuthenticated]

    def patch(self, request, pk):
        new_role = request.data.get("role", "")
        if new_role not in User.Role.values:
            return Response(
                {"detail": f"role must be one of {list(User.Role.values)}."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            target = User.objects.get(pk=pk)
        except User.DoesNotExist:
            return Response(
                {"detail": "User not found."}, status=status.HTTP_404_NOT_FOUND
            )

        actor = request.user
        if actor.pk == target.pk:
            return Response(
                {"detail": "You cannot change your own role."},
                status=status.HTTP_403_FORBIDDEN,
            )
        allowed = is_admin(actor) or (
            has_hr_access(actor)
            and new_role != User.Role.ADMIN
            and target.role != User.Role.ADMIN
        )
        if not allowed:
            return Response(
                {"detail": "Insufficient permissions for this role change."},
                status=status.HTTP_403_FORBIDDEN,
            )

        old_role = target.role
        if old_role == new_role:
            return Response(
                {"detail": "User already has this role.", "role": new_role}
            )
        target.role = new_role
        target.save()  # post_save signal resyncs the base group
        RoleChange.objects.create(
            user=target, changed_by=actor, old_role=old_role, new_role=new_role
        )
        return Response(
            {
                "user": UserSerializer(target).data,
                "old_role": old_role,
                "new_role": new_role,
                "note": "Existing access tokens keep the old role claim "
                        "until the next refresh (max 15 minutes).",
            }
        )


class SelfEraseView(ApiResponseMixin, APIView):
    """POST /api/auth/me/erase/ {password, otp?} — GDPR self-erasure."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        user = request.user
        if not user.check_password(request.data.get("password", "")):
            return Response(
                {"detail": "Password confirmation failed."},
                status=status.HTTP_403_FORBIDDEN,
            )
        device = TOTPDevice.objects.filter(user=user, confirmed=True).first()
        if device is not None and not device.verify(request.data.get("otp", "")):
            return Response(
                {"detail": "Valid two-factor code required."},
                status=status.HTTP_403_FORBIDDEN,
            )
        user_id = user.id
        _anonymize(user)
        return Response(
            {
                "detail": "Account erased. Personal data anonymized, "
                          "sessions revoked.",
                "user_id": user_id,
            }
        )


class AdminEraseUserView(ApiResponseMixin, APIView):
    """DELETE /api/auth/users/<id>/ — ADMIN-only erasure (e.g. GDPR
    requests handled by the organization)."""

    permission_classes = [permissions.IsAuthenticated]

    def delete(self, request, pk):
        if not is_admin(request.user):
            return Response(
                {"detail": "Admin role required."},
                status=status.HTTP_403_FORBIDDEN,
            )
        if int(pk) == int(request.user.pk):
            return Response(
                {"detail": "Use /api/auth/me/erase/ for your own account."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            target = User.objects.get(pk=pk)
        except User.DoesNotExist:
            return Response(
                {"detail": "User not found."}, status=status.HTTP_404_NOT_FOUND
            )
        _anonymize(target)
        return Response(
            {"detail": "Account erased. Personal data anonymized, "
                       "sessions revoked.", "user_id": target.id}
        )
