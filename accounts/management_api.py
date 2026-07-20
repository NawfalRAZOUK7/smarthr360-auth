"""User management endpoints: role changes and GDPR erasure.

Role rules (identity administration is ADMIN-only — separation of duties):
  - nobody changes their own role;
  - only ADMIN may assign roles or list/erase users; HR owns people data
    but not identity administration.
Every change is audit-logged (RoleChange) and takes effect in tokens
at the next refresh (claims are embedded at issue time). The audit trail
is surfaced read-only to ADMIN and AUDITOR via ``AuditLogView``.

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

from .access import is_admin
from .models import RoleChange, TOTPDevice, User
from .permissions import IsAuditorReadOnly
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
        # Identity & role management is ADMIN-only (separation of duties):
        # HR owns people data but must not assign roles or manage accounts.
        if not is_admin(actor):
            return Response(
                {"detail": "Admin role required to manage user roles."},
                status=status.HTTP_403_FORBIDDEN,
            )
        if actor.pk == target.pk:
            return Response(
                {"detail": "You cannot change your own role."},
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


class AuditLogView(ApiResponseMixin, APIView):
    """GET /api/auth/audit/ — security audit trail (ADMIN & AUDITOR, read-only).

    Surfaces who-did-what for identity administration: every role change
    (actor, target, old→new, when) plus recent failed-login / lockout
    activity from django-axes. Read-only by construction.
    """

    permission_classes = [IsAuditorReadOnly]

    def get(self, request):
        role_changes = [
            {
                "id": rc.id,
                "target_user_id": rc.user_id,
                "target_email": rc.user.email if rc.user_id else None,
                "actor_email": rc.changed_by.email if rc.changed_by_id else "system",
                "old_role": rc.old_role,
                "new_role": rc.new_role,
                "at": rc.created_at.isoformat(),
            }
            for rc in RoleChange.objects.select_related("user", "changed_by")[:100]
        ]

        login_events = []
        try:  # django-axes is optional/config-dependent
            from axes.models import AccessAttempt

            for a in AccessAttempt.objects.order_by("-attempt_time")[:50]:
                login_events.append(
                    {
                        "username": a.username,
                        "ip_address": a.ip_address,
                        "failures": a.failures_since_start,
                        "at": a.attempt_time.isoformat() if a.attempt_time else None,
                    }
                )
        except Exception:  # noqa: BLE001 - axes not installed / different schema
            login_events = []

        return Response(
            {
                "role_changes": role_changes,
                "login_events": login_events,
                "counts": {
                    "role_changes": len(role_changes),
                    "login_events": len(login_events),
                },
            }
        )
