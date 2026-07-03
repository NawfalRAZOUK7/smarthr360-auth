"""TOTP two-factor authentication endpoints."""

from __future__ import annotations

import pyotp
from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from config.api_mixins import ApiResponseMixin

from .models import TOTPDevice


class TwoFactorSetupView(ApiResponseMixin, APIView):
    """POST /api/auth/2fa/setup/ — create (or re-create) an unconfirmed
    device and return the secret + otpauth URI for the authenticator app."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        device, _ = TOTPDevice.objects.update_or_create(
            user=request.user,
            defaults={"secret": pyotp.random_base32(), "confirmed": False},
        )
        return Response(
            {
                "secret": device.secret,
                "otpauth_uri": device.provisioning_uri(),
                "detail": "Scan the URI with your authenticator app, then "
                          "confirm with POST /api/auth/2fa/activate/.",
            },
            status=status.HTTP_201_CREATED,
        )


class TwoFactorActivateView(ApiResponseMixin, APIView):
    """POST /api/auth/2fa/activate/ {otp} — confirm the device."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        device = TOTPDevice.objects.filter(user=request.user).first()
        if device is None:
            return Response(
                {"detail": "No device pending. Call 2fa/setup/ first."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not device.verify(request.data.get("otp", "")):
            return Response(
                {"detail": "Invalid one-time code."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        device.confirmed = True
        device.save(update_fields=["confirmed"])
        return Response({"detail": "Two-factor authentication enabled."})


class TwoFactorDisableView(ApiResponseMixin, APIView):
    """POST /api/auth/2fa/disable/ {otp} — turn 2FA off (requires a
    valid current code, so a stolen session cannot silently disable it)."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        device = TOTPDevice.objects.filter(
            user=request.user, confirmed=True
        ).first()
        if device is None:
            return Response(
                {"detail": "Two-factor authentication is not enabled."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not device.verify(request.data.get("otp", "")):
            return Response(
                {"detail": "Invalid one-time code."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        device.delete()
        return Response({"detail": "Two-factor authentication disabled."})
