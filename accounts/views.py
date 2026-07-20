# accounts/views.py (updated with ApiResponseMixin)

from rest_framework import generics, permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken

from config.api_mixins import ApiResponseMixin

from .models import LoginActivity, User
from .permissions import IsAdminRole
from .schemas import (
    change_password_schema,
    email_verification_schema,
    login_schema,
    logout_schema,
    me_schema,
    password_reset_schema,
    register_schema,
    request_email_verification_schema,
    request_password_reset_schema,
    user_list_schema,
)
from .serializers import (
    ChangePasswordSerializer,
    EmailVerificationSerializer,
    LoginSerializer,
    LogoutSerializer,
    PasswordResetSerializer,
    RegisterSerializer,
    RequestEmailVerificationSerializer,
    RequestPasswordResetSerializer,
    UserSerializer,
)


def get_tokens_for_user(user: User):
    """Issue a token pair carrying the claims other SmartHR360 services
    need to authorize requests WITHOUT calling back to this service
    (see smarthr360-jwt-auth). Claims are set on the refresh token so
    they survive the refresh flow into every new access token."""
    refresh = RefreshToken.for_user(user)
    refresh["email"] = user.email
    refresh["role"] = user.role
    refresh["groups"] = list(user.groups.values_list("name", flat=True))
    refresh["is_superuser"] = bool(user.is_superuser)
    return {
        "refresh": str(refresh),
        "access": str(refresh.access_token),
    }


@register_schema
class RegisterView(ApiResponseMixin, generics.CreateAPIView):
    serializer_class = RegisterSerializer
    permission_classes = [permissions.AllowAny]
    throttle_scope = "auth_register"

    def get_throttles(self):
        from rest_framework.throttling import ScopedRateThrottle

        return [ScopedRateThrottle()]

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        tokens = get_tokens_for_user(user)

        # "user.registered" provisioning: proactively create the user's
        # records in sibling services (e.g. core-hr profile) using the
        # new user's own token. Best-effort; lazy creation remains the
        # fallback if a sibling is down.
        from .provisioning import provision_user

        provisioned = provision_user(tokens["access"])

        payload = {
            "user": UserSerializer(user).data,
            "tokens": tokens,
            "provisioned": provisioned,
        }
        return Response(payload, status=status.HTTP_201_CREATED)


@login_schema
class LoginView(ApiResponseMixin, APIView):
    permission_classes = [permissions.AllowAny]
    throttle_scope = "auth_login"

    def get_throttles(self):
        from rest_framework.throttling import ScopedRateThrottle

        return [ScopedRateThrottle()]

    def post(self, request):
        from .metrics import failed_logins_total, login_success_total

        serializer = LoginSerializer(data=request.data, context={"request": request})
        try:
            serializer.is_valid(raise_exception=True)
        except Exception:
            # Wrong username/password (or otherwise invalid credentials).
            failed_logins_total.labels(reason="bad_credentials").inc()
            raise
        user = serializer.validated_data["user"]

        # Two-factor: once a confirmed TOTP device exists, credentials
        # alone are not enough — a valid `otp` must accompany the login.
        from .models import TOTPDevice

        device = TOTPDevice.objects.filter(user=user, confirmed=True).first()
        if device is not None:
            otp = request.data.get("otp", "")
            if not otp:
                failed_logins_total.labels(reason="otp_required").inc()
                return Response(
                    {"detail": "otp_required",
                     "message": "Two-factor code required."},
                    status=status.HTTP_401_UNAUTHORIZED,
                )
            if not device.verify(otp):
                failed_logins_total.labels(reason="otp_invalid").inc()
                return Response(
                    {"detail": "otp_invalid",
                     "message": "Invalid two-factor code."},
                    status=status.HTTP_401_UNAUTHORIZED,
                )

        login_success_total.inc()
        tokens = get_tokens_for_user(user)
        return Response({
            "user": UserSerializer(user).data,
            "tokens": tokens,
        }, status=status.HTTP_200_OK)


@change_password_schema
class ChangePasswordView(ApiResponseMixin, APIView):
    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        serializer = ChangePasswordSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({"detail": "Password changed successfully."}, status=200)


@logout_schema
class LogoutView(ApiResponseMixin, APIView):
    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        serializer = LogoutSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        LoginActivity.objects.create(
            user=request.user,
            action=LoginActivity.Action.LOGOUT,
            success=True,
            ip_address=request.META.get("REMOTE_ADDR"),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
        )

        return Response({"detail": "Logged out successfully."}, status=200)


@me_schema
class MeView(ApiResponseMixin, generics.RetrieveAPIView):
    serializer_class = UserSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        return self.request.user


@user_list_schema
class UserListView(ApiResponseMixin, generics.ListAPIView):
    queryset = User.objects.all().order_by("email")
    serializer_class = UserSerializer
    # Listing accounts is identity administration — ADMIN only.
    permission_classes = [IsAdminRole]


@request_password_reset_schema
class RequestPasswordResetView(ApiResponseMixin, APIView):
    permission_classes = [permissions.AllowAny]
    throttle_scope = "password_reset"

    def get_throttles(self):
        from rest_framework.throttling import ScopedRateThrottle

        return [ScopedRateThrottle()]

    def post(self, request):
        serializer = RequestPasswordResetSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        token_obj = serializer.save()

        data = {"detail": "If an account exists, a reset link has been sent."}

        from django.conf import settings as dj_settings
        if dj_settings.DEBUG and token_obj is not None:
            data["debug_token"] = token_obj.token

        return Response(data, status=200)


@password_reset_schema
class PasswordResetView(ApiResponseMixin, APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = PasswordResetSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({"detail": "Password reset successfully."}, status=200)


@request_email_verification_schema
class RequestEmailVerificationView(ApiResponseMixin, APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = RequestEmailVerificationSerializer(
            data=request.data,
            context={"request": request},
        )
        serializer.is_valid(raise_exception=True)
        token_obj = serializer.save()

        data = {"detail": "A verification email has been sent."}
        from django.conf import settings as dj_settings
        if dj_settings.DEBUG:
            data["debug_token"] = token_obj.token

        return Response(data, status=200)


@email_verification_schema
class EmailVerificationView(ApiResponseMixin, APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = EmailVerificationSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({"detail": "Email address verified successfully."}, status=200)
