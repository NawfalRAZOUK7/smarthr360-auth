"""Service-level endpoints: health check and public key distribution."""

from django.conf import settings
from django.http import HttpResponse, JsonResponse


def healthz(request):
    """Liveness/readiness probe for compose healthchecks and k8s."""
    return JsonResponse({"status": "ok", "service": "smarthr360-auth"})


def public_key(request):
    """Serve the RS256 public key (PEM).

    Other services MAY fetch this at startup instead of shipping the
    key in their environment. The public key is not a secret.
    """
    key = settings.SIMPLE_JWT.get("VERIFYING_KEY")
    if not key:
        return JsonResponse({"detail": "public key not configured"}, status=503)
    return HttpResponse(key, content_type="application/x-pem-file")
