"""Service-level endpoints: health check and public key distribution."""

import base64
import hashlib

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


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwks(request):
    """RFC 7517 JSON Web Key Set for the RS256 signing key.

    Consumed by services whose external-auth integration expects a JWKS
    URL (e.g. smarthr360_m3_future_skills' HybridJWTAuthentication).
    """
    pem = settings.SIMPLE_JWT.get("VERIFYING_KEY")
    if not pem:
        return JsonResponse({"detail": "public key not configured"}, status=503)

    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    def jwk_entry(pem_text: str) -> dict:
        public_key = load_pem_public_key(pem_text.encode())
        numbers = public_key.public_numbers()
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": hashlib.sha256(pem_text.encode()).hexdigest()[:16],
            "n": _b64url_uint(numbers.n),
            "e": _b64url_uint(numbers.e),
        }

    # Current signing key first, then retiring keys (rotation overlap).
    pems = [pem] + list(getattr(settings, "JWT_ADDITIONAL_PUBLIC_KEYS", []))
    seen, entries = set(), []
    for pem_text in pems:
        entry = jwk_entry(pem_text)
        if entry["kid"] not in seen:
            seen.add(entry["kid"])
            entries.append(entry)

    return JsonResponse({"keys": entries})
