"""Production settings — real RS256 keys are mandatory."""

from .base import *  # noqa: F401,F403

DEBUG = False

if not SIMPLE_JWT["SIGNING_KEY"] or not SIMPLE_JWT["VERIFYING_KEY"]:  # noqa: F405
    raise RuntimeError(
        "smarthr360-auth production requires JWT_PRIVATE_KEY(_FILE) and "
        "JWT_PUBLIC_KEY(_FILE) environment variables."
    )

SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
