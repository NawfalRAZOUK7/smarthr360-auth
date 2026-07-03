"""Local development / test settings.

If no RS256 keypair is configured, generate an EPHEMERAL in-memory pair
so `manage.py runserver` and the test suite work out of the box.
Never used in production (production.py requires real keys).
"""

import sys

from .base import *  # noqa: F401,F403

DEBUG = True

if not SIMPLE_JWT["SIGNING_KEY"]:  # noqa: F405
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    _key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    SIMPLE_JWT["SIGNING_KEY"] = _key.private_bytes(  # noqa: F405
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    SIMPLE_JWT["VERIFYING_KEY"] = (  # noqa: F405
        _key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    print(
        "smarthr360-auth: using EPHEMERAL RS256 keys (dev only). "
        "Run scripts/generate_rsa_keys.sh in the platform repo for stable keys.",
        file=sys.stderr,
    )

# Faster tests: no lockout middleware or throttling interference
if "test" in sys.argv:
    AXES_ENABLED = False
    EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
    REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"] = {  # noqa: F405
        key: None
        for key in REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"]  # noqa: F405
    }
