"""Post-registration provisioning ("user.registered" hook).

Instead of a bespoke webhook receiver + shared secret, provisioning
reuses each sibling service's EXISTING lazy-creation endpoint: auth
calls it once with the NEW USER'S OWN token, so the target service
authenticates/authorizes exactly as it would for a real first request.
For core-hr that is `GET /api/hr/employees/me/`, which creates the
employee profile from token claims — proactively, at registration
time, instead of at the user's first visit.

Configure with a comma-separated list of URLs:

    AUTH_PROVISIONING_URLS=http://core-hr:8000/api/hr/employees/me/

Best-effort by design: a sibling being down never breaks registration
(the lazy path still exists as the fallback).
"""

from __future__ import annotations

import logging
import urllib.request

from django.conf import settings

logger = logging.getLogger(__name__)

TIMEOUT_SECONDS = 3


def provision_user(access_token: str) -> list[str]:
    """Call each configured provisioning URL with the user's token.

    Returns the list of URLs that answered 2xx (for logging/tests).
    """
    urls = [
        u.strip()
        for u in getattr(settings, "AUTH_PROVISIONING_URLS", "").split(",")
        if u.strip()
    ]
    provisioned: list[str] = []
    for url in urls:
        try:
            request = urllib.request.Request(
                url, headers={"Authorization": f"Bearer {access_token}"}
            )
            with urllib.request.urlopen(  # noqa: S310
                request, timeout=TIMEOUT_SECONDS
            ) as response:
                if 200 <= response.status < 300:
                    provisioned.append(url)
                    logger.info("provisioned %s", url)
                else:
                    logger.warning(
                        "provisioning %s returned %s", url, response.status
                    )
        except Exception as exc:
            logger.warning("provisioning %s failed: %s", url, exc)
    return provisioned
