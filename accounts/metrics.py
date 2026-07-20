"""Custom Prometheus business metrics for the auth service.

These live in the default registry that django-prometheus already exposes at
``/metrics``, so Prometheus scrapes them with no extra wiring. They surface a
*security* signal (failed logins) that the generic HTTP metrics cannot express.

The auth service does not bundle the shared ``smarthr360_integration``
observability factory, so we replicate its idempotent-registration behaviour
here: defining a Counter twice (e.g. under autoreload or repeated imports)
would otherwise raise ``ValueError: Duplicated timeseries``. Naming follows the
platform convention: ``smarthr360_<subsystem>_<unit>``.
"""

from __future__ import annotations

from prometheus_client import REGISTRY, Counter

_NS = "smarthr360"


def _get_counter(name: str, documentation: str, labelnames=()):
    """Return the existing collector for ``name`` if already registered,
    otherwise create it. Mirrors smarthr360_integration.observability."""
    full = name if name.startswith(f"{_NS}_") else f"{_NS}_{name}"
    mapping = getattr(REGISTRY, "_names_to_collectors", {})
    for candidate in (full, f"{full}_total", f"{full}_created"):
        existing = mapping.get(candidate)
        if existing is not None:
            return existing
    return Counter(full, documentation, list(labelnames))


# Reasons: "bad_credentials", "otp_required", "otp_invalid".
failed_logins_total = _get_counter(
    "auth_failed_logins_total",
    "Total failed login attempts, by reason.",
    ["reason"],
)

login_success_total = _get_counter(
    "auth_login_success_total",
    "Total successful logins.",
)
