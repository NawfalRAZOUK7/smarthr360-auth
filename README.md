# smarthr360-auth

**Identity microservice of the SmartHR360 platform.** The only service
that knows passwords. Issues RS256-signed JWTs that every other service
verifies locally via [`smarthr360-jwt-auth`](https://github.com/NawfalRAZOUK7/smarthr360).

Part of [SmartHR360](https://github.com/NawfalRAZOUK7/smarthr360) — a
predictive HR platform built as microservices.

## Responsibilities

| Owns | Provides |
|---|---|
| Users, roles (Employee / Manager / HR / Admin), groups | `POST /api/auth/register/`, `login/`, `refresh/`, `logout/` |
| Login activity, lockout (django-axes) | `GET /api/auth/me/`, `GET /api/auth/users/` (HR/Admin) |
| Email verification & password reset tokens | password-reset & email-verify flows |
| RS256 private key (signs all platform tokens) | `GET /.well-known/jwt-public-key.pem`, `GET /healthz/` |

Token claims: `user_id`, `email`, `role`, `groups`, `is_superuser` —
everything downstream services need for authorization without calling
this service.

## Quickstart

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # dev works without real keys (ephemeral RS256)
python manage.py migrate
python manage.py runserver 0.0.0.0:8000
```

API docs: `http://localhost:8000/docs/` · Tests: `python manage.py test` (38 tests)

## JWT keys (production)

```bash
# in the platform repo:
./scripts/generate_rsa_keys.sh
# private key -> this service only (JWT_PRIVATE_KEY_FILE)
# public key  -> all services (SMARTHR_JWT_PUBLIC_KEY_FILE)
```

## Architecture notes

- Extracted from the legacy monolith backend; `hr`, `reviews`,
  `wellbeing` now live in `smarthr360-core-hr`.
- Access tokens are short-lived (15 min default); revocation is handled
  by refresh-token rotation + blacklist.
- No other service may read this service's database.
