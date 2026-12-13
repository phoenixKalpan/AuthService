# AuthService

Spring Boot authentication service with two parts:

1. **OAuth2 / OpenID Connect authorization server** (Spring Authorization Server). Registered clients,
   authorizations and consents are stored in MySQL through JPA. Access tokens are JWTs with custom
   `roles` and `userId` claims, which other services (e.g. ProductService) validate as resource servers.
2. **A simple token API** (`/auth/*`) for signup, login, logout and token validation, backed by a sessions table.

Passwords are hashed with BCrypt. The service registers with Eureka.

## API (`/auth`)

| Endpoint | Body | Result |
|---|---|---|
| `POST /auth/signup` | `{"email","password"}` | `201` with `id`, `email` (never the password); `409` if the email exists |
| `POST /auth/login` | `{"email","password"}` | `200` with `token`, `email`; `401` with the same message for unknown email or wrong password |
| `POST /auth/logout` | `{"token","userId"}` | `204`, or `404` if no active session |
| `POST /auth/validate` | `{"token","userId"}` | `200` if the session is active and not expired, else `401` |

Sessions expire after `auth.session.validity-hours` (default 24).

## Configuration

| Variable | Purpose |
|---|---|
| `DB_URL`, `DB_USER`, `DB_PASSWORD` | MySQL connection |
| `EUREKA_ENABLED`, `EUREKA_URL` | Set `EUREKA_ENABLED=false` to run without a Eureka server; URL default `http://localhost:8761/eureka` |
| `AUTH_DEV_BOOTSTRAP` | `true` turns on the local dev bootstrap below (default `false`) |
| `AUTH_DEV_CLIENT_ID`, `AUTH_DEV_CLIENT_SECRET`, `AUTH_DEV_REDIRECT_URI` | Dev OAuth2 client (default id `dev-client`, redirect `https://oauth.pstmn.io/v1/callback`); the secret is required |
| `AUTH_DEV_ADMIN_EMAIL`, `AUTH_DEV_ADMIN_PASSWORD` | Optional: create one user with the `ADMIN` role |
| `AUTH_JWT_PUBLIC_KEY`, `AUTH_JWT_PRIVATE_KEY` | Locations of the PEM signing keys, e.g. `file:/secrets/auth.pub` |

If the signing keys are not set, a temporary key is generated at startup. That is fine for local development,
but tokens then become invalid on every restart and multiple instances can't share tokens.

Generate a key pair for local testing (keep it out of git):
```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out auth.key
openssl rsa -in auth.key -pubout -out auth.pub
```

## Local dev bootstrap

A fresh database has no OAuth2 client, so no tokens can be issued. For local development, set
`AUTH_DEV_BOOTSTRAP=true` and `AUTH_DEV_CLIENT_SECRET` and the service registers one client at startup
(grant types `authorization_code`, `refresh_token`, `client_credentials`; client secret stored BCrypt-hashed).
If `AUTH_DEV_ADMIN_EMAIL` and `AUTH_DEV_ADMIN_PASSWORD` are also set, it creates a user with the `ADMIN` role,
whose access tokens carry `roles: ["ADMIN"]` and can call ProductService's write endpoints.

Both steps skip anything that already exists, so restarts are safe. It is off by default and must never be
enabled outside local development.

## Run

```bash
./mvnw clean test          # unit tests, no database needed
./mvnw spring-boot:run     # needs MySQL, Eureka (optional) and the variables above
```
