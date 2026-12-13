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
| `EUREKA_URL` | Eureka server, default `http://localhost:8761/eureka` |
| `AUTH_JWT_PUBLIC_KEY`, `AUTH_JWT_PRIVATE_KEY` | Locations of the PEM signing keys, e.g. `file:/secrets/auth.pub` |

If the signing keys are not set, a temporary key is generated at startup. That is fine for local development,
but tokens then become invalid on every restart and multiple instances can't share tokens.

Generate a key pair for local testing (keep it out of git):
```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out auth.key
openssl rsa -in auth.key -pubout -out auth.pub
```

## Run

```bash
./mvnw clean test          # unit tests, no database needed
./mvnw spring-boot:run     # needs MySQL, Eureka (optional) and the variables above
```
