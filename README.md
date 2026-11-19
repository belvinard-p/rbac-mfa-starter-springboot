# rbac-mfa-starter-springboot

A Spring Boot starter that adds **role-based access control (RBAC)** and **TOTP two-factor authentication (MFA)** to an API — the two pieces most generic JWT/auth tutorials skip, built from real production experience securing a bank's Internet Banking platform (JWT, Spring Security, BCrypt, per-role permissions).

## Who this is for

Teams that need to add proper role-based permissions and 2FA to an existing or new Spring Boot API quickly, without re-inventing the authentication layer from scratch.

## Status

🚧 Work in progress — built incrementally, phase by phase.

- [x] **Phase 1 — Domain model**: `User`, `Role` (`ADMIN` / `MANAGER` / `VIEWER`), repository, Spring Security `UserDetails` bridge
- [x] **Phase 2 — JWT authentication**: token generation/validation, auth filter, `/auth/register` and `/auth/login`
- [x] **Phase 2bis — Refresh token rotation**: short-lived (15 min) access tokens, hashed server-side refresh tokens, rotation on every use, and full session revocation on reuse detection
- [x] **Phase 3 — RBAC**: role hierarchy (`ADMIN` > `MANAGER` > `VIEWER`), `@PreAuthorize` on endpoints, admin endpoints to change a role or disable an account, JSON `401`/`403` answers, first administrator created from the environment
- [ ] **Phase 4 — MFA (TOTP)**: enable / verify / disable two-factor authentication
- [ ] **Phase 5 — Hardening**: account lockout after failed attempts, tests, API docs

## API

| Method | Endpoint | Auth required | Description |
|--------|----------|----------------|-------------|
| POST | `/auth/register` | No | Create an account, returns access + refresh token |
| POST | `/auth/login` | No | Authenticate, returns access + refresh token |
| POST | `/auth/refresh` | No (refresh token) | Rotates a refresh token, returns a new pair |
| POST | `/auth/logout` | No (refresh token) | Revokes a refresh token |
| GET | `/api/me` | Yes (Bearer access token) | Returns the authenticated user's identity and role |
| GET | `/api/reports` | `VIEWER` or above | Demo route |
| GET | `/api/manager/dashboard` | `MANAGER` or above | Demo route |
| GET | `/api/admin/users` | `ADMIN` | Lists accounts (never returns passwords or MFA secrets) |
| PUT | `/api/admin/users/{id}/role` | `ADMIN` | Changes a role. Body: `{"role":"MANAGER"}` |
| PUT | `/api/admin/users/{id}/enabled` | `ADMIN` | Enables or disables an account. Body: `{"enabled":false}` |

## Roles

Roles are hierarchical: an `ADMIN` can do everything a `MANAGER` can, and a `MANAGER` everything a `VIEWER` can.

| Route | Anonymous | VIEWER | MANAGER | ADMIN |
|-------|-----------|--------|---------|-------|
| `/api/reports` | 401 | 200 | 200 | 200 |
| `/api/manager/dashboard` | 401 | 403 | 200 | 200 |
| `/api/admin/users` | 401 | 403 | 403 | 200 |

Rules worth knowing:

- **Sign-up always creates a `VIEWER`.** A `role` sent in the sign-up body is ignored. Only an administrator can give a higher role.
- **A role change applies at once.** The role is read from the database on every request, not from the token, so an old token cannot keep a removed privilege.
- **Disabling an account closes its sessions.** Its refresh tokens are revoked, its access token is refused, and it cannot log in.
- **The last active administrator cannot be demoted or disabled** (`409`).

### First administrator

Sign-up gives `VIEWER`, so set these in `.env` to create the first administrator at startup (nothing happens if the account already exists):

```
ADMIN_USERNAME=admin
ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD=at-least-12-characters
```

### Try it

```bash
# log in as the administrator
curl -s -X POST localhost:8080/auth/login -H 'Content-Type: application/json'   -d '{"username":"admin","password":"at-least-12-characters"}'

# list accounts, then promote account 2 to MANAGER
curl -s localhost:8080/api/admin/users -H "Authorization: Bearer $TOKEN"
curl -s -X PUT localhost:8080/api/admin/users/2/role -H "Authorization: Bearer $TOKEN"   -H 'Content-Type: application/json' -d '{"role":"MANAGER"}'
```

## Tech stack

Java 21, Spring Boot, Spring Security, Spring Data JPA, H2 (dev), JJWT, TOTP (`dev.samstevens.totp`), Springdoc OpenAPI, Testcontainers.

## Getting started

Copy `.env.example` to `.env` and set `JWT_SECRET` (generate one with `openssl rand -base64 48`) — the app won't start without it.

```bash
./mvnw spring-boot:run
```

The app starts on `http://localhost:8080`. The H2 console is available at `http://localhost:8080/h2-console`:

- JDBC URL: `jdbc:h2:mem:rbacdb`
- User: `sa`
- Password: *(empty)*

Every endpoint except `/auth/**`, `/h2-console/**` and the OpenAPI/Swagger paths requires a valid `Authorization: Bearer <token>` header. A missing or invalid token gets `401`; a valid token with too low a role gets `403`.

`JWT_SECRET` has no default value: it must have at least 32 bytes, or the application refuses to start.

### Run the tests

```bash
./mvnw test
```

## License

MIT
