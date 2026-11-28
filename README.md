# rbac-mfa-starter-springboot

[![ci](https://github.com/belvinard-p/rbac-mfa-starter-springboot/actions/workflows/ci.yml/badge.svg)](https://github.com/belvinard-p/rbac-mfa-starter-springboot/actions/workflows/ci.yml)

**[Live demo](https://belvinard-p.github.io/rbac-mfa-starter-springboot/)** (free hosting: the first load can take up to a minute)

A Spring Boot starter project for APIs that need roles and two-factor authentication: JWT login, rotating refresh tokens, role-based access control (RBAC) and TOTP codes (Google Authenticator, Microsoft Authenticator, Authy).

Clone it, keep the security layer and replace the two demo routes with your own endpoints.

## What is included

| Area | Behaviour |
|------|-----------|
| Authentication | Sign-up, login, BCrypt password hashes, 15-minute JWT access tokens |
| Sessions | Opaque refresh tokens, stored hashed, replaced at every use. A token used twice closes every session of the account |
| Roles | `ADMIN` > `MANAGER` > `VIEWER`, enforced on URLs and with `@PreAuthorize` |
| Administration | Change a role, disable, unlock, reset the two-factor authentication of a user |
| Two-factor | QR code enrolment, two-step login, 10 single-use backup codes |
| Protection | Account lock after 5 wrong passwords, separate lock on wrong two-factor codes |
| Quality | Integration tests through the real security filter chain, GitHub Actions workflow, Swagger UI |

## Getting started

You need Java 21 or later. The database is H2 in memory, so there is nothing else to install.

```bash
cp .env.example .env
```

Set the two keys in `.env`. The application refuses to start without them.

```bash
openssl rand -base64 48   # JWT_SECRET (at least 32 bytes)
openssl rand -base64 32   # MFA_ENCRYPTION_KEY (exactly 32 bytes)
```

To create the first administrator at startup, also set `ADMIN_USERNAME`, `ADMIN_EMAIL` and `ADMIN_PASSWORD` (at least 12 characters). Sign-up only creates `VIEWER` accounts.

```bash
./mvnw spring-boot:run
```

Open <http://localhost:8080/swagger-ui.html>, log in with `/auth/login`, then paste the `token` in **Authorize**.

### Run the tests

```bash
./mvnw verify
```

The tests use their own keys and ignore your `.env`.

## Visual demo

A small web page (plain HTML, CSS and JavaScript) shows the whole flow: sign in, QR code enrolment, backup codes, role-based access and user administration. It calls the real API.

Add `DEMO_UI_ENABLED=true` to `.env`, run the application and open <http://localhost:8080/demo>.

| Account | Role | Password |
|---------|------|----------|
| `alice` | `ADMIN` | `Demo-password-2026` |
| `manu` | `MANAGER` | `Demo-password-2026` |
| `vera` | `VIEWER` | `Demo-password-2026` |
| `sam` | `VIEWER`, disabled | `Demo-password-2026` |

These accounts have a public password. The demo is off by default, works only with the in-memory database and must never be enabled next to real data.

### Putting the demo online

`render.yaml` deploys it on Render (**New > Blueprint**, then choose the repository). It sets `DEMO_PUBLIC=true`, which changes this for strangers:

- the shared accounts cannot be disabled, locked, given another role or enrolled in two-factor;
- sign-up only accepts `@example.com` addresses, up to 100 accounts;
- all data is reset every hour;
- the sign-in page offers the shared accounts.

To try two-factor or the account lock online, a visitor creates their own account.

The free server sleeps when unused. `docs/index.html`, published with GitHub Pages, is the address to share: it shows a waiting screen and opens the demo as soon as the server answers. If you deploy your own copy, change the address in that file.

## API

| Method | Endpoint | Who | Description |
|--------|----------|-----|-------------|
| POST | `/auth/register` | Anyone | Creates a `VIEWER` account, returns access and refresh tokens |
| POST | `/auth/login` | Anyone | Returns the tokens, or `mfaRequired` and `mfaToken` |
| POST | `/auth/mfa/verify` | Holder of a `mfaToken` | Second step of the login: `{"mfaToken":"...","code":"123456"}` |
| POST | `/auth/refresh` | Holder of a refresh token | Returns a new pair of tokens |
| POST | `/auth/logout` | Holder of a refresh token | Revokes it |
| GET | `/api/me` | Signed in | Username and role |
| GET | `/api/mfa` | Signed in | Two-factor status and backup codes left |
| POST | `/api/mfa/setup` | Signed in | New secret and QR code: `{"password":"..."}` |
| POST | `/api/mfa/enable` | Signed in | Activates it: `{"code":"123456"}`. Returns the backup codes |
| POST | `/api/mfa/disable` | Signed in | `{"password":"...","code":"..."}` |
| POST | `/api/mfa/backup-codes` | Signed in | Replaces the backup codes: `{"code":"123456"}` |
| GET | `/api/reports` | `VIEWER` and above | Demo route |
| GET | `/api/manager/dashboard` | `MANAGER` and above | Demo route |
| GET | `/api/admin/users` | `ADMIN` | Lists accounts, without passwords or secrets |
| PUT | `/api/admin/users/{id}/role` | `ADMIN` | `{"role":"MANAGER"}` |
| PUT | `/api/admin/users/{id}/enabled` | `ADMIN` | `{"enabled":false}` |
| POST | `/api/admin/users/{id}/unlock` | `ADMIN` | Lifts the password and two-factor locks |
| DELETE | `/api/admin/users/{id}/mfa` | `ADMIN` | For a user who lost the phone and the backup codes |

A missing or invalid access token gets `401`. A valid token with too low a role gets `403`.

## Two-factor authentication

1. Call `/api/mfa/setup` with your password. Paste `qrCodeDataUri` in a browser address bar and scan the image, or type `secret` in the app.
2. Call `/api/mfa/enable` with the 6-digit code. Save the backup codes: they are shown once.
3. Log in again. `/auth/login` now answers with `mfaRequired` and a `mfaToken`. Send it with a code to `/auth/mfa/verify` within 5 minutes.

```bash
curl -s -X POST localhost:8080/api/mfa/setup -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"password":"your-password"}'
curl -s -X POST localhost:8080/api/mfa/enable -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"code":"123456"}'
curl -s -X POST localhost:8080/auth/mfa/verify -H 'Content-Type: application/json' -d '{"mfaToken":"...","code":"123456"}'
```

## Security choices

- **The password alone opens no session** once two-factor is on. The `mfaToken` is an opaque, short-lived, single-use value, not an access token.
- **TOTP secrets are encrypted** with AES-256-GCM and bound to their account. Backup codes are stored as keyed hashes.
- **A TOTP code works once.** An accepted code, or an older one, is refused afterwards.
- **Guessing is limited.** Five wrong passwords lock new logins for 15 minutes. The answer stays the same `401`, so it does not reveal which accounts exist. Five wrong attempts on the two-factor steps lock them for 15 minutes (`429`).
- **Role changes and disabled accounts apply at once.** The account is read from the database at every request.
- **The last active administrator** cannot be demoted or disabled (`409`).
- **Enabling two-factor deletes the refresh tokens.** Access tokens already issued stay valid until they expire.

## Before using it in production

This project is a starting point. Plan at least these changes:

- Replace H2 with a real database, and `ddl-auto: update` with versioned migrations (Flyway or Liquibase).
- Serve it over HTTPS only, and keep the two keys in a secret manager. Changing `MFA_ENCRYPTION_KEY` forces every user to set up two-factor again.
- Add rate limiting per IP address. The account lock slows down guessing, but anyone who knows a username can trigger it.
- Add what your product needs and this starter does not have: email verification, password change and reset, audit log.
- Keep the H2 console off (it is off unless `H2_CONSOLE_ENABLED=true`) and decide whether Swagger UI stays public (`SPRINGDOC_API_DOCS_ENABLED=false` and `SPRINGDOC_SWAGGER_UI_ENABLED=false` turn it off).

## Local database console

With `H2_CONSOLE_ENABLED=true` in `.env`, the console is at <http://localhost:8080/h2-console> (JDBC URL `jdbc:h2:mem:rbacdb`, user `sa`, empty password).

## Tech stack

Java 21, Spring Boot, Spring Security, Spring Data JPA, H2, JJWT, `dev.samstevens.totp`, springdoc-openapi, JUnit and MockMvc.

## License

[MIT](LICENSE)
