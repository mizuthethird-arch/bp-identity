# bp-identity

Staff sign-in for Bar Praza: password, magic link and code, PIN on a remembered device, sessions and refresh tokens, password reset, the self PIN, the signing keys (JWKS) and service tokens. Extracted from the monolith with its git history (T041). Node 22, Express 5 on `@barpraza/service-kit`, MySQL 8.4.

## Routes

The browser reaches every route through the gateway at `/api/v1/...`. Identity keeps the `/api/v1` paths, because its cookie paths are browser paths.

- `POST /api/v1/staff/auth/login`, `magic-link`, `magic-link/verify`, `password/forgot`, `password/reset`, `pin`, `refresh`, `logout`
- `GET /api/v1/staff/auth/me`, `csrf`, `GET` and `DELETE /api/v1/staff/auth/device`, `PUT /api/v1/staff/me/pin`
- `GET /.well-known/jwks.json`: public signing keys, cached for 5 minutes.
- `POST /internal/oauth/token`: OAuth client credentials for service tokens (`application/x-www-form-urlencoded`: `grant_type=client_credentials`, `client_id`, `client_secret`, `scope`). Tokens last `SERVICE_TOKEN_TTL_SECONDS` (5 minutes) with audience `service`. Clients come from `SERVICE_CLIENT_SCOPES` (`scheduler=jobs.run`) and the secret file `service_client_secret_<client>` in `SERVICE_CLIENT_SECRETS_DIR`.
- `GET /internal/staff` (service token, scope `staff.read`): the names of everyone who has been on the staff of the venue, for the working-time record.
- `POST /internal/staff/{id}/pin-check` (scope `staff.pin`): checks the PIN of an active person for a clock-in. Wrong PINs count towards the lock.

## Data

The identity database holds `users`, `staff_members`, `sessions`, `refresh_tokens`, `auth_attempts`, `password_resets`, `roles`, `permissions`, `role_permissions`, `devices` (with the remembered-device token state), `staff_pins`, `magic_links`, `magic_link_codes` (and the `magic_links_with_codes` view), the `venues` reference (id and name only, no foreign keys to it) and the `outbox`. Audit events go to the outbox as `audit.entry`; bp-ops stores them.

`pnpm migrate up` runs the migrations in `migrations/`. `pnpm seed` creates the default venue, its roles and the development staff accounts. For dev data from the monolith, run `scripts/copy-from-legacy.ts` in bp-platform.

With `RETENTION=on`, once a day `src/jobs/retention.ts` deletes sessions and sign-in links 30 days after they end, and sign-in attempts after 12 months. The names of former staff stay, because the working-time record of four years needs them.

## Settings

See `.env.example`. Secrets come from Docker secrets through `<VAR>_FILE`: `DB_PASSWORD`, `JWT_SIGNING_KEYS` (the `{"keys": [...]}` set of `make secrets`), `JWT_ACTIVE_KID`, `MAGIC_LINK_CODE_PEPPER`, `MFA_SECRET_KEY` (32 characters or more; losing it means everybody enrols their authenticator again). Passkeys belong to the host of `PANEL_URL`. Every owner needs an authenticator app or a passkey to sign in; `OWNER_FACTOR_EXEMPT` (emails or `@domain` entries, empty by default) leaves some out and is only for demos and tests.

## Run the tests (Docker only)

```bash
sh scripts/docker-test.sh "pnpm test:ci"
```

The tests start MySQL with Testcontainers (`test/global-setup.ts`). Coverage must stay at 98%.

## CI

`.github/workflows/ci.yml` calls the shared `service-ci.yml` of bp-platform. It needs the repo secret `BP_READ_TOKEN`.
