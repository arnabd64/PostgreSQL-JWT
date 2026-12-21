# PostgreSQL JWT

Simple, hardened PostgreSQL functions for issuing, rotating, and verifying JWTs directly inside your database.

This repository is meant to be easy to reuse: if you want JWT lifecycle management in your own PostgreSQL setup, you can copy the SQL from `pgjwt.sql`, adjust the deployment configuration (`issuer` and `audience`), and run it in your database.

## What This Script Does

The SQL script creates a dedicated `jwt` schema, configuration and session tables, least-privilege roles, and functions that let you:

- issue signed access and refresh token pairs from an authoritative table
- verify access JWT signatures, headers, issuers, audiences, and expiration
- atomically rotate refresh tokens and issue fresh access tokens with up-to-date permissions
- revoke refresh sessions server-side

### Public API

- `jwt.issue_tokens(p_subject uuid, p_tenant uuid)` — issues an initial access and refresh token pair for an authorized `(subject, tenant)` pair (callable by `jwt_issuer`).
- `jwt.issue_access_token(p_refresh_token text)` — validates a refresh token, atomically rotates its session ID, reloads current grants, and returns a new access token and replacement refresh token (callable by `jwt_consumer`).
- `jwt.verify_token(p_access_token text)` — verifies an access token and returns its decoded claims as `jsonb` (callable by `jwt_consumer`).

Internal helpers (`jwt._b64url_encode`, `jwt._b64url_decode`, `jwt._header`, `jwt._now_epoch`, `jwt._signature`, `jwt._sign_payload`, `jwt._verify`, `jwt._token_pair`) are private to the `jwt` schema and not executable by application roles.

## Requirements

- PostgreSQL with a **UTF-8** database
- `pgcrypto` extension (the script runs `CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;`)
- A trusted database owner role to run the installation script (one that application runtime roles cannot assume)

> **Note:** If `pgcrypto` is already installed in a schema other than `public`, update the `public.gen_random_bytes` and `public.hmac` references in `pgjwt.sql`. Untrusted roles must not have `CREATE` privileges on the extension schema.

## Configuration & Roles

Instead of relying on a session setting (`app.jwt_secret`), this setup stores the signing key and token profile inside `jwt.config` and isolates access using `SECURITY DEFINER` functions and two `NOLOGIN` group roles:

- **`jwt.config`** — single-row table holding a randomly generated 32-byte `signing_key` (created automatically via `public.gen_random_bytes(32)`), `issuer`, and `audience`.
- **`jwt.authorizations`** — source of truth for `(subject, tenant)` membership, `role_name`, and `permissions`.
- **`jwt.refresh_sessions`** — tracks the active refresh token ID (`jti`) and expiration for each session.
- **`jwt_issuer`** — group role granted `EXECUTE` on `jwt.issue_tokens(uuid, uuid)` (intended for your login/authentication backend).
- **`jwt_consumer`** — group role granted `EXECUTE` on `jwt.verify_token(text)` and `jwt.issue_access_token(text)` (intended for your API/resource backend).

Runtime roles are revoked from reading `jwt.config` or calling internal signing helpers directly.

## Installation

1. Before running `pgjwt.sql`, update the placeholder `issuer` and `audience` values in the `INSERT INTO jwt.config` statement to match your deployment (for example, `'https://auth.yourdomain.com'` and `'your-api'`).
2. Run `pgjwt.sql` once as a trusted owner role:

```bash
psql -d your_database_name -f pgjwt.sql
```

3. Grant the group roles to your backend database login roles:

```sql
GRANT jwt_issuer TO your_auth_service_role;
GRANT jwt_consumer TO your_api_service_role;
```

4. Populate `jwt.authorizations` from your trusted user/permission management system:

```sql
INSERT INTO jwt.authorizations (subject, tenant, role_name, permissions)
VALUES (
    '11111111-1111-1111-1111-111111111111'::uuid,
    '22222222-2222-2222-2222-222222222222'::uuid,
    'authenticated',
    ARRAY['read:profile', 'write:profile']
);
```

## Usage Examples

### Issue Access And Refresh Tokens

Call this from a role with `jwt_issuer` membership after authenticating the user:

```sql
SELECT jwt.issue_tokens(
    '11111111-1111-1111-1111-111111111111'::uuid,
    '22222222-2222-2222-2222-222222222222'::uuid
);
```

Returns JSON like:

```json
{
  "access_token": "...",
  "refresh_token": "...",
  "token_type": "Bearer"
}
```

### Verify An Access Token

Call this from a role with `jwt_consumer` membership (verify once per request rather than once per result row):

```sql
SELECT jwt.verify_token('your.access.token');
```

If the token is valid, the decoded payload is returned as `jsonb`. Refresh tokens are rejected by `jwt.verify_token`.

### Rotate A Refresh Token And Issue A New Access Token

Call this on your writable primary database from a role with `jwt_consumer` membership:

```sql
SELECT jwt.issue_access_token('your.refresh.token');
```

Returns JSON with a new `access_token` and a **replacement `refresh_token`**:

```json
{
  "access_token": "...",
  "refresh_token": "...",
  "token_type": "Bearer"
}
```

> **Important:** Refresh tokens are single-use. The old refresh token is consumed atomically on commit, so the client must save the new `refresh_token` and serialize concurrent refresh requests.

## Token Behavior

- **Access token expiry:** 30 minutes (`1800` seconds)
- **Refresh session expiry:** 7 days (`604800` seconds) from initial issuance (rotation preserves the original 7-day deadline)
- **Signing algorithm:** `HS256` with a fixed header (`{"alg":"HS256","typ":"JWT"}`)
- **Max token size:** `8192` bytes
- **Token type claims:** `ACCESS` and `REFRESH`
- **Validated claims:** `iss`, `aud`, `sub` (UUID), `tenant` (UUID), `iat`, `exp`, `type` (plus `jti` UUID on refresh tokens)

## Security & Operational Notes

- **Authorization source of truth:** `jwt.issue_tokens` does not accept `role` or `permissions` from callers; both issuance and refresh read current grants from `jwt.authorizations`.
- **Revocation:** To revoke a refresh session immediately, delete its row from `jwt.refresh_sessions` (deleting a row from `jwt.authorizations` cascades to `jwt.refresh_sessions`). Note that already-issued access tokens remain valid until their 30-minute expiry unless your application checks live state.
- **Session cleanup:** Periodically delete expired rows from `jwt.refresh_sessions`:
  ```sql
  DELETE FROM jwt.refresh_sessions
  WHERE expires_at <= floor(extract(epoch FROM clock_timestamp()))::bigint;
  ```
- **Error handling:** Invalid tokens and missing authorizations raise `SQLSTATE 28000`. Map these to generic authentication errors at your API boundary rather than exposing raw database exceptions, and avoid logging raw tokens or `jwt.config.signing_key`.
- **Key rotation:** `jwt.config` holds one active `signing_key`. Replacing it immediately invalidates all outstanding access and refresh tokens.
- **Lost refresh responses:** If a refresh transaction commits but the client does not receive the response, the old refresh token is already consumed and the user must sign in again.
