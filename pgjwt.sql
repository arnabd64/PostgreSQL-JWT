/*
 * PostgreSQL JWT lifecycle
 *
 * Public API:
 *   jwt.issue_tokens(subject, tenant)  -- Issue an initial token pair.
 *   jwt.issue_access_token(token)      -- Rotate a refresh token and issue a pair.
 *   jwt.verify_token(token)            -- Verify an access token and return claims.
 *
 * Access tokens are valid for 30 minutes. Refresh sessions are valid for seven
 * days from initial issuance; rotating a refresh token does not extend that
 * deadline. JWTs are signed, not encrypted. Do not put secrets in their claims.
 *
 * Installation:
 *   - Run once in a UTF-8 database with a new jwt schema.
 *   - Run as a trusted owner that application roles cannot assume.
 *   - This script expects pgcrypto in public. If it is already installed in
 *     another schema, update the qualified calls; IF NOT EXISTS does not move it.
 *   - Do not allow untrusted roles to create objects in the extension schema.
 *   - Replace the example issuer and audience before issuing any tokens.
 *
 * The transaction makes the functions and their final privileges visible
 * together, so callers never see newly created functions with default grants.
 */
BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

-- Group roles. Grant membership to the appropriate backend login roles.
CREATE ROLE jwt_issuer NOLOGIN;
CREATE ROLE jwt_consumer NOLOGIN;

CREATE SCHEMA jwt;
REVOKE ALL ON SCHEMA jwt FROM PUBLIC;

-- The CHECK and primary key allow at most one active configuration row.
-- Runtime caller roles must not be able to read or modify the signing key.
CREATE TABLE jwt.config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    signing_key bytea NOT NULL CHECK (octet_length(signing_key) = 32),
    issuer text NOT NULL CHECK (issuer <> ''),
    audience text NOT NULL CHECK (audience <> '')
);

-- Replace the example identifiers before issuing tokens. Changing the signing
-- key, issuer, or audience invalidates tokens issued under the old configuration.
INSERT INTO jwt.config (signing_key, issuer, audience)
VALUES (
    public.gen_random_bytes(32),
    'https://auth.example.invalid',
    'example-api'
);

-- Source of truth for tenant membership, roles, and permissions. Maintain this
-- table from your trusted authorization system, not from client-supplied claims.
CREATE TABLE jwt.authorizations (
    subject uuid NOT NULL,
    tenant uuid NOT NULL,
    role_name text NOT NULL CHECK (role_name <> ''),
    permissions text[] NOT NULL DEFAULT ARRAY[]::text[],
    PRIMARY KEY (subject, tenant)
);

-- Each row stores the currently valid refresh token ID for one session.
-- Removing an authorization also removes that subject's refresh sessions for
-- the tenant. This does not revoke access tokens that have already been issued.
CREATE TABLE jwt.refresh_sessions (
    id uuid PRIMARY KEY,
    subject uuid NOT NULL,
    tenant uuid NOT NULL,
    expires_at bigint NOT NULL,
    FOREIGN KEY (subject, tenant)
        REFERENCES jwt.authorizations (subject, tenant)
        ON DELETE CASCADE
);

-- Support expired-session cleanup and foreign-key lookups respectively.
CREATE INDEX ON jwt.refresh_sessions (expires_at);
CREATE INDEX ON jwt.refresh_sessions (subject, tenant);


/*
 * jwt._b64url_encode(bytes)
 *
 * Input:  Raw bytes, such as UTF-8 JSON or an HMAC result.
 * Output: Unpadded Base64URL text suitable for a JWT segment.
 *
 * PostgreSQL's Base64 encoder can insert line breaks. translate() replaces
 * '+' and '/' and deletes CR/LF; rtrim() removes trailing '=' padding.
 * Pure transformation: safe to mark IMMUTABLE. NULL input returns NULL.
 */
CREATE FUNCTION jwt._b64url_encode(bytes bytea)
RETURNS text
LANGUAGE sql IMMUTABLE STRICT
AS $$
    SELECT rtrim(translate(encode(bytes, 'base64'), E'+/\r\n', '-_'), '=');
$$;


/*
 * jwt._b64url_decode(segment)
 *
 * Input:  A validated, unpadded Base64URL segment.
 * Output: The decoded bytes.
 *
 * Reverses the URL-safe substitutions and restores the zero, one, or two
 * padding characters needed by valid input. This private helper does not
 * validate the JWT segment itself: the verifier checks its alphabet and length.
 * NULL input returns NULL.
 */
CREATE FUNCTION jwt._b64url_decode(segment text)
RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT
AS $$
    SELECT decode(
        translate(segment, '-_', '+/')
            || repeat('=', (4 - length(segment) % 4) % 4),
        'base64'
    );
$$;


/*
 * jwt._header()
 *
 * Output: The Base64URL encoding of {"alg":"HS256","typ":"JWT"}.
 *
 * Both issuance and verification use this fixed header. The verifier does
 * not choose an algorithm from token input or accept differently serialized
 * headers. This is a verifier for this issuer's own tokens, not a generic
 * JWT verifier.
 */
CREATE FUNCTION jwt._header()
RETURNS text
LANGUAGE sql IMMUTABLE
AS $$
    SELECT 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'::text;
$$;


/*
 * jwt._now_epoch()
 *
 * Output: Current wall-clock time as whole Unix epoch seconds.
 *
 * clock_timestamp() changes during a transaction, unlike now(), which is fixed
 * at transaction start. floor() discards fractional seconds without rounding up.
 * The function is VOLATILE because successive calls can return different values.
 */
CREATE FUNCTION jwt._now_epoch()
RETURNS bigint
LANGUAGE sql VOLATILE
AS $$
    SELECT floor(extract(epoch FROM clock_timestamp()))::bigint;
$$;


/*
 * jwt._signature(signing_input, signing_key)
 *
 * Inputs: The exact "header.payload" signing input and the raw HMAC key.
 * Output: The unpadded Base64URL-encoded HMAC-SHA256 signature segment.
 *
 * Signs the encoded segments, not the decoded JSON. Keep this helper private;
 * application callers should use the token lifecycle functions instead.
 * A NULL argument returns NULL.
 */
CREATE FUNCTION jwt._signature(signing_input text, signing_key bytea)
RETURNS text
LANGUAGE sql STABLE STRICT
AS $$
    SELECT jwt._b64url_encode(
        public.hmac(convert_to(signing_input, 'UTF8'), signing_key, 'sha256'::text)
    );
$$;


/*
 * jwt._sign_payload(payload, signing_key)
 *
 * Inputs: The JSONB claims to sign and the raw HMAC key.
 * Output: A complete "header.payload.signature" JWT.
 *
 * This helper serializes claims; it does not validate their business meaning.
 * Callers must build claims from trusted data. It raises an exception if the
 * assembled token exceeds the verifier's 8 KiB limit. NULL input returns NULL.
 */
CREATE FUNCTION jwt._sign_payload(payload jsonb, signing_key bytea)
RETURNS text
LANGUAGE plpgsql STABLE STRICT
AS $$
DECLARE
    signing_input text;
    token text;
BEGIN
    -- Encode JSON as UTF-8 bytes. Casting text to bytea would instead invoke
    -- PostgreSQL's bytea input syntax and could misinterpret backslashes.
    signing_input := jwt._header() || '.'
        || jwt._b64url_encode(convert_to(payload::text, 'UTF8'));

    token := signing_input || '.' || jwt._signature(signing_input, signing_key);

    IF octet_length(token) > 8192 THEN
        RAISE EXCEPTION 'Token claims exceed the size limit';
    END IF;

    RETURN token;
END;
$$;


/*
 * jwt._verify(token, expected_type, cfg, now_s)
 *
 * Inputs:
 *   token         -- The complete, untrusted JWT.
 *   expected_type -- 'ACCESS' or 'REFRESH', selected by the trusted caller.
 *   cfg           -- A trusted configuration row containing key, issuer, audience.
 *   now_s         -- The wall-clock epoch second to use for claim checks.
 *
 * Output: Verified JSONB claims. Explicit validation failures raise SQLSTATE 28000.
 *
 * Validates size and structure, authenticates the original encoded segments, and
 * only then decodes the payload. This helper does not check current access grants
 * or refresh-session state; the refresh entry point checks and rotates the session.
 */
CREATE FUNCTION jwt._verify(
    token text,
    expected_type text,
    cfg jwt.config,
    now_s bigint
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    parts text[];
    expected_signature text;
    blind_key bytea;
    claims jsonb;
    issued_at bigint;
    expires_at bigint;
    max_age bigint;
    uuid_pattern CONSTANT text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
BEGIN
    -- Bound input size before splitting, hashing, or decoding it.
    IF token IS NULL OR octet_length(token) NOT BETWEEN 1 AND 8192 THEN
        RAISE EXCEPTION 'Invalid token' USING ERRCODE = '28000';
    END IF;

    parts := string_to_array(token, '.');

    -- An unpadded Base64URL segment cannot have length 1 modulo 4.
    -- A 32-byte HMAC-SHA256 result encodes to exactly 43 unpadded characters.
    -- Use C collation for ASCII matching and exact header comparison.
    IF cardinality(parts) <> 3
       OR parts[1] COLLATE "C" <> jwt._header()
       OR parts[2] COLLATE "C" !~ '^[A-Za-z0-9_-]+$'
       OR length(parts[2]) % 4 = 1
       OR parts[3] COLLATE "C" !~ '^[A-Za-z0-9_-]{43}$'
    THEN
        RAISE EXCEPTION 'Invalid token' USING ERRCODE = '28000';
    END IF;

    expected_signature := jwt._signature(parts[1] || '.' || parts[2], cfg.signing_key);

    -- Compare digests blinded with a fresh, per-verification key rather than
    -- comparing the original signatures directly. This does not make SQL's
    -- equality operator itself constant-time.
    blind_key := public.gen_random_bytes(32);
    IF public.hmac(convert_to(parts[3], 'UTF8'), blind_key, 'sha256'::text)
       <> public.hmac(convert_to(expected_signature, 'UTF8'), blind_key, 'sha256'::text)
    THEN
        RAISE EXCEPTION 'Invalid token' USING ERRCODE = '28000';
    END IF;

    claims := convert_from(jwt._b64url_decode(parts[2]), 'UTF8')::jsonb;

    -- Reject missing or null required claims explicitly. Check the time claims
    -- before casting so only bounded, nonnegative integers reach the casts.
    IF jsonb_typeof(claims) IS DISTINCT FROM 'object'
       OR claims->'iss' IS DISTINCT FROM to_jsonb(cfg.issuer)
       OR claims->'aud' IS DISTINCT FROM to_jsonb(cfg.audience)
       OR claims->'type' IS DISTINCT FROM to_jsonb(expected_type)
       OR NOT coalesce((claims->>'sub') COLLATE "C" ~ uuid_pattern, false)
       OR NOT coalesce((claims->>'tenant') COLLATE "C" ~ uuid_pattern, false)
       OR jsonb_typeof(claims->'iat') IS DISTINCT FROM 'number'
       OR jsonb_typeof(claims->'exp') IS DISTINCT FROM 'number'
       OR (claims->>'iat') COLLATE "C" !~ '^[0-9]{1,12}$'
       OR (claims->>'exp') COLLATE "C" !~ '^[0-9]{1,12}$'
    THEN
        RAISE EXCEPTION 'Invalid token' USING ERRCODE = '28000';
    END IF;

    issued_at := (claims->>'iat')::bigint;
    expires_at := (claims->>'exp')::bigint;
    max_age := CASE expected_type WHEN 'ACCESS' THEN 1800 ELSE 604800 END;

    -- exp is exclusive: a token is invalid at its exact expiration second.
    -- This profile does not allow clock skew for future issuance times.
    IF issued_at > now_s
       OR expires_at <= now_s
       OR expires_at <= issued_at
       OR expires_at - issued_at > max_age
    THEN
        RAISE EXCEPTION 'Invalid token' USING ERRCODE = '28000';
    END IF;

    -- Refresh tokens need an ID to match the current server-side session row.
    IF expected_type = 'REFRESH'
       AND NOT coalesce((claims->>'jti') COLLATE "C" ~ uuid_pattern, false)
    THEN
        RAISE EXCEPTION 'Invalid token' USING ERRCODE = '28000';
    END IF;

    RETURN claims;
END;
$$;


/*
 * jwt._token_pair(auth, cfg, refresh_id, now_s, refresh_expires_at)
 *
 * Inputs: A trusted authorization row and signing configuration, the current
 * refresh token ID, the issuance time, and the absolute refresh deadline.
 *
 * Output: JSONB containing access_token, refresh_token, and token_type.
 *
 * Only the access token contains role and permission claims. Refresh callers
 * must load current authorization before calling this function. It signs the
 * pair but does not insert or update session state. NULL input returns NULL.
 */
CREATE FUNCTION jwt._token_pair(
    auth jwt.authorizations,
    cfg jwt.config,
    refresh_id uuid,
    now_s bigint,
    refresh_expires_at bigint
)
RETURNS jsonb
LANGUAGE plpgsql STABLE STRICT
AS $$
DECLARE
    common_claims jsonb;
    access_claims jsonb;
    refresh_claims jsonb;
BEGIN
    common_claims := jsonb_build_object(
        'iss', cfg.issuer,
        'aud', cfg.audience,
        'sub', auth.subject,
        'tenant', auth.tenant,
        'iat', now_s
    );

    access_claims := common_claims || jsonb_build_object(
        'type', 'ACCESS',
        'exp', now_s + 1800,
        'role', auth.role_name,
        'permissions', auth.permissions
    );

    -- Reuse the original deadline on rotation rather than adding seven days
    -- to every new issuance timestamp.
    refresh_claims := common_claims || jsonb_build_object(
        'type', 'REFRESH',
        'exp', refresh_expires_at,
        'jti', refresh_id
    );

    RETURN jsonb_build_object(
        'access_token', jwt._sign_payload(access_claims, cfg.signing_key),
        'refresh_token', jwt._sign_payload(refresh_claims, cfg.signing_key),
        'token_type', 'Bearer'
    );
END;
$$;


/*
 * jwt.issue_tokens(p_subject, p_tenant)
 *
 * Caller: jwt_issuer, typically the trusted backend that handles login.
 * Inputs: The authenticated subject's UUID and the requested tenant's UUID.
 * Output: JSONB containing access_token, refresh_token, and token_type.
 *
 * This function checks tenant membership but does not authenticate the subject.
 * The calling backend must authenticate the subject before invoking it. The
 * function loads grants from jwt.authorizations and inserts one refresh session.
 * Missing authorization raises SQLSTATE 28000.
 */
CREATE FUNCTION jwt.issue_tokens(p_subject uuid, p_tenant uuid)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    cfg jwt.config%ROWTYPE;
    auth jwt.authorizations%ROWTYPE;
    refresh_id uuid := pg_catalog.gen_random_uuid();
    now_s bigint;
    refresh_expires_at bigint;
BEGIN
    -- Do not accept roles or permissions as function parameters.
    SELECT a.* INTO auth
    FROM jwt.authorizations AS a
    WHERE a.subject = p_subject AND a.tenant = p_tenant;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Authorization not found' USING ERRCODE = '28000';
    END IF;

    -- Missing configuration is an installation error, not a bad credential.
    SELECT c.* INTO STRICT cfg FROM jwt.config AS c WHERE c.singleton;

    now_s := jwt._now_epoch();
    refresh_expires_at := now_s + 604800; -- Seven days.

    INSERT INTO jwt.refresh_sessions (id, subject, tenant, expires_at)
    VALUES (refresh_id, auth.subject, auth.tenant, refresh_expires_at);

    RETURN jwt._token_pair(auth, cfg, refresh_id, now_s, refresh_expires_at);
END;
$$;


/*
 * jwt.issue_access_token(p_refresh_token)
 *
 * Caller: jwt_consumer, typically the backend serving the refresh endpoint.
 * Input:  The currently valid refresh JWT for a session.
 * Output: JSONB containing a new access_token, a replacement refresh_token,
 *         and token_type. Despite its name, this function returns both tokens.
 *
 * Verifies the refresh JWT, atomically replaces its session ID, then loads
 * current authorization. The replacement retains the original refresh deadline.
 * A missing, expired, revoked, or already-rotated session is rejected.
 *
 * Call on the writable primary. Return the new tokens to the client only after
 * commit. The client must save the replacement and serialize refresh requests.
 */
CREATE FUNCTION jwt.issue_access_token(p_refresh_token text)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    cfg jwt.config%ROWTYPE;
    auth jwt.authorizations%ROWTYPE;
    claims jsonb;
    now_s bigint;
    refresh_expires_at bigint;
    new_refresh_id uuid := pg_catalog.gen_random_uuid();
BEGIN
    SELECT c.* INTO STRICT cfg FROM jwt.config AS c WHERE c.singleton;

    now_s := jwt._now_epoch();
    claims := jwt._verify(p_refresh_token, 'REFRESH', cfg, now_s);
    refresh_expires_at := (claims->>'exp')::bigint;

    -- Match the verified ID, identity, and deadline against persisted state.
    -- A successful update consumes the old ID; the same ID cannot authorize
    -- two committed rotations. Recheck expiry as part of the update predicate.
    UPDATE jwt.refresh_sessions AS s
    SET id = new_refresh_id
    WHERE s.id = (claims->>'jti')::uuid
      AND s.subject = (claims->>'sub')::uuid
      AND s.tenant = (claims->>'tenant')::uuid
      AND s.expires_at = refresh_expires_at
      AND s.expires_at > jwt._now_epoch()
    RETURNING s.subject, s.tenant INTO auth.subject, auth.tenant;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invalid token' USING ERRCODE = '28000';
    END IF;

    -- Reload grants rather than copying authorization from the refresh token.
    SELECT a.* INTO auth
    FROM jwt.authorizations AS a
    WHERE a.subject = (claims->>'sub')::uuid
      AND a.tenant = (claims->>'tenant')::uuid;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invalid token' USING ERRCODE = '28000';
    END IF;

    RETURN jwt._token_pair(auth, cfg, new_refresh_id, now_s, refresh_expires_at);
END;
$$;


/*
 * jwt.verify_token(p_access_token)
 *
 * Caller: jwt_consumer, typically the backend handling authenticated requests.
 * Input:  An access JWT. Refresh JWTs are not accepted.
 * Output: Verified access claims as JSONB.
 *
 * Checks the signature, issuer, audience, token type, and timestamps. This
 * function does not look up live membership or permissions: those claims are
 * a snapshot from issuance. The caller must still enforce tenant isolation and
 * check the permissions needed for the requested action. Verify once per request
 * rather than once per result row.
 */
CREATE FUNCTION jwt.verify_token(p_access_token text)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    cfg jwt.config%ROWTYPE;
BEGIN
    SELECT c.* INTO STRICT cfg FROM jwt.config AS c WHERE c.singleton;
    RETURN jwt._verify(p_access_token, 'ACCESS', cfg, jwt._now_epoch());
END;
$$;


-- SECURITY DEFINER entry points run with the trusted owner's privileges.
-- Their fixed search_path and qualified application/extension references keep
-- callers from redirecting privileged lookups through their own search_path.
-- Remove default privileges, then expose only the three supported entry points.
REVOKE ALL ON ALL TABLES IN SCHEMA jwt
    FROM PUBLIC, jwt_issuer, jwt_consumer;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA jwt
    FROM PUBLIC, jwt_issuer, jwt_consumer;

GRANT USAGE ON SCHEMA jwt TO jwt_issuer, jwt_consumer;
GRANT EXECUTE ON FUNCTION jwt.issue_tokens(uuid, uuid) TO jwt_issuer;
GRANT EXECUTE ON FUNCTION jwt.issue_access_token(text) TO jwt_consumer;
GRANT EXECUTE ON FUNCTION jwt.verify_token(text) TO jwt_consumer;

COMMIT;

/*
 * Operational notes:
 *
 * - Existing functions in public are not removed by this installation. During
 *   cutover, remove them or revoke access after checking their dependencies.
 *   Tokens from the old implementation will require reauthentication.
 *
 * - Periodically delete expired rows from jwt.refresh_sessions. To revoke a
 *   live refresh session, delete its row. Its already-issued access token can
 *   still be accepted until expiry.
 *
 * - Do not log raw tokens or the signing key. At the API boundary, return a
 *   generic authentication response for invalid tokens rather than exposing
 *   database exception details.
 *
 * - If rotation commits but the response is lost, the old refresh token cannot
 *   be retried successfully. The client must authenticate again.
 */
