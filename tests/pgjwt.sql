\set ON_ERROR_STOP on

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgtap;
SELECT plan(15);

-- GRANT SELECT ON issued TO jwt_consumer;

SELECT has_schema('jwt', 'jwt schema exists');
SELECT has_table('jwt', 'config', 'configuration table exists');
SELECT has_table('jwt', 'authorizations', 'authorization table exists');
SELECT has_table('jwt', 'refresh_sessions', 'refresh-session table exists');
SELECT has_function('jwt', 'issue_tokens', ARRAY['uuid', 'uuid'], 'issue_tokens exists');
SELECT has_function('jwt', 'issue_access_token', ARRAY['text'], 'issue_access_token exists');
SELECT has_function('jwt', 'verify_token', ARRAY['text'], 'verify_token exists');

INSERT INTO jwt.authorizations (subject, tenant, role_name, permissions)
VALUES (
    '11111111-1111-1111-1111-111111111111',
    '22222222-2222-2222-2222-222222222222',
    'authenticated',
    ARRAY['read:profile', 'write:profile']
);

GRANT SELECT ON issued TO jwt_consumer;
SET ROLE jwt_issuer;
CREATE TEMP TABLE issued AS
SELECT jwt.issue_tokens(
    '11111111-1111-1111-1111-111111111111',
    '22222222-2222-2222-2222-222222222222'
) AS pair;

SELECT is((SELECT pair->>'token_type' FROM issued), 'Bearer', 'issuance returns a Bearer token');
SELECT ok((SELECT length(pair->>'access_token') FROM issued) > 0, 'issuance returns an access token');
SELECT ok((SELECT length(pair->>'refresh_token') FROM issued) > 0, 'issuance returns a refresh token');

SET ROLE jwt_consumer;
SELECT is(
    (
        SELECT (jwt.verify_token(pair->>'access_token'))->>'type'
        FROM issued
    ),
    'ACCESS',
    'access token verifies'
);

SELECT throws_ok(
    'SELECT jwt.issue_access_token(''not-a-jwt'')',
    '28000',
    NULL,
    'invalid refresh token is rejected'
);

CREATE TEMP TABLE rotated AS
SELECT jwt.issue_access_token(pair->>'refresh_token') AS pair
FROM issued;

SELECT is((SELECT pair->>'token_type' FROM rotated), 'Bearer', 'rotation returns a Bearer token');
SELECT ok(
    (SELECT pair->>'refresh_token' FROM rotated) IS DISTINCT FROM
    (SELECT pair->>'refresh_token' FROM issued),
    'rotation replaces the refresh token'
);

SELECT throws_ok(
    $test$SELECT jwt.issue_access_token(
        (SELECT pair->>'refresh_token' FROM issued)
    )$test$,
    '28000',
    NULL,
    'used refresh token cannot be reused'
);

SELECT * FROM finish();
ROLLBACK;
