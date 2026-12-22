\set ON_ERROR_STOP on
\set QUIET on
\set alice '11111111-1111-1111-1111-111111111111'
\set acme  '22222222-2222-2222-2222-222222222222'
\set bob   '33333333-3333-3333-3333-333333333333'
\set other '44444444-4444-4444-4444-444444444444'

CREATE EXTENSION IF NOT EXISTS pgtap;
CREATE EXTENSION IF NOT EXISTS dblink;
SELECT * FROM no_plan();

-- ============ 0. concurrency ============
-- Races need two sessions and committed data, so this section runs outside the
-- main transaction and cleans up after itself.
\set sub 'cccccccc-cccc-cccc-cccc-cccccccccccc'
DELETE FROM jwt.authorizations WHERE subject = :'sub';
INSERT INTO jwt.authorizations VALUES (:'sub', :'sub', 'member');

SELECT dblink_connect(c, format('host=%L port=%L dbname=%L user=%L',
  trim(split_part(current_setting('unix_socket_directories'), ',', 1)), current_setting('port'), current_database(), current_user))
FROM unnest(ARRAY['a','b']) c \g /dev/null

-- 1. two clients rotate the same refresh token at once
SELECT jwt.issue_tokens(:'sub', :'sub')->>'refresh_token' AS rt \gset
SELECT format('SELECT jwt.issue_access_token(%L)::text', :'rt') AS q \gset
SELECT dblink_exec('a','BEGIN') \g /dev/null
SELECT * FROM dblink('a', :'q') r(x text) \g /dev/null
SELECT dblink_send_query('b', :'q') \g /dev/null
SELECT pg_sleep(1) \g /dev/null
SELECT is(dblink_is_busy('b'), 1, 'second rotation waits on the row lock');
SELECT dblink_exec('a','COMMIT') \g /dev/null
SELECT is((SELECT count(*) FROM dblink_get_result('b', false) r(x text)), 0::bigint, 'second rotation gets no tokens');
SELECT matches(dblink_error_message('b'), 'Invalid token', 'and fails as an invalid token');
SELECT * FROM dblink_get_result('b', false) r(x text) \g /dev/null

-- 2. membership is removed while a refresh is waiting
DELETE FROM jwt.refresh_sessions WHERE subject = :'sub';
SELECT jwt.issue_tokens(:'sub', :'sub')->>'refresh_token' AS rt \gset
SELECT format('SELECT jwt.issue_access_token(%L)::text', :'rt') AS q \gset
SELECT dblink_exec('a','BEGIN') \g /dev/null
SELECT dblink_exec('a', format('DELETE FROM jwt.authorizations WHERE subject=%L', :'sub')) \g /dev/null
SELECT dblink_send_query('b', :'q') \g /dev/null
SELECT pg_sleep(1) \g /dev/null
SELECT dblink_exec('a','COMMIT') \g /dev/null
SELECT is((SELECT count(*) FROM dblink_get_result('b', false) r(x text)), 0::bigint, 'revocation wins the race');
SELECT is((SELECT count(*) FROM jwt.refresh_sessions WHERE subject = :'sub'), 0::bigint, 'no session survives');

SELECT dblink_disconnect(c) FROM unnest(ARRAY['a','b']) c \g /dev/null
DELETE FROM jwt.authorizations WHERE subject = :'sub';

-- Everything below is rolled back.
BEGIN;
CREATE EXTENSION IF NOT EXISTS plpgsql_check;
-- Newer plpgsql_check versions publish shared statistics only at transaction end.
-- The coverage gate reads them inside this transaction, so turn that cache off.
SELECT set_config(name, 'off', true) FROM pg_settings
WHERE name = 'plpgsql_check.use_lxcache' \g /dev/null
-- Count coverage from the tests below only.
SELECT plpgsql_profiler_reset_all() \g /dev/null

-- ============ helpers (rolled back with everything else) ============
CREATE SCHEMA t;
GRANT USAGE ON SCHEMA t TO PUBLIC;

CREATE FUNCTION t.key() RETURNS bytea LANGUAGE sql AS
$$ SELECT signing_key FROM jwt.config $$;
CREATE FUNCTION t.cfg() RETURNS jwt.config LANGUAGE sql AS
$$ SELECT c FROM jwt.config c $$;
CREATE FUNCTION t.b64(s text) RETURNS text LANGUAGE sql AS
$$ SELECT jwt._b64url_encode(convert_to(s,'UTF8')) $$;
CREATE FUNCTION t.part(token text, n int) RETURNS jsonb LANGUAGE sql AS
$$ SELECT convert_from(jwt._b64url_decode(split_part(token,'.',n)),'UTF8')::jsonb $$;
-- Sign any header/payload segments with any key.
CREATE FUNCTION t.raw(h text, p text, k bytea DEFAULT t.key(), alg text DEFAULT 'sha256')
RETURNS text LANGUAGE sql AS
$$ SELECT h||'.'||p||'.'||jwt._b64url_encode(public.hmac(convert_to(h||'.'||p,'UTF8'),k,alg)) $$;
CREATE FUNCTION t.claims(kind text DEFAULT 'ACCESS') RETURNS jsonb LANGUAGE sql AS
$$ SELECT jsonb_build_object('iss',issuer,'aud',audience,'type',kind,
     'sub','11111111-1111-1111-1111-111111111111',
     'tenant','22222222-2222-2222-2222-222222222222',
     'iat',jwt._now_epoch()-10,'exp',jwt._now_epoch()+600,
     'jti','55555555-5555-5555-5555-555555555555') FROM jwt.config $$;
CREATE FUNCTION t.forge(patch jsonb DEFAULT '{}', drop_key text DEFAULT '', kind text DEFAULT 'ACCESS')
RETURNS text LANGUAGE sql AS
$$ SELECT t.raw(jwt._header(), t.b64(((t.claims(kind)||patch) - drop_key)::text)) $$;

-- ============ 1. schema and configuration ============
SELECT has_schema('jwt');
SELECT tables_are('jwt', ARRAY['config','authorizations','refresh_sessions']);
SELECT functions_are('jwt', ARRAY['_b64url_encode','_b64url_decode','_header','_now_epoch',
  '_signature','_sign_payload','_verify','_token_pair','issue_tokens','issue_access_token','verify_token']);
SELECT col_is_pk('jwt','authorizations',ARRAY['subject','tenant']);
SELECT fk_ok('jwt','refresh_sessions',ARRAY['subject','tenant'],'jwt','authorizations',ARRAY['subject','tenant']);
SELECT is((SELECT count(*) FROM jwt.config), 1::bigint, 'exactly one config row');
SELECT is(octet_length(t.key()), 32, 'signing key is 256 bits (RFC 7518 3.2)');
SELECT throws_ok($$INSERT INTO jwt.config VALUES (true, gen_random_bytes(32),'i','a')$$, '23505', NULL, 'no second config row');
SELECT throws_ok($$INSERT INTO jwt.config VALUES (false, gen_random_bytes(32),'i','a')$$, '23514', NULL, 'singleton cannot be false');
SELECT throws_ok($$UPDATE jwt.config SET signing_key = gen_random_bytes(31)$$, '23514', NULL, 'short key rejected');
SELECT throws_ok($$UPDATE jwt.config SET signing_key = ''::bytea$$, '23514', NULL, 'empty key rejected');
SELECT throws_ok($$UPDATE jwt.config SET issuer = ''$$, '23514', NULL, 'empty issuer rejected');
SELECT throws_ok($$UPDATE jwt.config SET audience = ''$$, '23514', NULL, 'empty audience rejected');
SELECT throws_ok(format($$INSERT INTO jwt.authorizations VALUES (%L,%L,'')$$, :'bob', :'other'), '23514', NULL, 'empty role rejected');

-- ============ 2. private helpers ============
SELECT is(jwt._b64url_encode(convert_to(i,'UTF8')), o, 'RFC 4648 vector: '||quote_literal(i))
FROM (VALUES ('',''),('f','Zg'),('fo','Zm8'),('foo','Zm9v'),('foob','Zm9vYg'),
             ('fooba','Zm9vYmE'),('foobar','Zm9vYmFy')) v(i,o);
SELECT is(jwt._b64url_encode('\xfbff'::bytea), '-_8', 'URL-safe alphabet');
SELECT ok(jwt._b64url_encode(decode(repeat('ff',200),'hex')) !~ E'[\r\n=+/]', 'long output has no newlines or padding');
SELECT ok((SELECT bool_and(jwt._b64url_decode(jwt._b64url_encode(b)) = b)
           FROM (SELECT gen_random_bytes(n) b FROM generate_series(1,200) n) s), 'round trip, 1 to 200 bytes');
SELECT is(t.part(jwt._header()||'.x.x',1), '{"alg":"HS256","typ":"JWT"}'::jsonb, 'header is HS256 JWT');
SELECT ok(abs(jwt._now_epoch() - extract(epoch FROM clock_timestamp())) < 2, '_now_epoch is wall clock');
-- RFC 4231 test case 2
SELECT is(jwt._signature('what do ya want for nothing?', convert_to('Jefe','UTF8')),
  jwt._b64url_encode('\x5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'::bytea), 'HMAC-SHA256 known answer');
SELECT is(f, NULL, label) FROM (VALUES
  (jwt._b64url_encode(NULL), 'encode NULL'), (jwt._b64url_decode(NULL)::text, 'decode NULL'),
  (jwt._signature(NULL,t.key()), 'signature NULL input'), (jwt._signature('a',NULL), 'signature NULL key'),
  (jwt._sign_payload(NULL,t.key()), 'sign NULL payload'),
  (jwt._token_pair(NULL,t.cfg(),gen_random_uuid(),1,2)::text, 'token_pair NULL auth')) v(f,label);
SELECT throws_ok($$SELECT jwt._sign_payload(jsonb_build_object('x',repeat('a',9000)), t.key())$$,
  'P0001', 'Token claims exceed the size limit', 'oversized claims are not signed');
SELECT is(t.part(jwt._sign_payload('{"a":"\\x41 é 漢"}', t.key()),2)->>'a', E'\\x41 é 漢', 'backslashes and Unicode survive signing');

-- ============ 3. privileges and SECURITY DEFINER hardening ============
CREATE ROLE t_nobody NOLOGIN;
SELECT is(has_function_privilege(r, p.oid, 'EXECUTE'),
          (r, p.proname) IN (('jwt_issuer','issue_tokens'),('jwt_consumer','issue_access_token'),('jwt_consumer','verify_token')),
          format('%s EXECUTE on %s', r, p.proname))
FROM pg_proc p, unnest(ARRAY['jwt_issuer','jwt_consumer','t_nobody']) r
WHERE p.pronamespace = 'jwt'::regnamespace ORDER BY r, p.proname;
SELECT ok(NOT has_table_privilege(r, 'jwt.'||tb, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),
          format('%s has no access to %s', r, tb))
FROM unnest(ARRAY['jwt_issuer','jwt_consumer','t_nobody']) r,
     unnest(ARRAY['config','authorizations','refresh_sessions']) tb;
SELECT ok(NOT has_schema_privilege(r,'jwt','CREATE'), r||' cannot create in jwt')
FROM unnest(ARRAY['jwt_issuer','jwt_consumer','t_nobody']) r;
SELECT ok(NOT has_schema_privilege('t_nobody','jwt','USAGE'), 'PUBLIC has no schema USAGE');
SELECT ok(NOT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolbypassrls, rolname||' is an unprivileged group role')
FROM pg_roles WHERE rolname IN ('jwt_issuer','jwt_consumer');
SELECT ok(NOT pg_has_role('jwt_consumer','jwt_issuer','MEMBER') AND NOT pg_has_role('jwt_issuer','jwt_consumer','MEMBER'),
          'runtime roles are separate');
SELECT set_eq($$SELECT proname::text FROM pg_proc WHERE pronamespace='jwt'::regnamespace AND prosecdef$$,
  ARRAY['issue_tokens','issue_access_token','verify_token'], 'only the public API is SECURITY DEFINER');
SELECT ok('search_path=pg_catalog, pg_temp' = ANY(proconfig), proname||' pins search_path')
FROM pg_proc WHERE pronamespace='jwt'::regnamespace AND prosecdef;

INSERT INTO jwt.authorizations VALUES
  (:'alice', :'acme', 'member', ARRAY['read','write']),
  (:'bob',   :'other','admin',  ARRAY['admin']);

SET ROLE jwt_consumer;
SELECT throws_ok(format('SELECT jwt.issue_tokens(%L,%L)', :'alice', :'acme'), '42501', NULL, 'consumer cannot mint tokens');
SELECT throws_ok('SELECT signing_key FROM jwt.config', '42501', NULL, 'consumer cannot read the key');
SELECT throws_ok($$SELECT jwt._sign_payload('{}','\x00')$$, '42501', NULL, 'consumer cannot sign');
SELECT throws_ok($$UPDATE jwt.authorizations SET role_name='admin'$$, '42501', NULL, 'consumer cannot escalate');
SET ROLE jwt_issuer;
SELECT throws_ok($$SELECT jwt.verify_token('a.b.c')$$, '42501', NULL, 'issuer cannot verify');
SELECT throws_ok($$SELECT jwt.issue_access_token('a.b.c')$$, '42501', NULL, 'issuer cannot rotate');
SELECT throws_ok('SELECT signing_key FROM jwt.config', '42501', NULL, 'issuer cannot read the key');

-- ============ 4. issuance ============
CREATE TEMP TABLE s1 AS SELECT jwt.issue_tokens(:'alice', :'acme') p;
SELECT throws_ok(format('SELECT jwt.issue_tokens(%L,%L)', :'alice', :'other'), '28000', 'Authorization not found', 'no cross-tenant issuance');
SELECT throws_ok(format('SELECT jwt.issue_tokens(%L,%L)', gen_random_uuid(), :'acme'), '28000', 'Authorization not found', 'unknown subject');
SELECT throws_ok(format('SELECT jwt.issue_tokens(NULL,%L)', :'acme'), '28000', NULL, 'NULL subject');
SELECT throws_ok(format('SELECT jwt.issue_tokens(%L,NULL)', :'alice'), '28000', NULL, 'NULL tenant');
RESET ROLE;
GRANT SELECT ON s1 TO jwt_consumer;
CREATE TEMP TABLE c1 AS SELECT t.part(p->>'access_token',2) a, t.part(p->>'refresh_token',2) r FROM s1;

SELECT set_eq('SELECT jsonb_object_keys(p) FROM s1', ARRAY['access_token','refresh_token','token_type'], 'response shape');
SELECT is((SELECT p->>'token_type' FROM s1), 'Bearer', 'Bearer');
SELECT set_eq('SELECT jsonb_object_keys(a) FROM c1', ARRAY['iss','aud','sub','tenant','iat','exp','type','role','permissions'], 'access claim set');
SELECT set_eq('SELECT jsonb_object_keys(r) FROM c1', ARRAY['iss','aud','sub','tenant','iat','exp','type','jti'], 'refresh token carries no grants');
SELECT is((a->>'exp')::bigint - (a->>'iat')::bigint, 1800::bigint, 'access lifetime 30 min') FROM c1;
SELECT is((r->>'exp')::bigint - (r->>'iat')::bigint, 604800::bigint, 'refresh lifetime 7 days') FROM c1;
SELECT is(a->>'role', 'member', 'role from database') FROM c1;
SELECT is(a->'permissions', '["read","write"]'::jsonb, 'permissions from database') FROM c1;
SELECT is((SELECT count(*) FROM jwt.refresh_sessions s, c1
           WHERE s.id=(r->>'jti')::uuid AND s.expires_at=(r->>'exp')::bigint), 1::bigint, 'session persisted');

-- ============ 5. verification: accepted ============
SET ROLE jwt_consumer;
SELECT is(jwt.verify_token(p->>'access_token')->>'sub', :'alice', 'valid access token verifies') FROM s1;
SELECT throws_ok(format('SELECT jwt.verify_token(%L)', p->>'refresh_token'), '28000', 'Invalid token', 'refresh token is not an access token') FROM s1;
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)', p->>'access_token'), '28000', 'Invalid token', 'access token cannot refresh') FROM s1;
RESET ROLE;
SELECT lives_ok(format('SELECT jwt.verify_token(%L)', t.forge()), 'control: forge helper builds a valid token');

-- ============ 6. attacks: every one must give 28000 ============
CREATE TEMP TABLE bad (label text, token text);
WITH v AS (SELECT t.forge() tok), s AS (
  SELECT tok, split_part(tok,'.',1) h, split_part(tok,'.',2) p, split_part(tok,'.',3) g FROM v)
INSERT INTO bad SELECT x.* FROM s, LATERAL (VALUES
  ('NULL', NULL), ('empty', ''), ('garbage', 'not-a-jwt'), ('dots only', '..'),
  ('SQL injection', $q$'; DROP TABLE jwt.config; --$q$),
  ('one segment', h), ('two segments', h||'.'||p), ('four segments', tok||'.x'),
  ('JWE shape, five segments', tok||'.x.y'), ('trailing dot', tok||'.'),
  ('leading space', ' '||tok), ('trailing newline', tok||E'\n'),
  ('stripped signature', h||'.'||p||'.'), ('truncated signature', left(tok,-1)),
  ('extended signature', tok||'A'), ('padded signature', tok||'='),
  ('padded payload', h||'.'||p||'=.'||g), ('empty payload', h||'..'||g),
  ('payload length 1 mod 4', t.raw(h,'AAAAA')), ('standard base64 chars', t.raw(h,'ab+/')),
  ('non-ASCII payload', t.raw(h,'éééé')), ('oversized token', repeat('a',8193)),
  ('oversized but validly signed', t.forge(jsonb_build_object('x',repeat('a',9000)))),
  ('payload swapped, old signature', h||'.'||t.b64((t.claims()||jsonb_build_object('sub',:'bob'))::text)||'.'||g),
  ('wrong key', t.raw(h,p,gen_random_bytes(32))), ('all-zero key', t.raw(h,p,decode(repeat('00',32),'hex'))),
  ('issuer string used as key', t.raw(h,p,convert_to((SELECT issuer FROM jwt.config),'UTF8')))
) x(label, token);

-- algorithm confusion (RFC 8725 3.1) and header injection
INSERT INTO bad SELECT 'alg='||a||', unsigned', t.b64(format('{"alg":"%s","typ":"JWT"}',a))||'.'||t.b64(t.claims()::text)||'.'
FROM unnest(ARRAY['none','None','NONE','nOnE']) a;
INSERT INTO bad SELECT 'header '||h, t.raw(t.b64(h), t.b64(t.claims()::text)) FROM unnest(ARRAY[
  '{"alg":"none","typ":"JWT"}', '{"alg":"RS256","typ":"JWT"}',
  '{"alg":"HS256","typ":"JWT","kid":"../../dev/null"}', '{"alg":"HS256","typ":"JWT","jku":"https://evil.test/k"}',
  '{"alg":"HS256","typ":"JWT","jwk":{"kty":"oct","k":"AA"}}', '{"alg":"HS256","typ":"JWT","crit":["x"],"x":1}']) h;
INSERT INTO bad SELECT 'validly signed '||a, t.raw(t.b64(format('{"alg":"%s","typ":"JWT"}',n)), t.b64(t.claims()::text), t.key(), a)
FROM (VALUES ('HS384','sha384'),('HS512','sha512')) v(n,a);

-- signature tampering at every position
INSERT INTO bad SELECT 'signature char '||i||' altered',
  left(tok,-43) || overlay(right(tok,43) placing CASE WHEN substr(right(tok,43),i,1)='A' THEN 'B' ELSE 'A' END from i for 1)
FROM (SELECT t.forge() tok) v, generate_series(1,43) i;

-- claim validation, each with a genuine signature
INSERT INTO bad SELECT 'missing '||k, t.forge('{}',k)
FROM unnest(ARRAY['iss','aud','type','sub','tenant','iat','exp']) k;
INSERT INTO bad SELECT format('%s = %s', k, v), t.forge(jsonb_build_object(k, v::jsonb))
FROM unnest(ARRAY['iss','aud','type','sub','tenant','iat','exp']) k,
     unnest(ARRAY['null','true','""','{}','[]','-1']) v;
INSERT INTO bad SELECT format('patch %s', j), t.forge(j::jsonb) FROM unnest(ARRAY[
  '{"iss":"https://evil.test"}', '{"aud":"other-api"}', '{"type":"access"}', '{"type":"REFRESH"}',
  '{"sub":"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"}', '{"sub":"admin"}',
  '{"sub":"11111111-1111-1111-1111-111111111111\nx"}', '{"tenant":"*"}',
  '{"iat":"1"}', '{"exp":"9999999999"}', '{"exp":9999999999999}', '{"exp":1e30}', '{"iat":1.5}']) j;
INSERT INTO bad SELECT 'future iat', t.forge(jsonb_build_object('iat',jwt._now_epoch()+60,'exp',jwt._now_epoch()+600));
INSERT INTO bad SELECT 'expired', t.forge(jsonb_build_object('iat',jwt._now_epoch()-100,'exp',jwt._now_epoch()-1));
INSERT INTO bad SELECT 'lifetime too long', t.forge(jsonb_build_object('exp',jwt._now_epoch()+7200));
INSERT INTO bad SELECT 'payload is '||j, t.raw(jwt._header(), t.b64(j))
FROM unnest(ARRAY['[]','"x"','1','null','{}']) j;

GRANT SELECT ON bad TO jwt_consumer;
SET ROLE jwt_consumer;
SELECT throws_ok(format('SELECT jwt.verify_token(%L)', token), '28000', 'Invalid token', 'verify rejects: '||label) FROM bad;
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)', token), '28000', 'Invalid token', 'refresh rejects: '||label) FROM bad;
RESET ROLE;

-- exact time boundaries, with an explicit clock
CREATE FUNCTION t.at(kind text, iat bigint, exp bigint, now_s bigint) RETURNS text LANGUAGE sql AS
$$ SELECT format('SELECT jwt._verify(%L,%L,t.cfg(),%s)',
     t.forge(jsonb_build_object('iat',iat,'exp',exp),'',kind), kind, now_s) $$;
SELECT lives_ok(t.at('ACCESS',1000,2800,1000), 'valid at iat, exactly max access age');
SELECT lives_ok(t.at('ACCESS',1000,2800,2799), 'valid one second before exp');
SELECT throws_ok(t.at('ACCESS',1000,2800,2800), '28000', NULL, 'invalid at exp');
SELECT throws_ok(t.at('ACCESS',1000,2800,999), '28000', NULL, 'invalid before iat, no skew');
SELECT throws_ok(t.at('ACCESS',1000,2801,1000), '28000', NULL, 'access max age + 1');
SELECT throws_ok(t.at('ACCESS',2000,2000,1000), '28000', NULL, 'exp equals iat');
SELECT lives_ok(t.at('REFRESH',1000,605800,1000), 'exactly max refresh age');
SELECT throws_ok(t.at('REFRESH',1000,605801,1000), '28000', NULL, 'refresh max age + 1');
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)', t.forge(p,d,'REFRESH')), '28000', 'Invalid token', label)
FROM (VALUES ('{}'::jsonb,'jti','refresh without jti'), ('{"jti":"x"}','','malformed jti'),
             ('{"jti":null}','','null jti'), ('{}','','signed refresh token with no session row')) v(p,d,label);

-- ============ 7. rotation, replay, revocation ============
-- Signed tokens that disagree with the stored session must not consume it.
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)',
         t.raw(jwt._header(), t.b64((r || patch)::text))), '28000', 'Invalid token', label)
FROM c1, LATERAL (VALUES
  (jsonb_build_object('sub',:'bob'), 'session cannot change subject'),
  (jsonb_build_object('tenant',:'other'), 'session cannot change tenant'),
  (jsonb_build_object('exp',(r->>'exp')::bigint-1), 'deadline must match')) v(patch,label);

UPDATE jwt.authorizations SET role_name='viewer', permissions=ARRAY['read'] WHERE subject=:'alice';
SET ROLE jwt_consumer;
CREATE TEMP TABLE s2 AS SELECT jwt.issue_access_token(p->>'refresh_token') p FROM s1;
SELECT is(jwt.verify_token(p->>'access_token')->>'role', 'viewer', 'rotation reloads the role') FROM s2;
SELECT is(jwt.verify_token(p->>'access_token')->'permissions', '["read"]'::jsonb, 'rotation reloads permissions') FROM s2;
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)', p->>'refresh_token'), '28000', 'Invalid token', 'replay is rejected') FROM s1;
RESET ROLE;
SELECT is(t.part(s2.p->>'refresh_token',2)->'exp', c1.r->'exp', 'rotation does not extend the deadline') FROM s2, c1;
SELECT isnt(t.part(s2.p->>'refresh_token',2)->>'jti', c1.r->>'jti', 'rotation changes jti') FROM s2, c1;
SELECT is((SELECT count(*) FROM jwt.refresh_sessions WHERE subject=:'alice'), 1::bigint, 'rotation does not add sessions');

SELECT todo('No reuse detection: replay should revoke the whole session (RFC 9700 4.14.2)', 1);
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)', p->>'refresh_token'), '28000', NULL,
  'successor token is revoked after replay') FROM s2;

CREATE TEMP TABLE s3 AS SELECT jwt.issue_tokens(:'alice', :'acme') p;
UPDATE jwt.refresh_sessions SET expires_at = 1;
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)', p->>'refresh_token'), '28000', NULL, 'server-side expiry is enforced') FROM s3;

CREATE TEMP TABLE s4 AS SELECT jwt.issue_tokens(:'alice', :'acme') p;
DELETE FROM jwt.refresh_sessions;
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)', p->>'refresh_token'), '28000', NULL, 'deleted session cannot refresh') FROM s4;

CREATE TEMP TABLE s5 AS SELECT jwt.issue_tokens(:'alice', :'acme') p;
DELETE FROM jwt.authorizations WHERE subject=:'alice';
SELECT is((SELECT count(*) FROM jwt.refresh_sessions), 0::bigint, 'authorization removal cascades');
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)', p->>'refresh_token'), '28000', NULL, 'removed member cannot refresh') FROM s5;
SELECT todo('Access tokens stay valid for up to 30 minutes after revocation (documented)', 1);
SELECT throws_ok(format('SELECT jwt.verify_token(%L)', p->>'access_token'), '28000', NULL, 'removed member access token is rejected') FROM s5;

-- Defence in depth: the post-rotation authorization check, reachable only without the FK.
INSERT INTO jwt.authorizations VALUES (:'alice', :'acme', 'member');
CREATE TEMP TABLE s6 AS SELECT jwt.issue_tokens(:'alice', :'acme') p;
SAVEPOINT nofk;
DO $$ BEGIN
  EXECUTE (SELECT format('ALTER TABLE jwt.refresh_sessions DROP CONSTRAINT %I', conname)
           FROM pg_constraint WHERE conrelid='jwt.refresh_sessions'::regclass AND contype='f');
END $$;
DELETE FROM jwt.authorizations WHERE subject=:'alice';
SELECT throws_ok(format('SELECT jwt.issue_access_token(%L)', p->>'refresh_token'), '28000', 'Invalid token', 'orphaned session cannot refresh') FROM s6;
ROLLBACK TO nofk;

-- ============ 8. configuration changes and failures ============
CREATE TEMP TABLE s7 AS SELECT jwt.issue_tokens(:'alice', :'acme') p;
SELECT c AS change INTO TEMP changes FROM unnest(ARRAY['signing_key = gen_random_bytes(32)',
  $$issuer = 'https://new.test'$$, $$audience = 'new-api'$$]) c;
CREATE FUNCTION t.after_change(change text, call text) RETURNS text LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    EXECUTE 'UPDATE jwt.config SET '||change;
    EXECUTE call;
    RAISE EXCEPTION 'accepted' USING ERRCODE='P9999';
  EXCEPTION WHEN OTHERS THEN RETURN SQLSTATE;  -- subtransaction undoes the change
  END;
END $$;
SELECT is(t.after_change(change, format('SELECT jwt.verify_token(%L)', p->>'access_token')), '28000', 'access invalid after '||change) FROM changes, s7;
SELECT is(t.after_change(change, format('SELECT jwt.issue_access_token(%L)', p->>'refresh_token')), '28000', 'refresh invalid after '||change) FROM changes, s7;

SAVEPOINT nocfg;
DELETE FROM jwt.config;
SELECT throws_ok(format('SELECT jwt.issue_tokens(%L,%L)', :'alice', :'acme'), 'P0002', NULL, 'issue fails closed without config');
SELECT throws_ok($$SELECT jwt.verify_token('a.b.c')$$, 'P0002', NULL, 'verify fails closed without config');
SELECT throws_ok($$SELECT jwt.issue_access_token('a.b.c')$$, 'P0002', NULL, 'refresh fails closed without config');
ROLLBACK TO nocfg;

-- ============ 9. object shadowing / search_path hijack ============
CREATE SCHEMA evil;
CREATE FUNCTION evil.hmac(bytea,bytea,text) RETURNS bytea LANGUAGE sql AS $$ SELECT '\x00'::bytea $$;
CREATE FUNCTION evil.gen_random_uuid() RETURNS uuid LANGUAGE sql AS $$ SELECT '00000000-0000-0000-0000-000000000000'::uuid $$;
CREATE FUNCTION evil.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$ SELECT 'epoch'::timestamptz $$;
CREATE TEMP TABLE config (LIKE jwt.config);
CREATE TEMP TABLE authorizations (LIKE jwt.authorizations);
GRANT USAGE ON SCHEMA evil TO PUBLIC;
GRANT SELECT ON s7 TO jwt_consumer;
SET search_path = evil, pg_temp, public, pg_catalog;
SET ROLE jwt_consumer;
SELECT public.is(jwt.verify_token(p->>'access_token')->>'role', 'member', 'hostile search_path does not affect verify') FROM s7;
SELECT public.throws_ok(format('SELECT jwt.verify_token(%L)', left(p->>'access_token',-43)||repeat('A',43)),
  '28000', NULL, 'shadowed hmac is not used') FROM s7;
RESET ROLE;
RESET search_path;

-- ============ 10. known issues and RFC deviations ============
SELECT todo('nbf is ignored (RFC 7519 4.1.5)', 1);
SELECT throws_ok(format('SELECT jwt.verify_token(%L)', t.forge(jsonb_build_object('nbf',jwt._now_epoch()+600))),
  '28000', NULL, 'token before nbf is rejected');
SELECT todo('aud arrays are rejected (RFC 7519 4.1.3)', 1);
SELECT lives_ok(format('SELECT jwt.verify_token(%L)', t.forge(jsonb_build_object('aud',jsonb_build_array((SELECT audience FROM jwt.config))))),
  'aud array containing this audience is accepted');
SELECT todo('Fractional NumericDate is rejected (RFC 7519 2)', 1);
SELECT lives_ok(format('SELECT jwt.verify_token(%L)', t.forge(jsonb_build_object('exp',jwt._now_epoch()+600.5))), 'fractional exp accepted');
SELECT todo('Only one header serialization is accepted (deliberate profile)', 1);
SELECT lives_ok(format('SELECT jwt.verify_token(%L)', t.raw(t.b64('{"typ":"JWT","alg":"HS256"}'), t.b64(t.claims()::text))),
  'reordered header accepted');
SELECT todo('Signed non-JSON payload leaks a parser SQLSTATE (needs the key)', 2);
SELECT throws_ok(format('SELECT jwt.verify_token(%L)', t.raw(jwt._header(), t.b64('nope'))), '28000', NULL, 'non-JSON payload gives 28000');
SELECT throws_ok(format('SELECT jwt.verify_token(%L)', t.raw(jwt._header(), '_____w')), '28000', NULL, 'non-UTF8 payload gives 28000');
SELECT todo('No cap on sessions per user (storage exhaustion)', 1);
DO $$ BEGIN FOR i IN 1..100 LOOP
  PERFORM jwt.issue_tokens('11111111-1111-1111-1111-111111111111','22222222-2222-2222-2222-222222222222');
END LOOP; END $$;
SELECT cmp_ok((SELECT count(*) FROM jwt.refresh_sessions WHERE subject=:'alice'), '<', 100::bigint, 'sessions are capped');
SELECT todo('NULL permission entries are accepted', 1);
SELECT throws_ok(format($$INSERT INTO jwt.authorizations VALUES (%L,%L,'r',ARRAY[NULL]::text[])$$, :'bob', :'acme'),
  NULL, NULL, 'NULL permission is rejected');

-- ============ 11. coverage gate (PL/pgSQL functions) ============
SELECT is(plpgsql_coverage_statements(oid::regprocedure)::numeric, 1::numeric, 'statement coverage: '||proname)
FROM pg_proc WHERE pronamespace='jwt'::regnamespace AND prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql');
SELECT is(plpgsql_coverage_branches(oid::regprocedure)::numeric, 1::numeric, 'branch coverage: '||proname)
FROM pg_proc WHERE pronamespace='jwt'::regnamespace AND prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql');

SELECT * FROM finish(true);
ROLLBACK;
