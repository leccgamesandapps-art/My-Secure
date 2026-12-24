-- =============================================================================
-- LEDEV Admin v2.0 — VERIFY_RESET.sql
-- Run this AFTER RESET_AND_INSTALL.sql to confirm the schema is correct.
-- =============================================================================

SELECT table_name
FROM information_schema.tables
WHERE table_schema = 'public'
  AND table_name IN (
    'admins',
    'login_code_sessions',
    'admin_sessions',
    'authorization_logs'
  )
ORDER BY table_name;

SELECT column_name, data_type, is_nullable
FROM information_schema.columns
WHERE table_schema = 'public'
  AND table_name = 'login_code_sessions'
ORDER BY ordinal_position;

SELECT routine_name, routine_type
FROM information_schema.routines
WHERE routine_schema = 'public'
  AND routine_name IN (
    'consume_admin_login_code_session',
    'revoke_admin_and_sessions'
  )
ORDER BY routine_name;

SELECT relname AS table_name, relrowsecurity AS rls_enabled
FROM pg_class
WHERE relname IN (
  'admins',
  'login_code_sessions',
  'admin_sessions',
  'authorization_logs'
)
ORDER BY relname;

SELECT indexname, tablename
FROM pg_indexes
WHERE schemaname = 'public'
  AND tablename IN (
    'admins',
    'login_code_sessions',
    'admin_sessions'
  )
ORDER BY tablename, indexname;
