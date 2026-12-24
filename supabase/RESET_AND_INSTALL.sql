-- =============================================================================
-- LEDEV Admin v2.0 — FULL AUTHENTICATION RESET & INSTALL
-- Paste this entire script into the Supabase SQL Editor and run it once.
-- It ONLY touches LEDEV Admin authentication objects.
-- It does NOT delete unrelated tables or application data.
-- =============================================================================

BEGIN;

-- ---------------------------------------------------------------------------
-- 1. DROP OLD / CONFLICTING OBJECTS (LEDEV Admin auth only)
-- ---------------------------------------------------------------------------

DROP FUNCTION IF EXISTS public.consume_admin_login_code(text, text);
DROP FUNCTION IF EXISTS public.consume_admin_login_code_session(text, text, text);
DROP FUNCTION IF EXISTS public.revoke_admin_and_sessions(text);

DROP TABLE IF EXISTS public.login_codes CASCADE;
DROP TABLE IF EXISTS public.login_code_sessions CASCADE;
DROP TABLE IF EXISTS public.admin_sessions CASCADE;
DROP TABLE IF EXISTS public.authorization_logs CASCADE;
DROP TABLE IF EXISTS public.admins CASCADE;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE public.admins (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id        text NOT NULL UNIQUE,
  username        text NOT NULL UNIQUE,
  password_hash   text NOT NULL,
  role            text NOT NULL DEFAULT 'ADMIN'
                  CHECK (role IN ('ADMIN', 'SUPER_ADMIN')),
  status          text NOT NULL DEFAULT 'ACTIVE'
                  CHECK (status IN ('ACTIVE', 'REVOKED')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  revoked_at      timestamptz
);

CREATE TABLE public.login_code_sessions (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id              text NOT NULL REFERENCES public.admins(admin_id) ON DELETE CASCADE,
  code_hash             text NOT NULL,
  browser_binding_hash  text NOT NULL,
  status                text NOT NULL DEFAULT 'PENDING'
                        CHECK (status IN ('PENDING', 'VERIFIED', 'DENIED', 'EXPIRED')),
  expires_at            timestamptz NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  verified_at           timestamptz,
  denied_at             timestamptz
);

CREATE UNIQUE INDEX login_code_sessions_code_hash_uidx
  ON public.login_code_sessions (code_hash);

CREATE INDEX login_code_sessions_admin_id_idx
  ON public.login_code_sessions (admin_id);

CREATE INDEX login_code_sessions_status_idx
  ON public.login_code_sessions (status);

CREATE INDEX login_code_sessions_expires_at_idx
  ON public.login_code_sessions (expires_at);

CREATE TABLE public.admin_sessions (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id            text NOT NULL REFERENCES public.admins(admin_id) ON DELETE CASCADE,
  session_token_hash  text NOT NULL UNIQUE,
  expires_at          timestamptz NOT NULL,
  revoked_at          timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX admin_sessions_admin_id_idx
  ON public.admin_sessions (admin_id);

CREATE TABLE public.authorization_logs (
  id          bigserial PRIMARY KEY,
  admin_id    text,
  event_type  text NOT NULL,
  status      text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.admins               ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.login_code_sessions  ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.admin_sessions       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.authorization_logs   ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.admins               FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.login_code_sessions  FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.admin_sessions       FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.authorization_logs   FROM PUBLIC, anon, authenticated;

GRANT ALL ON TABLE public.admins               TO service_role;
GRANT ALL ON TABLE public.login_code_sessions  TO service_role;
GRANT ALL ON TABLE public.admin_sessions       TO service_role;
GRANT ALL ON TABLE public.authorization_logs   TO service_role;

GRANT USAGE, SELECT ON SEQUENCE public.authorization_logs_id_seq TO service_role;

CREATE OR REPLACE FUNCTION public.consume_admin_login_code_session(
  p_admin_id              text,
  p_code_hash             text,
  p_browser_binding_hash  text
)
RETURNS TABLE(admin_id text, username text, role text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_session_id uuid;
BEGIN
  SELECT lcs.id INTO v_session_id
  FROM public.login_code_sessions AS lcs
  JOIN public.admins AS a ON a.admin_id = lcs.admin_id
  WHERE lcs.admin_id = p_admin_id
    AND lcs.code_hash = p_code_hash
    AND lcs.browser_binding_hash = p_browser_binding_hash
    AND lcs.status = 'PENDING'
    AND lcs.expires_at > now()
    AND a.status = 'ACTIVE'
  FOR UPDATE OF lcs SKIP LOCKED
  LIMIT 1;

  IF v_session_id IS NULL THEN
    RETURN;
  END IF;

  UPDATE public.login_code_sessions AS lcs
  SET status = 'VERIFIED',
      verified_at = now()
  WHERE lcs.id = v_session_id
    AND lcs.status = 'PENDING';

  IF NOT FOUND THEN
    RETURN;
  END IF;

  RETURN QUERY
  SELECT a.admin_id, a.username, a.role
  FROM public.admins AS a
  WHERE a.admin_id = p_admin_id
    AND a.status = 'ACTIVE';
END;
$$;

REVOKE ALL ON FUNCTION public.consume_admin_login_code_session(text, text, text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.consume_admin_login_code_session(text, text, text)
  TO service_role;

CREATE OR REPLACE FUNCTION public.revoke_admin_and_sessions(p_admin_id text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_count integer;
BEGIN
  UPDATE public.admins
  SET status = 'REVOKED',
      revoked_at = now()
  WHERE admin_id = p_admin_id
    AND status = 'ACTIVE';

  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count = 0 THEN
    RETURN false;
  END IF;

  UPDATE public.login_code_sessions
  SET status = 'DENIED',
      denied_at = now()
  WHERE admin_id = p_admin_id
    AND status = 'PENDING';

  UPDATE public.admin_sessions
  SET revoked_at = now()
  WHERE admin_id = p_admin_id
    AND revoked_at IS NULL;

  RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION public.revoke_admin_and_sessions(text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.revoke_admin_and_sessions(text)
  TO service_role;

COMMIT;
