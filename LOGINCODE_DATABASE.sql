-- LoginCode sessions table. Safe to run after the earlier login_code_sessions
-- table creation; IF NOT EXISTS avoids recreating an existing table.
CREATE TABLE IF NOT EXISTS public.login_code_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_id TEXT NOT NULL REFERENCES public.admins(admin_id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    browser_binding_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING','VERIFIED','DENIED','EXPIRED')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    verified_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS login_code_sessions_admin_id_idx
    ON public.login_code_sessions(admin_id);
CREATE INDEX IF NOT EXISTS login_code_sessions_status_idx
    ON public.login_code_sessions(status);
CREATE INDEX IF NOT EXISTS login_code_sessions_expires_at_idx
    ON public.login_code_sessions(expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS login_code_sessions_code_hash_uidx
    ON public.login_code_sessions(code_hash);

ALTER TABLE public.login_code_sessions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.login_code_sessions FROM PUBLIC, anon, authenticated;
GRANT ALL ON public.login_code_sessions TO service_role;

-- New atomic function; the previous consume_admin_login_code function and
-- the existing login_codes table are left unchanged.
CREATE OR REPLACE FUNCTION public.consume_admin_login_code_session(
    p_admin_id TEXT,
    p_code_hash TEXT,
    p_browser_binding_hash TEXT
)
RETURNS TABLE(admin_id TEXT, username TEXT, role TEXT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_session_id UUID;
BEGIN
    SELECT lcs.id INTO v_session_id
    FROM public.login_code_sessions AS lcs
    JOIN public.admins AS a ON a.admin_id = lcs.admin_id
    WHERE lcs.admin_id = p_admin_id
      AND lcs.code_hash = p_code_hash
      AND lcs.browser_binding_hash = p_browser_binding_hash
      AND lcs.status = 'PENDING'
      AND lcs.expires_at > NOW()
      AND a.status = 'ACTIVE'
    FOR UPDATE OF lcs SKIP LOCKED
    LIMIT 1;

    IF v_session_id IS NULL THEN
        RETURN;
    END IF;

    UPDATE public.login_code_sessions AS lcs
    SET status = 'VERIFIED', verified_at = NOW()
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

REVOKE ALL ON FUNCTION public.consume_admin_login_code_session(TEXT,TEXT,TEXT)
    FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.consume_admin_login_code_session(TEXT,TEXT,TEXT)
    TO service_role;
