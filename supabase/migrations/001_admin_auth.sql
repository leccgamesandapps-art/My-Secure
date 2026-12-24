create extension if not exists pgcrypto;

create table if not exists public.admins (
  id uuid primary key default gen_random_uuid(),
  admin_id text not null unique,
  username text not null unique,
  password_hash text not null,
  role text not null default 'ADMIN' check (role in ('ADMIN','SUPER_ADMIN')),
  status text not null default 'ACTIVE' check (status in ('ACTIVE','REVOKED')),
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);

create table if not exists public.login_codes (
  id uuid primary key default gen_random_uuid(),
  admin_id text not null references public.admins(admin_id) on delete cascade,
  code_hash text not null unique,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  invalidated_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists login_codes_admin_idx on public.login_codes(admin_id);
create index if not exists login_codes_expiry_idx on public.login_codes(expires_at);

create table if not exists public.admin_sessions (
  id uuid primary key default gen_random_uuid(),
  admin_id text not null references public.admins(admin_id) on delete cascade,
  session_token_hash text not null unique,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists admin_sessions_admin_idx on public.admin_sessions(admin_id);

create table if not exists public.authorization_logs (
  id bigserial primary key,
  admin_id text,
  event_type text not null,
  status text not null,
  created_at timestamptz not null default now()
);

alter table public.admins enable row level security;
alter table public.login_codes enable row level security;
alter table public.admin_sessions enable row level security;
alter table public.authorization_logs enable row level security;

-- The service-role key bypasses RLS. No public policies are intentionally created.

create or replace function public.consume_admin_login_code(p_admin_id text, p_code_hash text)
returns table(admin_id text, username text, role text)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_code_id uuid;
begin
  -- Lock and consume in one transaction. Concurrent requests cannot both succeed.
  select lc.id into v_code_id
  from login_codes lc
  join admins a on a.admin_id = lc.admin_id
  where lc.admin_id = p_admin_id
    and lc.code_hash = p_code_hash
    and lc.consumed_at is null
    and lc.invalidated_at is null
    and lc.expires_at > now()
    and a.status = 'ACTIVE'
  for update of lc skip locked
  limit 1;

  if v_code_id is null then
    return;
  end if;

  update login_codes
  set consumed_at = now()
  where id = v_code_id and consumed_at is null and invalidated_at is null;

  return query
  select a.admin_id, a.username, a.role
  from admins a
  where a.admin_id = p_admin_id and a.status = 'ACTIVE';
end;
$$;

revoke all on function public.consume_admin_login_code(text,text) from public, anon, authenticated;
grant execute on function public.consume_admin_login_code(text,text) to service_role;

create or replace function public.revoke_admin_and_sessions(p_admin_id text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count integer;
begin
  update admins
  set status = 'REVOKED', revoked_at = now()
  where admin_id = p_admin_id and status = 'ACTIVE';
  get diagnostics v_count = row_count;
  if v_count = 0 then
    return false;
  end if;

  update login_codes set invalidated_at = now()
  where admin_id = p_admin_id and consumed_at is null and invalidated_at is null;

  update admin_sessions set revoked_at = now()
  where admin_id = p_admin_id and revoked_at is null;

  return true;
end;
$$;

revoke all on function public.revoke_admin_and_sessions(text) from public, anon, authenticated;
grant execute on function public.revoke_admin_and_sessions(text) to service_role;
