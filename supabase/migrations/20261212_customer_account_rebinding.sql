-- ============================================================================
-- Migration: Customer OTP Verification, Session Revocation & Atomic Rebinding
-- ============================================================================

-- 1. Add session_version to customer_users for instant session invalidation on rebind
alter table public.customer_users
  add column if not exists session_version integer not null default 1;

-- 2. Enforce UNIQUE indexes on verified non-empty identifiers
--    Note: Safe partial unique indexes on non-empty values prevent duplicate bindings.
create unique index if not exists idx_customer_users_whatsapp
  on public.customer_users (whatsapp_number);

drop index if exists idx_customer_users_lower_email;
create unique index if not exists idx_customer_users_lower_email
  on public.customer_users (lower(email))
  where email <> '';

drop index if exists idx_customer_users_google_sub;
create unique index if not exists idx_customer_users_google_sub
  on public.customer_users (google_sub)
  where google_sub <> '';

create index if not exists idx_customer_users_lower_google_email
  on public.customer_users (lower(google_email))
  where google_email <> '';

-- 3. Active Customer Sessions / Refresh Tokens (deleted permanently on rebind/logout)
create table if not exists public.customer_sessions (
  id text primary key,
  customer_id text not null references public.customer_users(id) on delete cascade,
  token_jti text not null default '',
  refresh_token_hash text not null default '',
  user_agent text not null default '',
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_customer_sessions_customer_id
  on public.customer_sessions (customer_id);
create index if not exists idx_customer_sessions_expires_at
  on public.customer_sessions (expires_at);

-- 4. Mobile OTP Challenges (short-lived, hashed, attempt-capped)
create table if not exists public.customer_otp_challenges (
  id text primary key,
  phone_number text not null,
  otp_hash text not null,
  otp_salt text not null,
  attempts integer not null default 0,
  max_attempts integer not null default 5,
  verified_at timestamptz null,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_customer_otp_phone
  on public.customer_otp_challenges (phone_number, created_at desc);

alter table public.customer_sessions enable row level security;
alter table public.customer_otp_challenges enable row level security;

grant all on table public.customer_sessions, public.customer_otp_challenges to service_role;

-- 5. Atomic Account Rebinding & Two-Account Consolidation Stored Procedure
--    Executes inside a single PostgreSQL ACID transaction:
--      - Locks matched rows FOR UPDATE in deterministic id order
--      - Permanently deletes all active sessions/refresh tokens for involved accounts
--      - Re-points any orders from secondary_id -> anchor_id & deletes secondary_id FIRST
--        so UNIQUE constraints (whatsapp_number, google_sub, lower(email)) never collide
--      - Clears old credentials & saved profile data, bumps session_version, updates anchor row
create or replace function public.rebind_customer_account(
  p_anchor_id text,
  p_secondary_id text default '',
  p_full_name text default '',
  p_email text default '',
  p_whatsapp_number text default '',
  p_upi_number text default '',
  p_use_both_for_checkout boolean default true,
  p_google_sub text default '',
  p_google_email text default '',
  p_avatar_url text default ''
)
returns table (
  id text,
  full_name text,
  email text,
  whatsapp_number text,
  upi_number text,
  use_both_for_checkout boolean,
  google_sub text,
  google_email text,
  avatar_url text,
  saved_addresses jsonb,
  session_version integer,
  created_at timestamptz,
  updated_at timestamptz
)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_clean_secondary text := coalesce(nullif(trim(p_secondary_id), ''), '');
  v_clean_email text := lower(trim(coalesce(p_email, '')));
  v_clean_google_email text := lower(trim(coalesce(p_google_email, v_clean_email)));
  v_clean_google_sub text := trim(coalesce(p_google_sub, ''));
  v_clean_phone text := trim(coalesce(p_whatsapp_number, ''));
  v_now timestamptz := now();
  v_lock_id text;
  v_anchor_exists boolean := false;
  v_conflict_id text;
begin
  if trim(coalesce(p_anchor_id, '')) = '' then
    raise exception 'Anchor user ID is required';
  end if;

  if v_clean_secondary = p_anchor_id then
    v_clean_secondary := '';
  end if;

  -- Lock anchor and optional secondary row in deterministic order to avoid deadlocks
  for v_lock_id in
    select cu.id
    from public.customer_users cu
    where cu.id = p_anchor_id
       or (v_clean_secondary <> '' and cu.id = v_clean_secondary)
    order by cu.id
    for update
  loop
    if v_lock_id = p_anchor_id then
      v_anchor_exists := true;
    end if;
  end loop;

  if not v_anchor_exists then
    raise exception 'Anchor customer account (%) not found', p_anchor_id;
  end if;

  -- Concurrent safety check: ensure no third account owns target phone/email/google_sub
  select cu.id into v_conflict_id
  from public.customer_users cu
  where cu.id <> p_anchor_id
    and (v_clean_secondary = '' or cu.id <> v_clean_secondary)
    and (
      (v_clean_phone <> '' and cu.whatsapp_number = v_clean_phone)
      or (v_clean_google_sub <> '' and cu.google_sub = v_clean_google_sub)
      or (v_clean_email <> '' and lower(cu.email) = v_clean_email)
      or (v_clean_google_email <> '' and lower(cu.google_email) = v_clean_google_email)
    )
  limit 1;

  if v_conflict_id is not null then
    raise exception 'Identifier conflict with another account (%)', v_conflict_id
      using errcode = '23505';
  end if;

  -- Permanently revoke all active sessions / refresh tokens for anchor and secondary accounts
  delete from public.customer_sessions cs
  where cs.customer_id = p_anchor_id
     or (v_clean_secondary <> '' and cs.customer_id = v_clean_secondary);

  -- Map orders and permanently delete secondary account FIRST to release UNIQUE constraints
  if v_clean_secondary <> '' then
    update public.orders o
    set
      customer_id = p_anchor_id,
      customer_email = case when v_clean_google_email <> '' then v_clean_google_email else v_clean_email end,
      customer_phone_wa = v_clean_phone,
      customer_phone = v_clean_phone,
      updated_at = v_now
    where o.customer_id = v_clean_secondary;

    delete from public.customer_users cu
    where cu.id = v_clean_secondary;
  end if;

  -- Map anchor orders to the new identifiers while keeping the anchor user_id
  update public.orders o
  set
    customer_email = case when v_clean_google_email <> '' then v_clean_google_email else v_clean_email end,
    customer_phone_wa = v_clean_phone,
    customer_phone = v_clean_phone,
    updated_at = v_now
  where o.customer_id = p_anchor_id;

  -- Update anchor account in-place with new data and permanently clear old credentials & saved profile
  return query
  update public.customer_users cu
  set
    full_name = trim(coalesce(p_full_name, '')),
    email = v_clean_email,
    whatsapp_number = v_clean_phone,
    upi_number = trim(coalesce(p_upi_number, '')),
    use_both_for_checkout = coalesce(p_use_both_for_checkout, true),
    password_hash = '',
    salt = '',
    google_sub = v_clean_google_sub,
    google_email = v_clean_google_email,
    avatar_url = trim(coalesce(p_avatar_url, '')),
    saved_addresses = '[]'::jsonb,
    session_version = coalesce(cu.session_version, 1) + 1,
    updated_at = v_now
  where cu.id = p_anchor_id
  returning
    cu.id,
    cu.full_name,
    cu.email,
    cu.whatsapp_number,
    cu.upi_number,
    cu.use_both_for_checkout,
    cu.google_sub,
    cu.google_email,
    cu.avatar_url,
    cu.saved_addresses,
    cu.session_version,
    cu.created_at,
    cu.updated_at;
end;
$$;
