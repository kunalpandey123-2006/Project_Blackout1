-- ============================================================================
-- PROJECT BLACKOUT — Supabase Database Schema, Triggers & Row Level Security
-- ============================================================================
-- Run this entire script ONCE in Supabase Dashboard -> SQL Editor -> New Query.
-- All statements are idempotent (safe to re-run).
--
-- SECURITY DESIGN:
-- 1. Passwords are NEVER stored here; Supabase Auth manages credentials securely.
-- 2. Public Sign Up ALWAYS creates role = 'user' via trigger (client metadata ignored).
-- 3. Self-escalation of role / is_active / email is blocked by BEFORE UPDATE trigger.
-- 4. Row Level Security (RLS) restricts every USER strictly to their own rows.
-- 5. No raw uploaded datasets or PII cells are stored — only summary risk metadata.
-- 6. No service_role key is needed in the Streamlit frontend.
-- ============================================================================

create extension if not exists pgcrypto;

-- 1. USER PROFILES TABLE
create table if not exists public.profiles (
    id uuid primary key references auth.users (id) on delete cascade,
    full_name text not null,
    email text unique not null,
    role text not null default 'user' check (role in ('user', 'admin')),
    is_active boolean not null default true,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

-- 2. ANALYSIS HISTORY TABLE (metadata only — never stores uploaded dataset rows)
create table if not exists public.analysis_history (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references public.profiles (id) on delete cascade,
    user_name text not null,
    email text not null,
    dataset_name text not null,
    dataset_count integer not null default 1 check (dataset_count >= 1),
    total_records integer not null default 0 check (total_records >= 0),
    risk_score numeric(6, 2) not null check (risk_score >= 0 and risk_score <= 100),
    risk_classification text not null,
    mitigated_risk_score numeric(6, 2) check (mitigated_risk_score >= 0 and mitigated_risk_score <= 100),
    mitigated_classification text,
    risk_reduction_pct numeric(6, 2),
    utility_retention_pct numeric(6, 2),
    analysis_status text not null default 'completed'
        check (analysis_status in ('completed', 'baseline_only', 'failed')),
    summary_json jsonb not null default '{}'::jsonb,
    analysis_date timestamptz not null default now()
);

create index if not exists idx_analysis_history_user_date
    on public.analysis_history (user_id, analysis_date desc);

-- 3. APPLICATION ACTIVITY LOGS (for Admin monitoring)
create table if not exists public.activity_logs (
    id uuid primary key default gen_random_uuid(),
    user_id uuid references public.profiles (id) on delete set null,
    user_email text,
    event_type text not null,
    details text,
    created_at timestamptz not null default now()
);

create index if not exists idx_activity_logs_created
    on public.activity_logs (created_at desc);

-- 4. HELPER FUNCTIONS (SECURITY DEFINER avoids recursive RLS evaluation)
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
    select exists (
        select 1
        from public.profiles
        where id = auth.uid()
          and role = 'admin'
          and is_active = true
    );
$$;

revoke execute on function public.is_admin() from anon;
grant execute on function public.is_admin() to authenticated;

create or replace function public.is_active_user()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
    select exists (
        select 1
        from public.profiles
        where id = auth.uid()
          and is_active = true
    );
$$;

revoke execute on function public.is_active_user() from anon;
grant execute on function public.is_active_user() to authenticated;

-- 5. AUTO-CREATE PROFILE ON SIGN UP (ALWAYS role = 'user')
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
    derived_name text;
begin
    derived_name := coalesce(
        nullif(trim(new.raw_user_meta_data ->> 'full_name'), ''),
        split_part(new.email, '@', 1)
    );

    insert into public.profiles (id, full_name, email, role, is_active)
    values (new.id, derived_name, lower(new.email), 'user', true)
    on conflict (id) do nothing;

    return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
    after insert on auth.users
    for each row execute function public.handle_new_user();

-- 6. BLOCK NON-ADMIN SELF-ESCALATION & MAINTAIN updated_at
create or replace function public.protect_profile_fields()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
    new.updated_at := now();

    if auth.role() = 'authenticated' and not public.is_admin() then
        if new.role is distinct from old.role
           or new.is_active is distinct from old.is_active
           or new.email is distinct from old.email
           or new.id is distinct from old.id then
            raise exception 'Forbidden: only administrators can modify role, access status, or email.';
        end if;
    end if;

    return new;
end;
$$;

drop trigger if exists trg_protect_profile_fields on public.profiles;
create trigger trg_protect_profile_fields
    before update on public.profiles
    for each row execute function public.protect_profile_fields();

-- 7. ENABLE ROW LEVEL SECURITY (RLS) ON ALL TABLES
alter table public.profiles enable row level security;
alter table public.analysis_history enable row level security;
alter table public.activity_logs enable row level security;

-- Drop old policies before recreating (idempotent script)
drop policy if exists "profiles_select_own" on public.profiles;
drop policy if exists "profiles_select_admin" on public.profiles;
drop policy if exists "profiles_update_own_name" on public.profiles;
drop policy if exists "profiles_update_admin" on public.profiles;

drop policy if exists "history_select_own" on public.analysis_history;
drop policy if exists "history_select_admin" on public.analysis_history;
drop policy if exists "history_insert_own" on public.analysis_history;
drop policy if exists "history_delete_own" on public.analysis_history;

drop policy if exists "activity_insert_own" on public.activity_logs;
drop policy if exists "activity_select_admin" on public.activity_logs;

-- PROFILES policies
create policy "profiles_select_own"
    on public.profiles for select
    to authenticated
    using (auth.uid() = id);

create policy "profiles_select_admin"
    on public.profiles for select
    to authenticated
    using (public.is_admin());

create policy "profiles_update_own_name"
    on public.profiles for update
    to authenticated
    using (auth.uid() = id and is_active = true)
    with check (auth.uid() = id);

create policy "profiles_update_admin"
    on public.profiles for update
    to authenticated
    using (public.is_admin())
    with check (public.is_admin());

-- ANALYSIS_HISTORY policies
create policy "history_select_own"
    on public.analysis_history for select
    to authenticated
    using (auth.uid() = user_id and public.is_active_user());

create policy "history_select_admin"
    on public.analysis_history for select
    to authenticated
    using (public.is_admin());

create policy "history_insert_own"
    on public.analysis_history for insert
    to authenticated
    with check (auth.uid() = user_id and public.is_active_user());

create policy "history_delete_own"
    on public.analysis_history for delete
    to authenticated
    using (auth.uid() = user_id and public.is_active_user());

-- ACTIVITY_LOGS policies (admins monitor; users can only append their own events)
create policy "activity_insert_own"
    on public.activity_logs for insert
    to authenticated
    with check (auth.uid() = user_id);

create policy "activity_select_admin"
    on public.activity_logs for select
    to authenticated
    using (public.is_admin());

-- ============================================================================
-- HOW TO PROMOTE YOUR FIRST ADMIN ACCOUNT (run manually in SQL Editor ONLY):
--
--   1. Register normally through Project Blackout's Sign Up tab.
--   2. Run this query replacing with your exact registered email:
--
--        update public.profiles
--        set role = 'admin'
--        where email = 'your-admin-email@example.com';
--
--   3. Log out and log back in — "Admin Dashboard" will appear in the sidebar.
-- ============================================================================
