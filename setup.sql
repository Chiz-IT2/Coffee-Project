-- Caffeteria Box: secure staff roles and shared admin-managed settings.
-- Run this once in the Supabase SQL Editor after creating the first Auth user.
-- Keep caff_shared_state limited to public menu availability and VietQR details.

create table if not exists public.caff_staff_profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  email text not null unique,
  display_name text not null default '',
  role text not null default 'staff' check (role in ('staff', 'manager')),
  active boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.caff_shared_state (
  id text primary key check (id = 'main'),
  payload jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users (id) on delete set null
);

create or replace function public.caff_touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists caff_staff_profiles_touch_updated_at on public.caff_staff_profiles;
create trigger caff_staff_profiles_touch_updated_at
before update on public.caff_staff_profiles
for each row execute function public.caff_touch_updated_at();

drop trigger if exists caff_shared_state_touch_updated_at on public.caff_shared_state;
create trigger caff_shared_state_touch_updated_at
before update on public.caff_shared_state
for each row execute function public.caff_touch_updated_at();

create or replace function public.caff_is_active_staff()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.caff_staff_profiles p
    where p.user_id = (select auth.uid())
      and p.active
      and p.role in ('staff', 'manager')
  );
$$;

create or replace function public.caff_is_manager()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.caff_staff_profiles p
    where p.user_id = (select auth.uid())
      and p.active
      and p.role = 'manager'
  );
$$;

revoke all on function public.caff_is_active_staff() from public, anon;
revoke all on function public.caff_is_manager() from public, anon;
grant execute on function public.caff_is_active_staff() to authenticated;
grant execute on function public.caff_is_manager() to authenticated;

create or replace function public.caff_handle_new_auth_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.caff_staff_profiles (user_id, email, display_name, role, active)
  values (
    new.id,
    coalesce(new.email, ''),
    coalesce(new.raw_user_meta_data ->> 'display_name', ''),
    'staff',
    false
  )
  on conflict (user_id) do update
    set email = excluded.email,
        display_name = case
          when excluded.display_name = '' then public.caff_staff_profiles.display_name
          else excluded.display_name
        end;
  return new;
end;
$$;

drop trigger if exists caff_auth_user_created on auth.users;
create trigger caff_auth_user_created
after insert on auth.users
for each row execute function public.caff_handle_new_auth_user();

alter table public.caff_staff_profiles enable row level security;
alter table public.caff_shared_state enable row level security;

drop policy if exists "staff read own profile" on public.caff_staff_profiles;
create policy "staff read own profile"
on public.caff_staff_profiles
for select to authenticated
using (user_id = (select auth.uid()));

drop policy if exists "managers read staff profiles" on public.caff_staff_profiles;
create policy "managers read staff profiles"
on public.caff_staff_profiles
for select to authenticated
using ((select public.caff_is_manager()));

drop policy if exists "active staff read shared state" on public.caff_shared_state;
create policy "active staff read shared state"
on public.caff_shared_state
for select to authenticated
using ((select public.caff_is_active_staff()));

drop policy if exists "public read menu state" on public.caff_shared_state;
create policy "public read menu state"
on public.caff_shared_state
for select to anon, authenticated
using (true);

drop policy if exists "managers create shared state" on public.caff_shared_state;
create policy "managers create shared state"
on public.caff_shared_state
for insert to authenticated
with check ((select public.caff_is_manager()) and updated_by = (select auth.uid()));

drop policy if exists "managers update shared state" on public.caff_shared_state;
create policy "managers update shared state"
on public.caff_shared_state
for update to authenticated
using ((select public.caff_is_manager()))
with check ((select public.caff_is_manager()) and updated_by = (select auth.uid()));

grant select on public.caff_staff_profiles to authenticated;
grant select, insert, update on public.caff_shared_state to authenticated;
revoke all on public.caff_staff_profiles from anon, authenticated;
grant select on public.caff_staff_profiles to authenticated;
revoke all on public.caff_shared_state from anon;
grant select on public.caff_shared_state to anon;

-- Bootstrap only the initial manager named for this project. Create this user
-- in Supabase Auth first. This does not create an account or set its password.
insert into public.caff_staff_profiles (user_id, email, display_name, role, active)
select id, email, 'Quản trị viên', 'manager', true
from auth.users
where lower(email) = lower('123@cafe.com')
on conflict (user_id) do update
set role = 'manager',
    active = true,
    display_name = 'Quản trị viên';

-- Realtime is needed for connected clients to receive admin changes.
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (
       select 1
       from pg_publication_tables
       where pubname = 'supabase_realtime'
         and schemaname = 'public'
         and tablename = 'caff_shared_state'
     ) then
    alter publication supabase_realtime add table public.caff_shared_state;
  end if;
end;
$$;
