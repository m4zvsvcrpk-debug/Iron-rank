-- IRON RANK — Supabase database setup
-- Run once in Supabase Dashboard → SQL Editor → New query.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default 'Athlete' check (char_length(display_name) between 1 and 24),
  goal text not null default 'Build muscle',
  experience text not null default 'Beginner',
  equipment text not null default 'Full gym',
  days_per_week int not null default 3 check (days_per_week between 1 and 7),
  xp integer not null default 0 check (xp >= 0),
  is_public boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.workout_plans (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 80),
  exercises jsonb not null default '[]'::jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.workout_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  workout_name text not null,
  completed_at timestamptz not null default now(),
  xp_earned integer not null default 0,
  sets jsonb not null default '[]'::jsonb
);

create table if not exists public.friend_requests (
  id uuid primary key default gen_random_uuid(),
  from_user uuid not null references auth.users(id) on delete cascade,
  to_user uuid not null references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','accepted','declined')),
  created_at timestamptz not null default now(),
  unique (from_user, to_user),
  check (from_user <> to_user)
);

create index if not exists workout_plans_user_idx on public.workout_plans(user_id);
create index if not exists workout_sessions_user_date_idx on public.workout_sessions(user_id, completed_at desc);
create index if not exists friend_requests_from_idx on public.friend_requests(from_user, status);
create index if not exists friend_requests_to_idx on public.friend_requests(to_user, status);

alter table public.profiles enable row level security;
alter table public.workout_plans enable row level security;
alter table public.workout_sessions enable row level security;
alter table public.friend_requests enable row level security;

drop policy if exists "Profiles visible to everyone" on public.profiles;
create policy "Profiles visible to everyone" on public.profiles for select using (is_public or id = auth.uid());
drop policy if exists "Users create own profile" on public.profiles;
create policy "Users create own profile" on public.profiles for insert with check (id = auth.uid());
drop policy if exists "Users update own profile" on public.profiles;
create policy "Users update own profile" on public.profiles for update using (id = auth.uid()) with check (id = auth.uid());

drop policy if exists "Own workout plans only" on public.workout_plans;
create policy "Own workout plans only" on public.workout_plans for all using (user_id = auth.uid()) with check (user_id = auth.uid());
drop policy if exists "Own workout sessions only" on public.workout_sessions;
create policy "Own workout sessions only" on public.workout_sessions for select using (user_id = auth.uid());

drop policy if exists "Participants read friend requests" on public.friend_requests;
create policy "Participants read friend requests" on public.friend_requests for select using (from_user = auth.uid() or to_user = auth.uid());
drop policy if exists "Send own friend requests" on public.friend_requests;
create policy "Send own friend requests" on public.friend_requests for insert with check (from_user = auth.uid());
drop policy if exists "Recipient responds to requests" on public.friend_requests;
create policy "Recipient responds to requests" on public.friend_requests for update using (to_user = auth.uid()) with check (to_user = auth.uid());

-- XP is awarded by this database function, not by trusting a value sent from the browser.
create or replace function public.complete_workout(p_workout_name text, p_sets jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  set_count integer;
  earned integer;
  new_total integer;
  session_id uuid;
begin
  if uid is null then raise exception 'You must be signed in'; end if;
  if p_workout_name is null or char_length(p_workout_name) < 1 or char_length(p_workout_name) > 100 then
    raise exception 'Invalid workout name';
  end if;
  if jsonb_typeof(p_sets) <> 'array' then raise exception 'Sets must be an array'; end if;
  set_count := jsonb_array_length(p_sets);
  if set_count < 1 or set_count > 200 then raise exception 'Invalid set count'; end if;
  earned := 25 + (5 * set_count);
  insert into public.workout_sessions(user_id, workout_name, xp_earned, sets)
  values(uid, p_workout_name, earned, p_sets) returning id into session_id;
  perform set_config('ironrank.award_xp', 'true', true);
  update public.profiles set xp = xp + earned where id = uid returning xp into new_total;
  return jsonb_build_object('session_id', session_id, 'xp_earned', earned, 'total_xp', coalesce(new_total,0));
end;
$$;

revoke all on function public.complete_workout(text,jsonb) from public;
grant execute on function public.complete_workout(text,jsonb) to authenticated;

-- Prevent browser clients from changing XP directly.
create or replace function public.protect_profile_xp()
returns trigger language plpgsql as $$
begin
  if new.xp is distinct from old.xp and coalesce(current_setting('ironrank.award_xp', true),'') <> 'true' then
    raise exception 'XP can only be awarded by completing a workout';
  end if;
  return new;
end;
$$;
drop trigger if exists protect_profile_xp on public.profiles;
create trigger protect_profile_xp before update on public.profiles
for each row execute function public.protect_profile_xp();

-- Create a profile automatically when a new account is registered.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles(id, display_name)
  values(new.id, coalesce(nullif(new.raw_user_meta_data->>'display_name',''), 'Athlete'))
  on conflict (id) do nothing;
  return new;
end;
$$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute function public.handle_new_user();

-- Safe public leaderboard: only public display names and XP are exposed.
create or replace view public.leaderboard
with (security_invoker = true) as
select id, display_name, xp
from public.profiles
where is_public = true
order by xp desc, display_name asc;

-- Enable realtime updates for leaderboard/profile and friend request changes.
do $$
begin
  alter publication supabase_realtime add table public.profiles;
exception when duplicate_object then null;
when undefined_object then null;
end $$;
do $$
begin
  alter publication supabase_realtime add table public.friend_requests;
exception when duplicate_object then null;
when undefined_object then null;
end $$;


-- Private per-account backup of the complete app state (plans, history, bodyweight,
-- personal records, achievements and settings). Each user can access only their row.
create table if not exists public.user_app_data (
  user_id uuid primary key references auth.users(id) on delete cascade,
  payload jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
alter table public.user_app_data enable row level security;
drop policy if exists "Users manage their own app data" on public.user_app_data;
create policy "Users manage their own app data"
on public.user_app_data for all
using (user_id = auth.uid())
with check (user_id = auth.uid());

-- Allow signed-in users to access their own cloud backup row (RLS still isolates each account).
grant select, insert, update, delete on table public.user_app_data to authenticated;


-- Browser client access for public profiles and friend requests; existing RLS policies still isolate rows.
grant select, insert, update on table public.profiles to authenticated;
grant select, insert, update on table public.friend_requests to authenticated;
grant select on table public.leaderboard to authenticated;
