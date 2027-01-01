-- Brinkfeed phase 1 schema. Run with: supabase db push (or paste into the SQL editor).

create table public.alerts (
  alert_id text primary key,
  updated_at timestamptz,
  kev_listed boolean not null default false,
  epss double precision,
  doc jsonb not null
);
create index alerts_updated_at_idx on public.alerts (updated_at desc);
create index alerts_kev_idx on public.alerts (kev_listed) where kev_listed;

-- Per-source state: the NVD cursor and last run status. Clients have no access.
create table public.sources (
  id text primary key,
  state jsonb not null default '{}'::jsonb
);

create table public.profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  email text not null,
  display_name text check (char_length(display_name) <= 60),
  role text not null check (role in ('soc_analyst', 'pentester', 'it_admin', 'developer', 'student', 'general')),
  stack jsonb not null default '[]'::jsonb
    check (jsonb_typeof(stack) = 'array' and jsonb_array_length(stack) <= 50),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.alerts enable row level security;
alter table public.sources enable row level security;
alter table public.profiles enable row level security;

create policy "signed-in users read alerts"
  on public.alerts for select to authenticated using (true);

create policy "users read own profile"
  on public.profiles for select to authenticated
  using (user_id = auth.uid());

create policy "users create own profile"
  on public.profiles for insert to authenticated
  with check (user_id = auth.uid() and email = (auth.jwt() ->> 'email'));

create policy "users update own profile"
  on public.profiles for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid() and email = (auth.jwt() ->> 'email'));
-- No policies on sources: clients are denied, and only the service role (ingest) can touch it.
