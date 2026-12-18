-- Sandframe v2 schema.
-- The API (FastAPI on Vercel) writes with the service role. Browsers read their own analyses
-- directly (RLS) so the live pipeline view can use Supabase Realtime.

create extension if not exists pgcrypto;

-- ── Analyses ────────────────────────────────────────────────────────────────
create table public.analyses (
  id            uuid primary key default gen_random_uuid(),
  owner         uuid not null references auth.users (id) on delete cascade,
  kind          text not null check (kind in ('file', 'hash', 'url')),
  status        text not null default 'queued' check (status in ('queued', 'running', 'complete', 'failed')),
  stage         text,
  progress      int  not null default 0,
  message       text,
  filename      text,
  size          bigint,
  sha256        text,
  sha1          text,
  md5           text,
  ssdeep        text,
  imphash       text,
  file_type     text,
  file_family   text,
  verdict       text check (verdict in ('clean', 'low', 'suspicious', 'malicious')),
  score         int check (score between 0 and 100),
  confidence    text,
  family        text,
  tags          text[] not null default '{}',
  storage_path  text,          -- the uploaded sample while it awaits analysis; null once deleted
  options       jsonb not null default '{}'::jsonb,
  report        jsonb,
  ai            jsonb,
  error         text,
  is_public     boolean not null default false,
  share_token   text unique,
  source_url    text,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  completed_at  timestamptz
);
create index analyses_owner_created on public.analyses (owner, created_at desc);
create index analyses_sha256 on public.analyses (sha256);
create index analyses_imphash on public.analyses (imphash) where imphash is not null;
create index analyses_public on public.analyses (created_at desc) where is_public;
create index analyses_family on public.analyses (lower(family)) where family is not null;

alter table public.analyses enable row level security;
create policy "owners read their analyses" on public.analyses
  for select to authenticated using (owner = auth.uid());

-- ── Phase queue ─────────────────────────────────────────────────────────────
-- Each analysis runs as phases (core → emulation, capa → finalize), each in its own function
-- invocation. The browser kicks phases for immediate start; pg_cron picks up anything left.
create table public.tasks (
  id           bigserial primary key,
  analysis_id  uuid not null references public.analyses (id) on delete cascade,
  phase        text not null check (phase in ('core', 'emulation', 'capa', 'finalize')),
  status       text not null default 'pending' check (status in ('pending', 'running', 'done', 'failed', 'skipped')),
  attempts     int  not null default 0,
  locked_at    timestamptz,
  started_at   timestamptz,
  finished_at  timestamptz,
  error        text,
  run_after    timestamptz not null default now(),
  unique (analysis_id, phase)
);
create index tasks_pending on public.tasks (run_after) where status in ('pending', 'running');
alter table public.tasks enable row level security;
create policy "owners read their tasks" on public.tasks
  for select to authenticated using (
    exists (select 1 from public.analyses a where a.id = analysis_id and a.owner = auth.uid())
  );

-- Atomically claim a runnable task. A task stuck in "running" for longer than the function
-- timeout (5 min) is considered abandoned and may be claimed again (max 3 attempts).
create or replace function public.claim_task(p_analysis uuid default null, p_phase text default null)
returns setof public.tasks
language plpgsql security definer set search_path = public as $$
begin
  return query
  update public.tasks t set status = 'running', locked_at = now(), started_at = coalesce(t.started_at, now()),
                            attempts = t.attempts + 1
  where t.id = (
    select c.id from public.tasks c
    where (p_analysis is null or c.analysis_id = p_analysis)
      and (p_phase is null or c.phase = p_phase)
      and c.run_after <= now()
      and c.attempts < 3
      and (c.status = 'pending' or (c.status = 'running' and c.locked_at < now() - interval '330 seconds'))
      -- finalize waits for every other phase of the analysis
      and (c.phase <> 'finalize' or not exists (
            select 1 from public.tasks o where o.analysis_id = c.analysis_id and o.phase <> 'finalize'
              and o.status in ('pending', 'running')))
      -- emulation/capa wait for core
      and (c.phase = 'core' or c.phase = 'finalize' or exists (
            select 1 from public.tasks o where o.analysis_id = c.analysis_id and o.phase = 'core'
              and o.status = 'done'))
    order by (c.phase = 'core') desc, c.run_after
    limit 1
    for update skip locked
  )
  returning t.*;
end $$;
revoke all on function public.claim_task(uuid, text) from public, anon, authenticated;

-- ── Indexes for search, pivots and the ATT&CK heatmap ──────────────────────
create table public.technique_hits (
  analysis_id  uuid not null references public.analyses (id) on delete cascade,
  owner        uuid not null,
  technique_id text not null,
  confidence   text not null,
  created_at   timestamptz not null default now(),
  primary key (analysis_id, technique_id)
);
create index technique_hits_owner on public.technique_hits (owner, technique_id);
alter table public.technique_hits enable row level security;
create policy "owners read their technique hits" on public.technique_hits
  for select to authenticated using (owner = auth.uid());

create table public.ioc_index (
  analysis_id uuid not null references public.analyses (id) on delete cascade,
  owner       uuid not null,
  type        text not null,
  value       text not null,
  malicious   boolean not null default false,
  created_at  timestamptz not null default now(),
  primary key (analysis_id, type, value)
);
create index ioc_index_value on public.ioc_index (lower(value));
alter table public.ioc_index enable row level security;
create policy "owners read their iocs" on public.ioc_index
  for select to authenticated using (owner = auth.uid());

-- ── Caches, rate limits, API tokens (service role only) ─────────────────────
create table public.intel_cache (
  source     text not null,
  key        text not null,
  data       jsonb not null,
  fetched_at timestamptz not null default now(),
  primary key (source, key)
);
alter table public.intel_cache enable row level security;

create table public.rate_events (
  id         bigserial primary key,
  owner      uuid not null,
  kind       text not null,
  created_at timestamptz not null default now()
);
create index rate_events_owner on public.rate_events (owner, kind, created_at desc);
create index rate_events_kind on public.rate_events (kind, created_at desc);
alter table public.rate_events enable row level security;

create table public.api_tokens (
  id           uuid primary key default gen_random_uuid(),
  owner        uuid not null references auth.users (id) on delete cascade,
  name         text not null,
  prefix       text not null,
  token_hash   text not null unique,
  created_at   timestamptz not null default now(),
  last_used_at timestamptz,
  revoked_at   timestamptz
);
alter table public.api_tokens enable row level security;
create policy "owners read their tokens" on public.api_tokens
  for select to authenticated using (owner = auth.uid());

-- ── Housekeeping ────────────────────────────────────────────────────────────
create or replace function public.touch_updated_at() returns trigger language plpgsql as $$
begin new.updated_at = now(); return new; end $$;
create trigger analyses_touch before update on public.analyses
  for each row execute function public.touch_updated_at();

create or replace function public.sandframe_prune() returns void language sql security definer
set search_path = public as $$
  delete from public.rate_events where created_at < now() - interval '2 days';
  delete from public.intel_cache where fetched_at < now() - interval '3 days';
  -- Guests who never came back: drop their analyses after 30 days (accounts with email keep theirs).
  delete from public.analyses a using auth.users u
   where a.owner = u.id and u.is_anonymous and a.created_at < now() - interval '30 days';
$$;
revoke all on function public.sandframe_prune() from public, anon, authenticated;

-- Live progress for the analysis page.
alter publication supabase_realtime add table public.analyses;

-- ── Sample storage ─────────────────────────────────────────────────────────
-- Private bucket. A signed-in user (guest or not) may upload only into a folder named after
-- their user id. Nobody but the service role can read or delete; the API deletes each sample
-- as soon as its analysis finishes.
insert into storage.buckets (id, name, public, file_size_limit)
values ('samples', 'samples', false, 67108864)
on conflict (id) do update set public = false, file_size_limit = excluded.file_size_limit;

create policy "users upload samples into their own folder" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'samples' and (storage.foldername(name))[1] = auth.uid()::text);
