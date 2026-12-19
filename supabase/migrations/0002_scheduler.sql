-- Sandframe scheduler: every minute, pg_cron asks the API to run phases no browser picked up
-- (a closed tab, an abandoned run) and to prune old rate-limit rows.
-- The bearer secret lives in Supabase Vault as 'sandframe_cron_secret' (set outside git).

create extension if not exists pg_cron;
create extension if not exists pg_net;

create or replace function public.sandframe_tick() returns void
language plpgsql security definer set search_path = public, extensions as $$
declare
  secret text;
begin
  select decrypted_secret into secret from vault.decrypted_secrets where name = 'sandframe_cron_secret' limit 1;
  if secret is null then
    raise notice 'sandframe_cron_secret missing from vault; tick skipped';
    return;
  end if;
  perform net.http_post(
    url := 'https://sandframe.vercel.app/api/internal/tick',
    headers := jsonb_build_object('Authorization', 'Bearer ' || secret, 'Content-Type', 'application/json'),
    body := '{}'::jsonb,
    timeout_milliseconds := 55000
  );
end;
$$;

revoke all on function public.sandframe_tick() from public, anon, authenticated;

do $$
begin
  if exists (select 1 from cron.job where jobname = 'sandframe-tick') then
    perform cron.unschedule('sandframe-tick');
  end if;
end $$;

select cron.schedule('sandframe-tick', '* * * * *', $$select public.sandframe_tick()$$);
