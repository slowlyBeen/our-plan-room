create extension if not exists pgcrypto with schema extensions;
create schema if not exists plan_private;
revoke all on schema plan_private from public, anon, authenticated;

create table plan_private.cfg(id int primary key default 1 check (id=1), pass_hash text not null, created_at timestamptz not null default now());
create table plan_private.state(id int primary key default 1 check (id=1), data jsonb not null, rev int not null default 1, device text, updated_at timestamptz not null default now());
create table plan_private.fails(at timestamptz not null default now());
alter table plan_private.cfg enable row level security;
alter table plan_private.state enable row level security;
alter table plan_private.fails enable row level security;

create or replace function plan_private.check_pass(p text) returns text
language plpgsql security definer set search_path = '' as $$
declare h text;
begin
  if (select count(*) from plan_private.fails where at > now() - interval '10 minutes') >= 20 then
    return 'locked';
  end if;
  select pass_hash into h from plan_private.cfg where id = 1;
  if h is null or p is null or extensions.crypt(p, h) <> h then
    insert into plan_private.fails default values;
    delete from plan_private.fails where at < now() - interval '1 day';
    return 'wrong';
  end if;
  return 'ok';
end $$;
revoke all on function plan_private.check_pass(text) from public, anon, authenticated;

create or replace function public.plan_status() returns json
language sql security definer set search_path = '' stable as $$
  select json_build_object('has_pass', exists(select 1 from plan_private.cfg));
$$;

create or replace function public.plan_set_pass(p text) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  if exists(select 1 from plan_private.cfg) then return false; end if;
  if p is null or length(p) < 8 then raise exception 'short'; end if;
  insert into plan_private.cfg(id, pass_hash) values (1, extensions.crypt(p, extensions.gen_salt('bf', 10)));
  return true;
end $$;

create or replace function public.plan_get(p text) returns json
language plpgsql security definer set search_path = '' as $$
declare r plan_private.state; c text;
begin
  c := plan_private.check_pass(p);
  if c <> 'ok' then return json_build_object('err', c); end if;
  select * into r from plan_private.state where id = 1;
  if not found then return json_build_object('data', null, 'rev', 0); end if;
  return json_build_object('data', r.data, 'rev', r.rev, 'device', r.device, 'updated_at', r.updated_at);
end $$;

create or replace function public.plan_put(p text, d jsonb, r int, dev text) returns int
language plpgsql security definer set search_path = '' as $$
declare n int; c text;
begin
  c := plan_private.check_pass(p);
  if c = 'wrong' then return -2; elsif c = 'locked' then return -3; end if;
  if d is null or pg_column_size(d) > 2000000 then raise exception 'bad data'; end if;
  if not exists(select 1 from plan_private.state where id = 1) then
    insert into plan_private.state(id, data, rev, device) values (1, d, 1, left(dev, 20));
    return 1;
  end if;
  update plan_private.state set data = d, rev = rev + 1, device = left(dev, 20), updated_at = now()
    where id = 1 and rev = r returning rev into n;
  return coalesce(n, -1);
end $$;

revoke all on function public.plan_status(), public.plan_set_pass(text), public.plan_get(text), public.plan_put(text, jsonb, int, text) from public;
grant execute on function public.plan_status(), public.plan_set_pass(text), public.plan_get(text), public.plan_put(text, jsonb, int, text) to anon, authenticated;
