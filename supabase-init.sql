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
  if p is null or p !~ '^[0-9]{6}$' then raise exception 'short'; end if;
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
-- v2: 기기 토큰 로그인. 숫자 6자리는 새 기기에서 처음 한 번만 쓰고, 이후엔 기기별 긴 토큰(해시로 저장)을 씀.
-- plan_get/plan_put의 첫 인자(p)는 이제 토큰.
create table if not exists plan_private.devices(token_hash text primary key, name text, created_at timestamptz not null default now(), last_seen timestamptz not null default now());
create table if not exists plan_private.history(id bigserial primary key, data jsonb not null, rev int, device text, at timestamptz not null default now());
alter table plan_private.devices enable row level security;
alter table plan_private.history enable row level security;

-- 6자리 확인: 15분에 5번 틀리면 15분 잠김 (토큰 쓰는 기기는 영향 없음)
create or replace function plan_private.check_pass(p text) returns text
language plpgsql security definer set search_path = '' as $$
declare h text;
begin
  if (select count(*) from plan_private.fails where at > now() - interval '15 minutes') >= 5 then return 'locked'; end if;
  select pass_hash into h from plan_private.cfg where id = 1;
  if h is null or p is null or extensions.crypt(p, h) <> h then
    insert into plan_private.fails default values;
    delete from plan_private.fails where at < now() - interval '1 day';
    return 'wrong';
  end if;
  delete from plan_private.fails where true;
  return 'ok';
end $$;
revoke all on function plan_private.check_pass(text) from public, anon, authenticated;

create or replace function plan_private.check_token(t text) returns boolean
language plpgsql security definer set search_path = '' as $$
declare n int;
begin
  if t is null or length(t) < 32 then return false; end if;
  update plan_private.devices set last_seen = now() where token_hash = encode(extensions.digest(t, 'sha256'), 'hex');
  get diagnostics n = row_count;
  return n > 0;
end $$;
revoke all on function plan_private.check_token(text) from public, anon, authenticated;

create or replace function public.plan_login(p text, dev text) returns json
language plpgsql security definer set search_path = '' as $$
declare c text; t text;
begin
  c := plan_private.check_pass(p);
  if c <> 'ok' then return json_build_object('err', c); end if;
  t := encode(extensions.gen_random_bytes(24), 'hex');
  insert into plan_private.devices(token_hash, name) values (encode(extensions.digest(t, 'sha256'), 'hex'), left(dev, 20));
  delete from plan_private.devices where token_hash not in (select token_hash from plan_private.devices order by last_seen desc limit 10);
  return json_build_object('token', t);
end $$;

create or replace function public.plan_get(p text) returns json
language plpgsql security definer set search_path = '' as $$
declare r plan_private.state;
begin
  if not plan_private.check_token(p) then return json_build_object('err', 'auth'); end if;
  select * into r from plan_private.state where id = 1;
  if not found then return json_build_object('data', null, 'rev', 0); end if;
  return json_build_object('data', r.data, 'rev', r.rev, 'device', r.device, 'updated_at', r.updated_at);
end $$;

-- 돌려주는 값: 새 rev, -1 충돌, -2 로그인 만료
create or replace function public.plan_put(p text, d jsonb, r int, dev text) returns int
language plpgsql security definer set search_path = '' as $$
declare n int; old plan_private.state;
begin
  if not plan_private.check_token(p) then return -2; end if;
  if d is null or pg_column_size(d) > 2000000 then raise exception 'bad data'; end if;
  select * into old from plan_private.state where id = 1;
  if not found then
    insert into plan_private.state(id, data, rev, device) values (1, d, 1, left(dev, 20));
    return 1;
  end if;
  update plan_private.state set data = d, rev = rev + 1, device = left(dev, 20), updated_at = now()
    where id = 1 and rev = r returning rev into n;
  if n is null then return -1; end if;
  insert into plan_private.history(data, rev, device, at) values (old.data, old.rev, old.device, old.updated_at);
  delete from plan_private.history where id not in (select id from plan_private.history order by id desc limit 30);
  return n;
end $$;

create or replace function public.plan_logout_all(p text) returns text
language plpgsql security definer set search_path = '' as $$
declare c text;
begin
  c := plan_private.check_pass(p);
  if c <> 'ok' then return c; end if;
  delete from plan_private.devices where true;
  return 'ok';
end $$;

create or replace function public.plan_change_pass(p text, n text) returns text
language plpgsql security definer set search_path = '' as $$
declare c text;
begin
  c := plan_private.check_pass(p);
  if c <> 'ok' then return c; end if;
  if n is null or n !~ '^[0-9]{6}$' then return 'short'; end if;
  update plan_private.cfg set pass_hash = extensions.crypt(n, extensions.gen_salt('bf', 10)) where id = 1;
  delete from plan_private.devices where true;
  return 'ok';
end $$;

revoke all on function public.plan_login(text, text), public.plan_logout_all(text), public.plan_change_pass(text, text) from public;
grant execute on function public.plan_login(text, text), public.plan_logout_all(text), public.plan_change_pass(text, text) to anon, authenticated;

-- v3 (2026-12-15): 3D 인테리어 페이지(interior/) 공유 저장
-- 3D 인테리어 페이지 공유 저장 (계획 페이지와 같은 기기 토큰 사용)
create table if not exists plan_private.interior(id int primary key default 1 check (id=1), data jsonb not null, rev int not null default 1, device text, updated_at timestamptz not null default now());

create or replace function public.interior_get(p text) returns json
language plpgsql security definer set search_path = '' as $$
declare r plan_private.interior;
begin
  if not plan_private.check_token(p) then return json_build_object('err', 'auth'); end if;
  select * into r from plan_private.interior where id = 1;
  if not found then return json_build_object('data', null, 'rev', 0); end if;
  return json_build_object('data', r.data, 'rev', r.rev, 'device', r.device, 'updated_at', r.updated_at);
end $$;

-- 돌려주는 값: 새 rev, -1 충돌, -2 로그인 만료
create or replace function public.interior_put(p text, d jsonb, r int, dev text) returns int
language plpgsql security definer set search_path = '' as $$
declare n int;
begin
  if not plan_private.check_token(p) then return -2; end if;
  if d is null or pg_column_size(d) > 1000000 then raise exception 'bad data'; end if;
  if not exists (select 1 from plan_private.interior where id = 1) then
    insert into plan_private.interior(id, data, rev, device) values (1, d, 1, left(dev, 20));
    return 1;
  end if;
  update plan_private.interior set data = d, rev = rev + 1, device = left(dev, 20), updated_at = now()
    where id = 1 and rev = r returning rev into n;
  if n is null then return -1; end if;
  return n;
end $$;
revoke all on function public.interior_get(text) from public;
revoke all on function public.interior_put(text, jsonb, int, text) from public;
grant execute on function public.interior_get(text) to anon, authenticated;
grant execute on function public.interior_put(text, jsonb, int, text) to anon, authenticated;

-- v4: 3D 인테리어 저장 이력. 덮어쓰기 전 값을 최근 30개까지 보관 (계획 페이지의 history와 같은 방식)
create table if not exists plan_private.interior_history(id bigserial primary key, data jsonb not null, rev int, device text, at timestamptz not null default now());
alter table plan_private.interior_history enable row level security;

-- 돌려주는 값: 새 rev, -1 충돌, -2 로그인 만료
create or replace function public.interior_put(p text, d jsonb, r int, dev text) returns int
language plpgsql security definer set search_path = '' as $$
declare n int; old plan_private.interior;
begin
  if not plan_private.check_token(p) then return -2; end if;
  if d is null or pg_column_size(d) > 1000000 then raise exception 'bad data'; end if;
  select * into old from plan_private.interior where id = 1 for update;
  if not found then
    insert into plan_private.interior(id, data, rev, device) values (1, d, 1, left(dev, 20));
    return 1;
  end if;
  update plan_private.interior set data = d, rev = rev + 1, device = left(dev, 20), updated_at = now()
    where id = 1 and rev = r returning rev into n;
  if n is null then return -1; end if;
  insert into plan_private.interior_history(data, rev, device, at) values (old.data, old.rev, old.device, old.updated_at);
  delete from plan_private.interior_history where id not in (select id from plan_private.interior_history order by id desc limit 30);
  return n;
end $$;

-- v5 (2026-12-22): 외부인이 로그인을 잠그지 못하게
-- 비밀번호를 12자 이상 긴 문구로 바꾸면, 6자리를 마구 틀려서 걸린 잠김의 영향을 받지 않음.
-- 6자리 숫자 입력은 지금처럼 15분에 5번 틀리면 15분 잠김 (바꾸기 전 6자리 보호용).
-- 테이블 구조는 그대로, 함수만 바꿈. (이 블록만 따로 실행하면 됨)
create or replace function plan_private.check_pass(p text) returns text
language plpgsql security definer set search_path = '' as $$
declare h text; pin boolean;
begin
  if p is null or octet_length(p) > 72 then return 'wrong'; end if; -- bcrypt는 72바이트까지만 봄
  pin := p ~ '^[0-9]{6}$';
  if pin and (select count(*) from plan_private.fails where at > now() - interval '15 minutes') >= 5 then return 'locked'; end if;
  select pass_hash into h from plan_private.cfg where id = 1;
  if h is null or extensions.crypt(p, h) <> h then
    if pin then
      insert into plan_private.fails default values;
      delete from plan_private.fails where at < now() - interval '1 day';
    end if;
    return 'wrong';
  end if;
  delete from plan_private.fails where true;
  return 'ok';
end $$;
revoke all on function plan_private.check_pass(text) from public, anon, authenticated;

-- 새 비밀번호 규칙: 12자 이상, 72바이트 이하, 숫자로만 된 것은 안 됨
create or replace function plan_private.good_pass(p text) returns boolean
language sql immutable set search_path = '' as $$
  select coalesce(length(p) >= 12 and octet_length(p) <= 72 and p !~ '^[0-9]*$', false);
$$;
revoke all on function plan_private.good_pass(text) from public, anon, authenticated;

create or replace function public.plan_set_pass(p text) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  if exists(select 1 from plan_private.cfg) then return false; end if;
  if not plan_private.good_pass(p) then raise exception 'short'; end if;
  insert into plan_private.cfg(id, pass_hash) values (1, extensions.crypt(p, extensions.gen_salt('bf', 10)));
  return true;
end $$;

create or replace function public.plan_change_pass(p text, n text) returns text
language plpgsql security definer set search_path = '' as $$
declare c text;
begin
  c := plan_private.check_pass(p);
  if c <> 'ok' then return c; end if;
  if not plan_private.good_pass(n) then return 'short'; end if;
  update plan_private.cfg set pass_hash = extensions.crypt(n, extensions.gen_salt('bf', 10)) where id = 1;
  delete from plan_private.devices where true;
  return 'ok';
end $$;

-- v6 (2026-12-22): 캘린더 구독 (supabase/functions/calendar)
create table if not exists plan_private.cal(id int primary key check (id = 1), token text not null);
alter table plan_private.cal enable row level security;
revoke all on plan_private.cal from public, anon, authenticated;

-- 로그인한 기기만 구독 키를 받습니다. reset이면 새 키를 만들고 예전 주소는 끊깁니다.
create or replace function public.plan_cal_token(p text, reset boolean default false) returns json
language plpgsql security definer set search_path = '' as $$
declare t text;
begin
  if not plan_private.check_token(p) then return json_build_object('err', 'auth'); end if;
  if reset then delete from plan_private.cal where id = 1; end if;
  insert into plan_private.cal(id, token) values (1, encode(extensions.gen_random_bytes(24), 'hex')) on conflict (id) do nothing;
  select token into t from plan_private.cal where id = 1;
  return json_build_object('token', t);
end $$;
revoke all on function public.plan_cal_token(text, boolean) from public;
grant execute on function public.plan_cal_token(text, boolean) to anon, authenticated;

-- 캘린더 함수(service_role)만 호출합니다.
create or replace function public.plan_cal_data(k text) returns jsonb
language sql security definer set search_path = '' as $$
  select s.data from plan_private.state s
  where s.id = 1 and exists (select 1 from plan_private.cal c where c.id = 1 and c.token = k);
$$;
revoke all on function public.plan_cal_data(text) from public, anon, authenticated;
grant execute on function public.plan_cal_data(text) to service_role;
