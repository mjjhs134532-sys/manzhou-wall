-- =====================================================================
-- 滿州國中協作牆 — Supabase 資料庫設定
-- 用法：Supabase 後台 → SQL Editor → New query → 貼上整份 → Run
-- 可以重複執行（更新版本時再跑一次即可，不會清掉資料）
-- =====================================================================

create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

/* ---------- 資料表 ---------- */
create table if not exists public.profiles(
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null default '',
  role text not null default 'pending' check (role in ('pending','teacher','admin')),
  disabled boolean not null default false,
  created_at timestamptz not null default now());
create table if not exists public.settings(k text primary key, v jsonb);
create table if not exists public.boards(
  id uuid primary key default gen_random_uuid(),
  owner uuid references public.profiles(id) on delete set null,
  data jsonb not null default '{}',
  created_at timestamptz not null default now());
create table if not exists public.posts(
  id uuid primary key default gen_random_uuid(),
  board uuid not null references public.boards(id) on delete cascade,
  data jsonb not null default '{}',
  status text not null default 'live',
  author_kind text not null,
  author_id uuid,
  author_key text,
  author_name text,
  created_at timestamptz not null default now());
create table if not exists public.comments(
  id uuid primary key default gen_random_uuid(),
  board uuid not null references public.boards(id) on delete cascade,
  post uuid not null references public.posts(id) on delete cascade,
  body text not null,
  anon boolean not null default false,
  author_kind text not null,
  author_id uuid,
  author_key text,
  author_name text,
  created_at timestamptz not null default now());
create table if not exists public.reactions(
  post uuid not null references public.posts(id) on delete cascade,
  voter text not null,
  kind text not null,
  value text not null,
  primary key(post, voter, kind));
create table if not exists public.hits(k text not null, at timestamptz not null default now());
create table if not exists public.board_access(board uuid not null references public.boards(id) on delete cascade, who text not null, at timestamptz not null default now(), primary key(board, who));
create index if not exists posts_board_idx on public.posts(board);
create index if not exists comments_board_idx on public.comments(board);
create index if not exists hits_idx on public.hits(k, at);

-- 所有資料表都不能直接讀寫，只能透過下面的函式（函式裡會檢查權限）
alter table public.profiles enable row level security;
alter table public.settings enable row level security;
alter table public.boards enable row level security;
alter table public.posts enable row level security;
alter table public.comments enable row level security;
alter table public.reactions enable row level security;
alter table public.hits enable row level security;
alter table public.board_access enable row level security;
revoke all on public.profiles, public.settings, public.boards, public.posts, public.comments, public.reactions, public.hits, public.board_access from anon, authenticated;

/* ---------- 小工具 ---------- */
create or replace function public._ms(t timestamptz) returns bigint language sql immutable as $$ select (extract(epoch from t) * 1000)::bigint $$;

create or replace function public._staff() returns public.profiles language sql stable security definer set search_path = public as $$
  select * from public.profiles where id = auth.uid() and role in ('teacher','admin') and not disabled $$;

create or replace function public.is_admin() returns boolean language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.profiles where id = auth.uid() and role = 'admin' and not disabled) $$;

create or replace function public._vkey(token text) returns text language sql immutable set search_path = public, extensions as $$
  select case when token ~ '^[a-f0-9]{32,64}$' then encode(extensions.digest(token, 'sha256'), 'hex') end $$;

create or replace function public._rate(key text, mx int, secs int) returns void language plpgsql security definer set search_path = public as $$
declare ip text; hdr text; n int;
begin
  hdr := nullif(current_setting('request.headers', true), '');
  if hdr is not null then ip := coalesce(hdr::json->>'cf-connecting-ip', split_part(coalesce(hdr::json->>'x-forwarded-for', ''), ',', 1), ''); else ip := ''; end if;
  if random() < 0.05 then delete from public.hits where at < now() - interval '1 hour'; end if;
  select count(*) into n from public.hits where k = key || '|' || ip and at > now() - make_interval(secs => secs);
  if n >= mx then raise exception '操作太頻繁，請稍後再試'; end if;
  insert into public.hits(k) values (key || '|' || ip);
end $$;

create or replace function public._bad(t text, f boolean) returns text language plpgsql immutable as $$
declare w text;
begin
  if not f or t is null then return t; end if;
  foreach w in array array['幹你','幹拎','幹林','靠北','靠杯','他媽的','媽的','王八蛋','白痴','白癡','智障','去死','fuck','shit','bitch','asshole','bastard','damn'] loop
    t := regexp_replace(t, w, repeat('＊', char_length(w)), 'gi');
  end loop;
  return t;
end $$;

create or replace function public._bool(v jsonb, d boolean) returns boolean language sql immutable as $$
  select case when jsonb_typeof(v) = 'boolean' then (v #>> '{}')::boolean else d end $$;

create or replace function public._num(v jsonb, lo float8, hi float8) returns jsonb language sql immutable as $$
  select case when jsonb_typeof(v) = 'number' then to_jsonb(greatest(lo, least(hi, (v #>> '{}')::float8))) else null end $$;

create or replace function public._frozen(d jsonb) returns boolean language sql stable as $$
  select public._bool(d->'frozen', false) or (jsonb_typeof(d->'freezeAt') = 'number' and now() >= to_timestamp((d->>'freezeAt')::float8 / 1000)) $$;

create or replace function public._ismod(b public.boards, me public.profiles) returns boolean language sql stable as $$
  select me.id is not null and (me.role = 'admin' or b.owner = me.id or coalesce(b.data->'editors', '[]'::jsonb) ? me.id::text) $$;

create or replace function public._can_view(b public.boards, me public.profiles, vk text) returns boolean language sql stable security definer set search_path = public as $$
  select jsonb_typeof(b.data->'pw') is distinct from 'string' or coalesce(public._ismod(b, me), false)
      or exists(select 1 from public.board_access a where a.board = b.id and a.who in (coalesce('u:' || me.id::text, '-'), coalesce('v:' || vk, '-'))) $$;

create or replace function public._pub(b public.boards) returns jsonb language sql stable as $$
  select (b.data - 'pw') || jsonb_build_object('hasPassword', jsonb_typeof(b.data->'pw') = 'string', 'frozenNow', public._frozen(b.data)) $$;

create or replace function public._settings() returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'siteName', coalesce((select v->>'v' from public.settings where k = 'siteName'), '滿州國中協作牆'),
    'allowSignup', coalesce((select (v->>'v')::boolean from public.settings where k = 'allowSignup'), true)) $$;

create or replace function public._clean_board(src jsonb, old jsonb) returns jsonb language plpgsql immutable set search_path = public as $$
declare b jsonb := coalesce(old, '{}'); k text; secs jsonb;
begin
  if src ? 'title' then b := b || jsonb_build_object('title', coalesce(nullif(left(btrim(coalesce(src->>'title', '')), 80), ''), '未命名的牆')); end if;
  if src ? 'desc' then b := b || jsonb_build_object('desc', left(btrim(coalesce(src->>'desc', '')), 400)); end if;
  if src ? 'prompt' then b := b || jsonb_build_object('prompt', left(btrim(coalesce(src->>'prompt', '')), 120)); end if;
  if src ? 'layout' then b := b || jsonb_build_object('layout', case when src->>'layout' in ('wall','grid','stream','columns','canvas','timeline','map') then src->>'layout' else 'wall' end); end if;
  if src ? 'bg' then b := b || jsonb_build_object('bg', case when src->>'bg' in ('cork','sky','sunset','plum','mint','paper','slate','blush','chalk','lemon','ocean','mountain','starry','aurora','bokeh','meadow','dawn','confetti','water','lowpoly','blueprint','terrazzo','manzhou') then src->>'bg' else 'cork' end); end if;
  if src ? 'bgImg' then b := b || jsonb_build_object('bgImg', case when src->>'bgImg' ~ '^[a-f0-9]{24}\.(jpg|png|webp)$' then src->>'bgImg' end); end if;
  if src ? 'font' then b := b || jsonb_build_object('font', case when src->>'font' in ('sans','serif','kai') then src->>'font' else 'sans' end); end if;
  if src ? 'size' then b := b || jsonb_build_object('size', case when src->>'size' in ('s','m','l') then src->>'size' else 'm' end); end if;
  if src ? 'sort' then b := b || jsonb_build_object('sort', case when src->>'sort' in ('new','old','top') then src->>'sort' else 'new' end); end if;
  if src ? 'react' then b := b || jsonb_build_object('react', case when src->>'react' in ('like','vote','star','grade','none') then src->>'react' else 'like' end); end if;
  if src ? 'gradeMax' then b := b || jsonb_build_object('gradeMax', coalesce(round((public._num(src->'gradeMax', 1, 1000) #>> '{}')::numeric), 100)); end if;
  if src ? 'freezeAt' then b := b || jsonb_build_object('freezeAt', public._num(src->'freezeAt', 0, 1e14)); end if;
  if jsonb_typeof(src->'editors') = 'array' then
    b := b || jsonb_build_object('editors', coalesce((select jsonb_agg(distinct e) from jsonb_array_elements_text(src->'editors') e
      where e ~ '^[0-9a-f-]{36}$' and exists(select 1 from public.profiles p where p.id::text = e and p.role in ('teacher','admin'))), '[]'));
  end if;
  foreach k in array array['grouped','comments','attrib','moderate','anon','filter','frozen','listed','guests','dropbox','reqTitle','reqBody','reqAtt'] loop
    if src ? k then b := b || jsonb_build_object(k, public._bool(src->k, false)); end if;
  end loop;
  if jsonb_typeof(src->'sections') = 'array' then
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', case when s->>'id' ~ '^[A-Za-z0-9]{1,24}$' then s->>'id' else 's' || substr(md5(random()::text), 1, 8) end,
      'name', coalesce(nullif(left(btrim(coalesce(s->>'name', '')), 40), ''), '未命名'))), '[]')
      into secs from (select s from jsonb_array_elements(src->'sections') s where jsonb_typeof(s) = 'object' limit 30) q;
    b := b || jsonb_build_object('sections', secs);
  end if;
  if jsonb_typeof(b->'sections') is distinct from 'array' or jsonb_array_length(b->'sections') = 0 then
    b := b || '{"sections":[{"id":"s1","name":"想法"},{"id":"s2","name":"進行中"},{"id":"s3","name":"完成"}]}';
  end if;
  return b;
end $$;

create or replace function public._clean_post(src jsonb, old jsonb, bd jsonb, mod boolean) returns jsonb language plpgsql volatile set search_path = public as $$
declare p jsonb := coalesce(old, '{}'); f boolean := public._bool(bd->'filter', false); t text; opts jsonb; a jsonb; k text;
begin
  if src ? 'title' then p := p || jsonb_build_object('title', public._bad(left(btrim(coalesce(src->>'title', '')), 120), f)); end if;
  if src ? 'body' then p := p || jsonb_build_object('body', public._bad(left(btrim(coalesce(src->>'body', '')), 4000), f)); end if;
  if src ? 'place' then p := p || jsonb_build_object('place', public._bad(left(btrim(coalesce(src->>'place', '')), 80), f)); end if;
  if src ? 'when' then p := p || jsonb_build_object('when', public._bad(left(btrim(coalesce(src->>'when', '')), 40), f)); end if;
  if src ? 'link' then
    t := left(btrim(coalesce(src->>'link', '')), 500);
    if t <> '' and t !~* '^https?://' then t := 'https://' || t; end if;
    if t <> '' and t !~* '^https?://[^\s<>"'']+$' then t := ''; end if;
    p := p || jsonb_build_object('link', t);
  end if;
  if src ? 'color' then p := p || jsonb_build_object('color', case when src->>'color' in ('white','butter','peach','pink','sky','mint','lilac','ink') then src->>'color' else 'white' end); end if;
  if src ? 'att' then
    a := src->'att';
    if jsonb_typeof(a) = 'object' and a->>'k' in ('image','video','audio','file') and a->>'path' ~ '^[a-f0-9]{24}\.(jpg|png|gif|webp|mp4|webm|mov|pdf|weba|m4a|mp3|ogg|wav|docx|doc|xlsx|xlsm|xls|pptx|ppt)$' then
      p := p || jsonb_build_object('att', jsonb_build_object('k', a->>'k', 'path', a->>'path', 'name', left(coalesce(a->>'name', ''), 120)));
    else p := p || '{"att":null}'; end if;
  end if;
  if src ? 'lat' then p := p || jsonb_build_object('lat', public._num(src->'lat', -60, 85)); end if;
  if src ? 'lng' then p := p || jsonb_build_object('lng', public._num(src->'lng', -180, 180)); end if;
  if src ? 'order' then p := p || jsonb_build_object('order', public._num(src->'order', -1e15, 1e15)); end if;
  if src ? 'x' then p := p || jsonb_build_object('x', to_jsonb(round(coalesce((public._num(src->'x', 0, 2400) #>> '{}')::numeric, 40)))); end if;
  if src ? 'y' then p := p || jsonb_build_object('y', to_jsonb(round(coalesce((public._num(src->'y', 0, 1600) #>> '{}')::numeric, 40)))); end if;
  if src ? 'section' then p := p || jsonb_build_object('section', case when src->>'section' ~ '^[A-Za-z0-9]{1,24}$' then src->>'section' end); end if;
  if src ? 'links' then p := p || jsonb_build_object('links', coalesce((select jsonb_agg(distinct l) from (select l from jsonb_array_elements_text(case when jsonb_typeof(src->'links') = 'array' then src->'links' else '[]'::jsonb end) l where l ~ '^[0-9a-f-]{36}$' limit 12) q), '[]')); end if;
  if src ? 'anon' then p := p || jsonb_build_object('anon', public._bool(src->'anon', false) and public._bool(bd->'anon', true)); end if;
  if src ? 'poll' then
    if jsonb_typeof(src->'poll') = 'object' and jsonb_typeof(src->'poll'->'opts') = 'array' then
      select jsonb_agg(jsonb_build_object(
        'id', case when o->>'id' ~ '^[A-Za-z0-9]{1,16}$' then o->>'id' else 'o' || substr(md5(random()::text), 1, 6) end,
        't', public._bad(left(btrim(o->>'t'), 80), f)))
        into opts from (select o from jsonb_array_elements(src->'poll'->'opts') o where jsonb_typeof(o) = 'object' and btrim(coalesce(o->>'t', '')) <> '' limit 8) q;
      if jsonb_array_length(coalesce(opts, '[]')) >= 2 then
        p := p || jsonb_build_object('poll', jsonb_build_object('q', public._bad(left(btrim(coalesce(src->'poll'->>'q', '')), 120), f), 'opts', opts));
      else p := p || '{"poll":null}'; end if;
    else p := p || '{"poll":null}'; end if;
  end if;
  if mod and src ? 'pinned' then p := p || jsonb_build_object('pinned', public._bool(src->'pinned', false)); end if;
  if mod and src ? 'grade' then p := p || jsonb_build_object('grade', public._num(src->'grade', 0, coalesce((bd->>'gradeMax')::float8, 100))); end if;
  return p;
end $$;

/* ---------- 帳號 ---------- */
create or replace function public._on_new_user() returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles(id, name, role)
  values (new.id,
          left(coalesce(nullif(btrim(new.raw_user_meta_data->>'name'), ''), split_part(coalesce(new.email, ''), '@', 1), '使用者'), 40),
          case when exists(select 1 from public.profiles where role = 'admin' and not disabled) then 'pending' else 'admin' end)
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists wall_on_auth_user_created on auth.users;
create trigger wall_on_auth_user_created after insert on auth.users for each row execute function public._on_new_user();

create or replace function public.get_me() returns jsonb language plpgsql security definer set search_path = public as $$
declare p public.profiles; e text;
begin
  if auth.uid() is not null then
    select * into p from public.profiles where id = auth.uid();
    select email into e from auth.users where id = auth.uid();
  end if;
  return jsonb_build_object(
    'user', case when p.id is null then null else jsonb_build_object('id', p.id, 'name', p.name, 'role', case when p.disabled then 'disabled' else p.role end, 'email', e) end,
    'settings', public._settings(),
    'needsSetup', not exists(select 1 from public.profiles where role = 'admin' and not disabled));
end $$;

create or replace function public.update_my_name(p_name text) returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception '請先登入'; end if;
  if btrim(coalesce(p_name, '')) = '' then raise exception '請輸入名字'; end if;
  update public.profiles set name = left(btrim(p_name), 40) where id = auth.uid();
end $$;

/* ---------- 牆面 ---------- */
create or replace function public.list_boards() returns jsonb language plpgsql stable security definer set search_path = public as $$
declare me public.profiles; adm boolean;
begin
  me := public._staff(); adm := coalesce(me.role = 'admin', false);
  return coalesce((select jsonb_agg(jsonb_build_object(
      'id', b.id, 'title', b.data->>'title', 'layout', b.data->>'layout', 'bg', b.data->>'bg', 'bgImg', b.data->'bgImg',
      'moderate', public._bool(b.data->'moderate', false), 'frozen', public._frozen(b.data), 'listed', public._bool(b.data->'listed', true),
      'createdAt', public._ms(b.created_at), 'ownerName', (select name from public.profiles where id = b.owner),
      'mine', coalesce(b.owner = me.id, false), 'hasPassword', jsonb_typeof(b.data->'pw') = 'string', 'dropbox', public._bool(b.data->'dropbox', false),
      'posts', (select count(*) from public.posts where board = b.id and status = 'live'),
      'pending', case when coalesce(public._ismod(b, me), false) then (select count(*) from public.posts where board = b.id and status = 'pending') else 0 end)
      order by b.created_at desc)
    from public.boards b
    where public._bool(b.data->'listed', true) or coalesce(public._ismod(b, me), false)), '[]');
end $$;

create or replace function public.get_board(p_id uuid, p_token text) returns jsonb language plpgsql stable security definer set search_path = public as $$
declare b public.boards; me public.profiles; is_mod boolean; vk text; v_voter text; v_posts jsonb; v_com jsonb;
begin
  select * into b from public.boards where id = p_id;
  if b.id is null then raise exception '找不到這面牆'; end if;
  me := public._staff();
  is_mod := coalesce(public._ismod(b, me), false);
  vk := public._vkey(p_token);
  v_voter := case when me.id is not null then 'u:' || me.id when vk is not null then 'v:' || vk end;
  if not public._can_view(b, me, vk) then
    return jsonb_build_object('locked', true, 'board', jsonb_build_object('id', b.id, 'title', b.data->>'title', 'bg', b.data->>'bg', 'bgImg', b.data->'bgImg', 'layout', b.data->>'layout', 'font', b.data->>'font'),
      'posts', '[]'::jsonb, 'comments', '[]'::jsonb, 'perms', jsonb_build_object('mod', false, 'canPost', false, 'canInteract', false, 'loggedIn', me.id is not null));
  end if;

  with vis as (
    select p.*, ((p.author_kind = 'user' and me.id is not null and p.author_id = me.id) or (vk is not null and p.author_key = vk)) as mine
    from public.posts p where p.board = b.id)
  select coalesce(jsonb_agg(v.data || jsonb_build_object(
      'id', v.id, 'status', v.status, 'createdAt', public._ms(v.created_at), 'mine', v.mine,
      'who', case when public._bool(v.data->'anon', false) then null
                  else coalesce(case when v.author_kind = 'user' then (select name from public.profiles where id = v.author_id) end, v.author_name, '訪客') end,
      'likes', jsonb_build_object('n', r.likes, 'me', r.mylike),
      'votes', jsonb_build_object('up', r.up, 'down', r.down, 'me', r.myvote),
      'stars', jsonb_build_object('n', r.sn, 'avg', r.savg, 'me', r.mystar),
      'poll', case when jsonb_typeof(v.data->'poll') = 'object' then (v.data->'poll') || jsonb_build_object('counts', r.pc, 'total', r.pt, 'me', r.mypoll) end)
      order by v.created_at), '[]')
    into v_posts
  from vis v
  cross join lateral (
    select count(*) filter (where x.kind = 'like') as likes,
           coalesce(bool_or(x.kind = 'like' and x.voter = v_voter), false) as mylike,
           count(*) filter (where x.kind = 'vote' and x.value = '1') as up,
           count(*) filter (where x.kind = 'vote' and x.value = '-1') as down,
           coalesce(max(case when x.kind = 'vote' and x.voter = v_voter then x.value end), '0')::int as myvote,
           count(*) filter (where x.kind = 'star') as sn,
           coalesce(avg(case when x.kind = 'star' then x.value::numeric end), 0) as savg,
           coalesce(max(case when x.kind = 'star' and x.voter = v_voter then x.value end), '0')::int as mystar,
           count(*) filter (where x.kind = 'poll') as pt,
           max(case when x.kind = 'poll' and x.voter = v_voter then x.value end) as mypoll,
           coalesce((select jsonb_object_agg(q.value, q.c) from (select value, count(*) c from public.reactions where post = v.id and kind = 'poll' group by value) q), '{}') as pc
    from public.reactions x where x.post = v.id) r
  where (v.status = 'live' or is_mod or v.mine) and (is_mod or v.mine or not public._bool(b.data->'dropbox', false));

  if public._bool(b.data->'comments', true) then
    select coalesce(jsonb_agg(jsonb_build_object(
        'id', c.id, 'post', c.post, 'text', c.body, 'at', public._ms(c.created_at),
        'who', case when c.anon then null else coalesce(case when c.author_kind = 'user' then (select name from public.profiles where id = c.author_id) end, c.author_name, '訪客') end,
        'mine', ((c.author_kind = 'user' and me.id is not null and c.author_id = me.id) or (vk is not null and c.author_key = vk)))
        order by c.created_at), '[]')
      into v_com
    from public.comments c join public.posts p on p.id = c.post
    where c.board = b.id and p.status = 'live'
      and (is_mod or not public._bool(b.data->'dropbox', false) or (p.author_kind = 'user' and me.id is not null and p.author_id = me.id) or (vk is not null and p.author_key = vk));
  else v_com := '[]'; end if;

  return jsonb_build_object(
    'board', public._pub(b) || jsonb_build_object('id', b.id, 'createdAt', public._ms(b.created_at), 'ownerName', (select name from public.profiles where id = b.owner)),
    'posts', v_posts, 'comments', v_com,
    'perms', jsonb_build_object('mod', is_mod,
      'canPost', not public._frozen(b.data) and (me.id is not null or public._bool(b.data->'guests', true)),
      'canInteract', not public._frozen(b.data), 'loggedIn', me.id is not null));
end $$;

create or replace function public.create_board(p jsonb) returns uuid language plpgsql security definer set search_path = public as $$
declare me public.profiles; nid uuid;
begin
  me := public._staff(); if me.id is null then raise exception '請先用老師帳號登入'; end if;
  perform public._rate('board:' || me.id, 30, 60);
  insert into public.boards(owner, data)
  values (me.id, public._clean_board('{"listed":true,"guests":true,"comments":true,"attrib":true,"anon":true}'::jsonb || coalesce(p, '{}'), '{}'))
  returning id into nid;
  return nid;
end $$;

create or replace function public.update_board(p_id uuid, p jsonb) returns void language plpgsql security definer set search_path = public as $$
declare b public.boards; me public.profiles;
begin
  select * into b from public.boards where id = p_id; if b.id is null then raise exception '找不到這面牆'; end if;
  me := public._staff();
  if not coalesce(public._ismod(b, me), false) then raise exception '只有牆面擁有者、共同管理者或管理員可以修改設定'; end if;
  update public.boards set data = public._clean_board(coalesce(p, '{}'), b.data) where id = b.id;
end $$;

create or replace function public.delete_board(p_id uuid) returns void language plpgsql security definer set search_path = public as $$
declare b public.boards; me public.profiles;
begin
  select * into b from public.boards where id = p_id; if b.id is null then return; end if;
  me := public._staff();
  if me.id is null or not (me.role = 'admin' or b.owner = me.id) then raise exception '只有牆面擁有者或管理員可以刪除'; end if;
  delete from public.boards where id = b.id;
end $$;

create or replace function public.duplicate_board(p_id uuid) returns uuid language plpgsql security definer set search_path = public as $$
declare b public.boards; me public.profiles; nid uuid;
begin
  me := public._staff(); if me.id is null then raise exception '請先用老師帳號登入'; end if;
  select * into b from public.boards where id = p_id; if b.id is null then raise exception '找不到這面牆'; end if;
  insert into public.boards(owner, data) values (me.id, (b.data - 'pw' - 'editors' - 'freezeAt') || jsonb_build_object('title', coalesce(b.data->>'title', '未命名的牆') || '（副本）', 'frozen', false)) returning id into nid;
  insert into public.posts(board, data, status, author_kind, author_id, author_key, author_name, created_at)
    select nid, data - 'grade', 'live', author_kind, author_id, author_key, author_name, created_at from public.posts where board = b.id and status = 'live';
  return nid;
end $$;

/* ---------- 貼文 ---------- */
create or replace function public.create_post(p_board uuid, p jsonb, p_token text, p_nick text) returns jsonb language plpgsql security definer set search_path = public as $$
declare b public.boards; me public.profiles; is_mod boolean; vk text; d jsonb; st text; nid uuid; nm text;
begin
  select * into b from public.boards where id = p_board; if b.id is null then raise exception '找不到這面牆'; end if;
  if public._frozen(b.data) then raise exception '這面牆已凍結'; end if;
  me := public._staff(); vk := public._vkey(p_token);
  if me.id is null and not public._bool(b.data->'guests', true) then raise exception '這面牆只開放登入的帳號發文'; end if;
  if me.id is null and vk is null then raise exception '無法辨識你的瀏覽器，請重新整理頁面'; end if;
  if not public._can_view(b, me, vk) then raise exception '這面牆需要密碼'; end if;
  perform public._rate('post:' || coalesce(me.id::text, vk), 20, 60);
  is_mod := coalesce(public._ismod(b, me), false);
  d := public._clean_post(coalesce(p, '{}'), '{}', b.data, is_mod);
  if coalesce(d->>'title', '') = '' and coalesce(d->>'body', '') = '' and coalesce(d->>'link', '') = ''
     and jsonb_typeof(d->'att') is distinct from 'object' and jsonb_typeof(d->'poll') is distinct from 'object' then
    raise exception '請至少輸入一些內容'; end if;
  if public._bool(b.data->'reqTitle', false) and coalesce(d->>'title', '') = '' then raise exception '這面牆的貼文一定要有標題'; end if;
  if public._bool(b.data->'reqBody', false) and coalesce(d->>'body', '') = '' then raise exception '這面牆的貼文一定要有內容'; end if;
  if public._bool(b.data->'reqAtt', false) and jsonb_typeof(d->'att') is distinct from 'object' then raise exception '這面牆的貼文一定要附上照片、影片、錄音或檔案'; end if;
  if b.data->>'layout' = 'map' and (jsonb_typeof(d->'lat') is distinct from 'number' or jsonb_typeof(d->'lng') is distinct from 'number') then
    raise exception '請先在地圖上選位置'; end if;
  if b.data->>'layout' = 'timeline' and jsonb_typeof(d->'order') is distinct from 'number' then d := d || jsonb_build_object('order', public._ms(now())); end if;
  st := case when public._bool(b.data->'moderate', false) and not is_mod then 'pending' else 'live' end;
  nm := case when me.id is not null then me.name else coalesce(nullif(public._bad(left(btrim(coalesce(p_nick, '')), 30), public._bool(b.data->'filter', false)), ''), '訪客') end;
  insert into public.posts(board, data, status, author_kind, author_id, author_key, author_name)
  values (b.id, d, st, case when me.id is not null then 'user' else 'visitor' end, me.id, case when me.id is null then vk end, nm)
  returning id into nid;
  return jsonb_build_object('id', nid, 'status', st);
end $$;

create or replace function public._can_edit(r public.posts, b public.boards, me public.profiles, vk text) returns boolean language sql stable as $$
  select coalesce(public._ismod(b, me), false)
      or (r.author_kind = 'user' and me.id is not null and r.author_id = me.id)
      or (vk is not null and r.author_key = vk) $$;

create or replace function public.update_post(p_id uuid, p jsonb, p_token text) returns void language plpgsql security definer set search_path = public as $$
declare r public.posts; b public.boards; t public.boards; me public.profiles; vk text; is_mod boolean; d jsonb;
begin
  select * into r from public.posts where id = p_id; if r.id is null then raise exception '找不到這則貼文'; end if;
  select * into b from public.boards where id = r.board;
  me := public._staff(); vk := public._vkey(p_token);
  is_mod := coalesce(public._ismod(b, me), false);
  if not coalesce(public._can_edit(r, b, me, vk), false) then raise exception '只能修改自己的貼文'; end if;
  if public._frozen(b.data) then raise exception '這面牆已凍結'; end if;
  perform public._rate('edit:' || coalesce(me.id::text, vk), 120, 60);
  d := public._clean_post(coalesce(p, '{}') - 'moveTo', r.data, b.data, is_mod);
  if p ? 'moveTo' and coalesce(p->>'moveTo', '') <> '' then
    select * into t from public.boards where id::text = p->>'moveTo';
    if t.id is null or not is_mod or not coalesce(public._ismod(t, me), false) then raise exception '無法移到那面牆'; end if;
    delete from public.comments where post = r.id;
    update public.posts set board = t.id, data = d - 'section' where id = r.id;
    return;
  end if;
  update public.posts set data = d where id = r.id;
  if p ? 'poll' then
    delete from public.reactions where post = r.id and kind = 'poll'
      and value not in (select o->>'id' from jsonb_array_elements(case when jsonb_typeof(d->'poll'->'opts') = 'array' then d->'poll'->'opts' else '[]'::jsonb end) o);
  end if;
end $$;

create or replace function public.delete_post(p_id uuid, p_token text) returns void language plpgsql security definer set search_path = public as $$
declare r public.posts; b public.boards;
begin
  select * into r from public.posts where id = p_id; if r.id is null then return; end if;
  select * into b from public.boards where id = r.board;
  if not coalesce(public._can_edit(r, b, public._staff(), public._vkey(p_token)), false) then raise exception '只能刪除自己的貼文'; end if;
  delete from public.posts where id = r.id;
end $$;

create or replace function public.approve_post(p_id uuid) returns void language plpgsql security definer set search_path = public as $$
declare r public.posts; b public.boards; me public.profiles;
begin
  select * into r from public.posts where id = p_id; if r.id is null then raise exception '找不到這則貼文'; end if;
  select * into b from public.boards where id = r.board; me := public._staff();
  if not coalesce(public._ismod(b, me), false) then raise exception '沒有審核權限'; end if;
  update public.posts set status = 'live' where id = r.id;
end $$;

create or replace function public.react(p_id uuid, p_kind text, p_value text, p_token text) returns void language plpgsql security definer set search_path = public as $$
declare r public.posts; b public.boards; me public.profiles; vk text; v_voter text; v text := coalesce(p_value, ''); cur text;
begin
  select * into r from public.posts where id = p_id; if r.id is null or r.status <> 'live' then raise exception '找不到這則貼文'; end if;
  select * into b from public.boards where id = r.board;
  if public._frozen(b.data) then raise exception '這面牆已凍結'; end if;
  me := public._staff(); vk := public._vkey(p_token);
  v_voter := case when me.id is not null then 'u:' || me.id when vk is not null then 'v:' || vk end;
  if v_voter is null then raise exception '無法辨識你的瀏覽器，請重新整理頁面'; end if;
  if not public._can_view(b, me, vk) then raise exception '這面牆需要密碼'; end if;
  perform public._rate('react:' || v_voter, 120, 60);
  if p_kind = 'poll' then
    if not exists(select 1 from jsonb_array_elements(case when jsonb_typeof(r.data->'poll'->'opts') = 'array' then r.data->'poll'->'opts' else '[]'::jsonb end) o where o->>'id' = v) then
      raise exception '沒有這個選項'; end if;
  elsif p_kind is distinct from coalesce(b.data->>'react', 'like') or p_kind not in ('like','vote','star') then
    raise exception '這面牆沒有開放這種互動';
  end if;
  if p_kind = 'like' then v := '1'; end if;
  if p_kind = 'vote' and v not in ('1','-1') then raise exception '無效的投票'; end if;
  if p_kind = 'star' and v not in ('1','2','3','4','5') then raise exception '無效的評分'; end if;
  select value into cur from public.reactions where post = r.id and voter = v_voter and kind = p_kind;
  if cur = v then delete from public.reactions where post = r.id and voter = v_voter and kind = p_kind;
  else insert into public.reactions values (r.id, v_voter, p_kind, v) on conflict (post, voter, kind) do update set value = excluded.value; end if;
end $$;

/* ---------- 留言 ---------- */
create or replace function public.add_comment(p_post uuid, p_text text, p_anon boolean, p_token text, p_nick text) returns void language plpgsql security definer set search_path = public as $$
declare r public.posts; b public.boards; me public.profiles; vk text; t text; f boolean;
begin
  select * into r from public.posts where id = p_post; if r.id is null or r.status <> 'live' then raise exception '找不到這則貼文'; end if;
  select * into b from public.boards where id = r.board;
  if public._frozen(b.data) or not public._bool(b.data->'comments', true) then raise exception '這面牆目前不開放留言'; end if;
  me := public._staff(); vk := public._vkey(p_token);
  if me.id is null and not public._bool(b.data->'guests', true) then raise exception '這面牆只開放登入的帳號留言'; end if;
  if me.id is null and vk is null then raise exception '無法辨識你的瀏覽器，請重新整理頁面'; end if;
  if not public._can_view(b, me, vk) then raise exception '這面牆需要密碼'; end if;
  perform public._rate('comment:' || coalesce(me.id::text, vk), 30, 60);
  f := public._bool(b.data->'filter', false);
  t := public._bad(left(btrim(coalesce(p_text, '')), 500), f);
  if t = '' then raise exception '請輸入留言'; end if;
  insert into public.comments(board, post, body, anon, author_kind, author_id, author_key, author_name)
  values (b.id, r.id, t, coalesce(p_anon, false) and public._bool(b.data->'anon', true),
          case when me.id is not null then 'user' else 'visitor' end, me.id, case when me.id is null then vk end,
          case when me.id is not null then me.name else coalesce(nullif(public._bad(left(btrim(coalesce(p_nick, '')), 30), f), ''), '訪客') end);
end $$;

create or replace function public.delete_comment(p_id uuid, p_token text) returns void language plpgsql security definer set search_path = public as $$
declare c public.comments; b public.boards; me public.profiles; vk text;
begin
  select * into c from public.comments where id = p_id; if c.id is null then return; end if;
  select * into b from public.boards where id = c.board; me := public._staff(); vk := public._vkey(p_token);
  if not (coalesce(public._ismod(b, me), false) or (c.author_kind = 'user' and me.id is not null and c.author_id = me.id) or (vk is not null and c.author_key = vk)) then
    raise exception '只能刪除自己的留言'; end if;
  delete from public.comments where id = c.id;
end $$;

/* ---------- 密碼保護、共同管理 ---------- */
create or replace function public.set_board_password(p_id uuid, p_pass text) returns void language plpgsql security definer set search_path = public, extensions as $$
declare b public.boards; me public.profiles;
begin
  select * into b from public.boards where id = p_id; if b.id is null then raise exception '找不到這面牆'; end if;
  me := public._staff();
  if not coalesce(public._ismod(b, me), false) then raise exception '只有牆面擁有者、共同管理者或管理員可以設定密碼'; end if;
  if coalesce(p_pass, '') = '' then update public.boards set data = data - 'pw' where id = b.id;
  else
    if char_length(p_pass) < 4 or char_length(p_pass) > 64 then raise exception '密碼要 4 到 64 個字'; end if;
    update public.boards set data = data || jsonb_build_object('pw', extensions.crypt(p_pass, extensions.gen_salt('bf'))) where id = b.id;
    delete from public.board_access where board = b.id;
  end if;
end $$;

create or replace function public.unlock_board(p_id uuid, p_pass text, p_token text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
declare b public.boards; me public.profiles; vk text; who text;
begin
  select * into b from public.boards where id = p_id; if b.id is null then raise exception '找不到這面牆'; end if;
  me := public._staff(); vk := public._vkey(p_token);
  who := case when me.id is not null then 'u:' || me.id when vk is not null then 'v:' || vk end;
  if who is null then raise exception '無法辨識你的瀏覽器，請重新整理頁面'; end if;
  perform public._rate('unlock:' || who, 10, 60);
  if jsonb_typeof(b.data->'pw') is distinct from 'string' then return true; end if;
  if extensions.crypt(coalesce(p_pass, ''), b.data->>'pw') <> b.data->>'pw' then raise exception '密碼不正確'; end if;
  insert into public.board_access(board, who) values (b.id, who) on conflict do nothing;
  return true;
end $$;

create or replace function public.list_teachers() returns jsonb language plpgsql stable security definer set search_path = public as $$
declare me public.profiles;
begin
  me := public._staff(); if me.id is null then raise exception '請先用老師帳號登入'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name) order by name) from public.profiles where role in ('teacher','admin') and not disabled), '[]');
end $$;

/* ---------- 後台（只有管理員） ---------- */
create or replace function public.admin_overview() returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception '只有管理員可以使用'; end if;
  return jsonb_build_object(
    'users', (select count(*) from public.profiles),
    'waiting', (select count(*) from public.profiles where role = 'pending' and not disabled),
    'boards', (select count(*) from public.boards),
    'posts', (select count(*) from public.posts where status = 'live'),
    'pending', (select count(*) from public.posts where status = 'pending'),
    'comments', (select count(*) from public.comments),
    'files', (select count(*) from storage.objects where bucket_id = 'uploads'),
    'bytes', (select coalesce(sum((metadata->>'size')::bigint), 0) from storage.objects where bucket_id = 'uploads'),
    'settings', public._settings());
end $$;

create or replace function public.admin_users() returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception '只有管理員可以使用'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'email', u.email, 'role', p.role, 'disabled', p.disabled,
      'created', public._ms(p.created_at), 'boards', (select count(*) from public.boards where owner = p.id)) order by p.created_at)
    from public.profiles p left join auth.users u on u.id = p.id), '[]');
end $$;

create or replace function public.admin_set_user(p_id uuid, p_role text, p_disabled boolean) returns void language plpgsql security definer set search_path = public as $$
declare u public.profiles; nr text; nd boolean;
begin
  if not public.is_admin() then raise exception '只有管理員可以使用'; end if;
  select * into u from public.profiles where id = p_id; if u.id is null then raise exception '找不到這個帳號'; end if;
  nr := coalesce(p_role, u.role); nd := coalesce(p_disabled, u.disabled);
  if nr not in ('pending','teacher','admin') then raise exception '無效的身分'; end if;
  if u.role = 'admin' and not u.disabled and (nr <> 'admin' or nd)
     and (select count(*) from public.profiles where role = 'admin' and not disabled) <= 1 then
    raise exception '至少要保留一個管理員'; end if;
  update public.profiles set role = nr, disabled = nd where id = u.id;
end $$;

create or replace function public.admin_pending() returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception '只有管理員可以使用'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'board', p.board, 'boardTitle', b.data->>'title', 'title', p.data->>'title', 'body', p.data->>'body',
      'att', p.data->'att', 'who', case when public._bool(p.data->'anon', false) then '匿名' else coalesce(case when p.author_kind = 'user' then (select name from public.profiles where id = p.author_id) end, p.author_name, '訪客') end,
      'createdAt', public._ms(p.created_at)) order by p.created_at)
    from public.posts p join public.boards b on b.id = p.board where p.status = 'pending'), '[]');
end $$;

create or replace function public.admin_set_settings(p jsonb) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception '只有管理員可以使用'; end if;
  if p ? 'siteName' then insert into public.settings values ('siteName', jsonb_build_object('v', coalesce(nullif(left(btrim(coalesce(p->>'siteName', '')), 40), ''), '滿州國中協作牆'))) on conflict (k) do update set v = excluded.v; end if;
  if p ? 'allowSignup' then insert into public.settings values ('allowSignup', jsonb_build_object('v', public._bool(p->'allowSignup', true))) on conflict (k) do update set v = excluded.v; end if;
  return public._settings();
end $$;

create or replace function public.admin_unused_files() returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception '只有管理員可以使用'; end if;
  return coalesce((select jsonb_agg(o.name) from storage.objects o
    where o.bucket_id = 'uploads' and o.created_at < now() - interval '1 day'
      and not exists(select 1 from public.posts p where p.data->'att'->>'path' = o.name)
      and not exists(select 1 from public.boards b where b.data->>'bgImg' = o.name)), '[]');
end $$;


/* ---------- 遊戲場（Arcade） ---------- */
create table if not exists public.games(
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references public.profiles(id) on delete cascade,
  data jsonb not null default '{}',
  plays int not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now());
create table if not exists public.game_scores(
  id uuid primary key default gen_random_uuid(),
  game uuid not null references public.games(id) on delete cascade,
  name text not null, author_key text, score int not null, max int not null, ms int not null,
  created_at timestamptz not null default now());
create index if not exists game_scores_game on public.game_scores(game);
alter table public.games enable row level security;
alter table public.game_scores enable row level security;
revoke all on public.games, public.game_scores from anon, authenticated;

create or replace function public._clean_game(src jsonb, old jsonb) returns jsonb language plpgsql immutable set search_path = public as $$
declare d jsonb := coalesce(old, '{}'); t text;
begin
  src := coalesce(src, '{}');
  if src ? 'title' then d := d || jsonb_build_object('title', left(btrim(coalesce(src->>'title', '')), 80)); end if;
  if src ? 'desc' then d := d || jsonb_build_object('desc', left(coalesce(src->>'desc', ''), 400)); end if;
  if src ? 'type' then
    t := src->>'type';
    if t not in ('mc','match','flash','memory','sort','seq','fill','ws','cw','short') then raise exception '不支援的遊戲類型'; end if;
    d := d || jsonb_build_object('type', t);
  end if;
  if src ? 'text' then
    if char_length(coalesce(src->>'text', '')) > 30000 then raise exception '題目內容太長了（上限 30000 字）'; end if;
    d := d || jsonb_build_object('text', coalesce(src->>'text', ''));
  end if;
  if src ? 'listed' then d := d || jsonb_build_object('listed', public._bool(src->'listed', true)); end if;
  if src ? 'shuffle' then d := d || jsonb_build_object('shuffle', public._bool(src->'shuffle', true)); end if;
  if src ? 'reveal' then d := d || jsonb_build_object('reveal', public._bool(src->'reveal', true)); end if;
  if src ? 'color' then d := d || jsonb_build_object('color', case when src->>'color' ~ '^[a-z]{2,12}$' then src->>'color' else 'tomato' end); end if;
  if src ? 'topic' then d := d || jsonb_build_object('topic', left(coalesce(src->>'topic', ''), 200)); end if;
  if src ? 'hideBoard' then d := d || jsonb_build_object('hideBoard', public._bool(src->'hideBoard', false)); end if;
  if src ? 'speed' then d := d || jsonb_build_object('speed', case when src->>'speed' in ('slow','normal','fast') then src->>'speed' else 'normal' end); end if;
  if src ? 'mode' then d := d || jsonb_build_object('mode', case when src->>'mode' in ('classic','shoot','mole','balloon','race','maze','snake','fly','brick','cross','catch','run','fish') then src->>'mode' else 'classic' end); end if;
  if btrim(coalesce(d->>'title', '')) = '' then d := d || '{"title":"未命名的遊戲"}'; end if;
  if not d ? 'type' then d := d || '{"type":"mc"}'; end if;
  return d;
end $$;

create or replace function public._game_pub(g public.games, me public.profiles) returns jsonb language sql stable security definer set search_path = public as $$
  select (g.data - 'text') || jsonb_build_object('id', g.id, 'plays', g.plays, 'createdAt', public._ms(g.created_at), 'updatedAt', public._ms(g.updated_at),
    'ownerName', (select name from public.profiles where id = g.owner), 'mine', coalesce(g.owner = me.id, false),
    'canEdit', coalesce(me.id is not null and (me.role = 'admin' or g.owner = me.id), false), 'listed', public._bool(g.data->'listed', true)) $$;

create or replace function public.list_games() returns jsonb language plpgsql stable security definer set search_path = public as $$
declare me public.profiles;
begin
  me := public._staff();
  return coalesce((select jsonb_agg(public._game_pub(g, me) order by g.updated_at desc) from public.games g
    where public._bool(g.data->'listed', true) or coalesce(g.owner = me.id or me.role = 'admin', false)), '[]');
end $$;

create or replace function public.get_game(p_id uuid) returns jsonb language plpgsql stable security definer set search_path = public as $$
declare g public.games; me public.profiles;
begin
  select * into g from public.games where id = p_id; if g.id is null then raise exception '找不到這個遊戲'; end if;
  me := public._staff();
  return public._game_pub(g, me) || jsonb_build_object('text', coalesce(g.data->>'text', ''));
end $$;

create or replace function public.create_game(p jsonb) returns uuid language plpgsql security definer set search_path = public as $$
declare me public.profiles; nid uuid;
begin
  me := public._staff(); if me.id is null then raise exception '請先用老師帳號登入'; end if;
  perform public._rate('game:' || me.id, 30, 60);
  insert into public.games(owner, data) values (me.id, public._clean_game('{"listed":true,"shuffle":true,"reveal":true}'::jsonb || coalesce(p, '{}'), '{}')) returning id into nid;
  return nid;
end $$;

create or replace function public.update_game(p_id uuid, p jsonb) returns void language plpgsql security definer set search_path = public as $$
declare g public.games; me public.profiles;
begin
  select * into g from public.games where id = p_id; if g.id is null then raise exception '找不到這個遊戲'; end if;
  me := public._staff();
  if me.id is null or not (me.role = 'admin' or g.owner = me.id) then raise exception '只有遊戲的建立者或管理員可以修改'; end if;
  update public.games set data = public._clean_game(p, g.data), updated_at = now() where id = g.id;
end $$;

create or replace function public.delete_game(p_id uuid) returns void language plpgsql security definer set search_path = public as $$
declare g public.games; me public.profiles;
begin
  select * into g from public.games where id = p_id; if g.id is null then return; end if;
  me := public._staff();
  if me.id is null or not (me.role = 'admin' or g.owner = me.id) then raise exception '只有遊戲的建立者或管理員可以刪除'; end if;
  delete from public.games where id = g.id;
end $$;

create or replace function public.duplicate_game(p_id uuid) returns uuid language plpgsql security definer set search_path = public as $$
declare g public.games; me public.profiles; nid uuid;
begin
  me := public._staff(); if me.id is null then raise exception '請先用老師帳號登入'; end if;
  select * into g from public.games where id = p_id; if g.id is null then raise exception '找不到這個遊戲'; end if;
  insert into public.games(owner, data) values (me.id, g.data || jsonb_build_object('title', left(coalesce(g.data->>'title', '未命名的遊戲') || '（副本）', 80))) returning id into nid;
  return nid;
end $$;

create or replace function public.submit_score(p_game uuid, p_name text, p_score int, p_max int, p_ms int, p_token text) returns void language plpgsql security definer set search_path = public as $$
declare g public.games; nm text; mx int;
begin
  select * into g from public.games where id = p_game; if g.id is null then raise exception '找不到這個遊戲'; end if;
  nm := left(btrim(coalesce(p_name, '')), 30); if nm = '' then raise exception '請輸入名字'; end if;
  perform public._rate('score:' || coalesce(public._vkey(p_token), '-'), 30, 60);
  mx := greatest(1, least(coalesce(p_max, 1), 1000));
  insert into public.game_scores(game, name, author_key, score, max, ms)
  values (g.id, public._bad(nm, true), public._vkey(p_token), greatest(0, least(coalesce(p_score, 0), mx)), mx, greatest(0, least(coalesce(p_ms, 0), 86400000)));
  update public.games set plays = plays + 1 where id = g.id;
end $$;

create or replace function public.game_scores(p_id uuid) returns jsonb language plpgsql stable security definer set search_path = public as $$
declare g public.games; me public.profiles;
begin
  select * into g from public.games where id = p_id;
  if g.id is not null and public._bool(g.data->'hideBoard', false) then
    me := public._staff();
    if me.id is null or not (me.role = 'admin' or g.owner = me.id) then return '[]'::jsonb; end if;
  end if;
  return coalesce((select jsonb_agg(jsonb_build_object('name', name, 'score', score, 'max', max, 'ms', ms, 'attempts', attempts, 'at', public._ms(at)) order by score desc, ms asc, at asc)
    from (select distinct on (coalesce(author_key, id::text), name) name, score, max, ms, created_at at,
            count(*) over (partition by coalesce(author_key, id::text), name) attempts
          from public.game_scores where game = p_id
          order by coalesce(author_key, id::text), name, score desc, ms asc) t), '[]');
end $$;

create or replace function public.clear_scores(p_id uuid) returns void language plpgsql security definer set search_path = public as $$
declare g public.games; me public.profiles;
begin
  select * into g from public.games where id = p_id; if g.id is null then return; end if;
  me := public._staff();
  if me.id is null or not (me.role = 'admin' or g.owner = me.id) then raise exception '只有遊戲的建立者或管理員可以清除排行榜'; end if;
  delete from public.game_scores where game = g.id;
  update public.games set plays = 0 where id = g.id;
end $$;

/* ---------- 權限：只開放上面的函式 ---------- */
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function public.get_me(), public.update_my_name(text), public.list_boards(), public.get_board(uuid, text),
  public.create_board(jsonb), public.update_board(uuid, jsonb), public.delete_board(uuid), public.duplicate_board(uuid),
  public.create_post(uuid, jsonb, text, text), public.update_post(uuid, jsonb, text), public.delete_post(uuid, text), public.approve_post(uuid),
  public.react(uuid, text, text, text), public.add_comment(uuid, text, boolean, text, text), public.delete_comment(uuid, text),
  public.admin_overview(), public.admin_users(), public.admin_set_user(uuid, text, boolean), public.admin_pending(),
  public.admin_set_settings(jsonb), public.admin_unused_files(), public.is_admin(),
  public.set_board_password(uuid, text), public.unlock_board(uuid, text, text), public.list_teachers(),
  public.list_games(), public.get_game(uuid), public.create_game(jsonb), public.update_game(uuid, jsonb), public.delete_game(uuid),
  public.duplicate_game(uuid), public.submit_score(uuid, text, int, int, int, text), public.game_scores(uuid), public.clear_scores(uuid)
  to anon, authenticated;

/* ---------- 照片空間 ---------- */
insert into storage.buckets(id, name, public, file_size_limit, allowed_mime_types)
values ('uploads', 'uploads', true, 52428800, array['image/jpeg','image/png','image/gif','image/webp','video/mp4','video/webm','video/quicktime','application/pdf','audio/webm','audio/mp4','audio/x-m4a','audio/mpeg','audio/ogg','audio/wav','application/vnd.openxmlformats-officedocument.wordprocessingml.document','application/msword','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet','application/vnd.ms-excel.sheet.macroenabled.12','application/vnd.ms-excel.sheet.macroEnabled.12','application/vnd.ms-excel','application/vnd.openxmlformats-officedocument.presentationml.presentation','application/vnd.ms-powerpoint'])
on conflict (id) do update set public = excluded.public, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "wall uploads insert" on storage.objects;
create policy "wall uploads insert" on storage.objects for insert to anon, authenticated
  with check (bucket_id = 'uploads' and name ~ '^[a-f0-9]{24}\.(jpg|png|gif|webp|mp4|webm|mov|pdf|weba|m4a|mp3|ogg|wav|docx|doc|xlsx|xlsm|xls|pptx|ppt)$');
drop policy if exists "wall uploads admin select" on storage.objects;
create policy "wall uploads admin select" on storage.objects for select to authenticated
  using (bucket_id = 'uploads' and public.is_admin());
drop policy if exists "wall uploads admin delete" on storage.objects;
create policy "wall uploads admin delete" on storage.objects for delete to authenticated
  using (bucket_id = 'uploads' and public.is_admin());

-- 完成！回到網站註冊第一個帳號，它會自動成為管理員。
