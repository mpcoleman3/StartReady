-- StartReady core database
-- Companies (orgs), their team (members), job checklists, new hire files, documents and signed forms,
-- locked-away sensitive numbers, new hire links (invites), connected-system settings, and an activity log.
-- Every table has Row Level Security on: a signed-in person only ever sees their own company's rows.
-- New hires never sign in. They reach their one file through a link token, checked by the invite_* functions.

create extension if not exists pgcrypto with schema extensions;

-- ---------- tables ----------
create table public.orgs (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 120),
  created_at timestamptz not null default now()
);

create type public.member_role as enum ('owner', 'admin', 'reviewer');

create table public.members (
  org_id uuid not null references public.orgs (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role public.member_role not null default 'reviewer',
  created_at timestamptz not null default now(),
  primary key (org_id, user_id)
);
create index members_user_idx on public.members (user_id);

create table public.job_templates (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  name text not null default '' check (char_length(name) <= 160),
  client_name text not null default '' check (char_length(client_name) <= 160),
  work_state text not null default '' check (char_length(work_state) <= 2),
  weeks int not null default 13 check (weeks between 1 and 520),
  period text not null default '' check (char_length(period) <= 60),
  hiring_for text not null default 'role' check (hiring_for in ('client', 'role')),
  requirements jsonb not null default '[]'::jsonb check (jsonb_typeof(requirements) = 'array'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index job_templates_org_idx on public.job_templates (org_id);

create table public.hires (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  template_id uuid references public.job_templates (id) on delete set null,
  full_name text not null default '' check (char_length(full_name) <= 160),
  start_date date,
  contact text not null default '' check (char_length(contact) <= 200),
  approved_at timestamptz,
  approved_by uuid references auth.users (id),
  exported jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (id, org_id)
);
create index hires_org_idx on public.hires (org_id);

create table public.documents (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null,
  hire_id uuid not null,
  doc_type text not null check (char_length(doc_type) between 1 and 160),
  name_on_doc text not null default '' check (char_length(name_on_doc) <= 160),
  doc_number text not null default '' check (char_length(doc_number) <= 80),
  issuing_state text not null default '' check (char_length(issuing_state) <= 2),
  issued_on date,
  expires_on date,
  multistate boolean not null default false,
  reference text not null default '' check (char_length(reference) <= 300),
  source text not null default 'team' check (source in ('team', 'new_hire')),
  form jsonb check (form is null or pg_column_size(form) < 32000),
  signed_name text,
  signed_at timestamptz,
  file_path text,
  created_at timestamptz not null default now(),
  foreign key (hire_id, org_id) references public.hires (id, org_id) on delete cascade
);
create index documents_hire_idx on public.documents (hire_id);
create index documents_org_idx on public.documents (org_id);

-- Full Social Security, bank and ID numbers. Encrypted by the server before they get here,
-- with a key kept outside the database. The team can see the last 4 digits; nobody can read
-- the encrypted value through the app.
create table public.sensitive_values (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null,
  hire_id uuid not null,
  kind text not null check (kind in ('ssn', 'bank_account', 'a_number', 'i94', 'passport', 'ein', 'drivers_license')),
  last4 text not null check (char_length(last4) <= 4),
  ciphertext bytea not null,
  created_at timestamptz not null default now(),
  foreign key (hire_id, org_id) references public.hires (id, org_id) on delete cascade
);
create index sensitive_values_hire_idx on public.sensitive_values (hire_id);

-- A new hire's link. Only a hash of the token is stored, so a database leak can't be used to open files.
create table public.invites (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null,
  hire_id uuid not null,
  token_hash bytea not null unique,
  sent_to text not null default '' check (char_length(sent_to) <= 200),
  expires_at timestamptz not null default now() + interval '30 days',
  revoked_at timestamptz,
  last_used_at timestamptz,
  created_by uuid references auth.users (id),
  created_at timestamptz not null default now(),
  foreign key (hire_id, org_id) references public.hires (id, org_id) on delete cascade
);
create index invites_hire_idx on public.invites (hire_id);

create table public.integrations (
  org_id uuid primary key references public.orgs (id) on delete cascade,
  settings jsonb not null default '{}'::jsonb check (jsonb_typeof(settings) = 'object'),
  updated_at timestamptz not null default now()
);

create table public.audit_log (
  id bigint generated always as identity primary key,
  org_id uuid not null references public.orgs (id) on delete cascade,
  hire_id uuid,
  actor uuid,
  actor_kind text not null check (actor_kind in ('user', 'new_hire', 'server')),
  action text not null,
  detail jsonb not null default '{}'::jsonb,
  at timestamptz not null default now()
);
create index audit_log_org_idx on public.audit_log (org_id, at desc);

-- ---------- helpers ----------
create function public.is_member(p_org uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.members m where m.org_id = p_org and m.user_id = (select auth.uid()));
$$;

create function public.has_role(p_org uuid, p_roles public.member_role[])
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.members m where m.org_id = p_org and m.user_id = (select auth.uid()) and m.role = any (p_roles));
$$;

create function public.touch_updated_at()
returns trigger language plpgsql set search_path = '' as $$
begin new.updated_at := now(); return new; end;
$$;
create trigger job_templates_touch before update on public.job_templates for each row execute function public.touch_updated_at();
create trigger hires_touch before update on public.hires for each row execute function public.touch_updated_at();
create trigger integrations_touch before update on public.integrations for each row execute function public.touch_updated_at();

-- Approval is always recorded as the signed-in person who did it; nobody can approve in someone else's name.
create function public.stamp_approval()
returns trigger language plpgsql set search_path = '' as $$
begin
  if new.approved_at is null then
    new.approved_by := null;
  elsif tg_op = 'INSERT' or old.approved_at is null or new.approved_at is distinct from old.approved_at or new.approved_by is distinct from old.approved_by then
    if (select auth.uid()) is null then raise exception 'Only a signed-in team member can approve a file'; end if;
    new.approved_by := (select auth.uid());
    new.approved_at := now();
  end if;
  return new;
end;
$$;
create trigger hires_stamp_approval before insert or update on public.hires for each row execute function public.stamp_approval();

-- Activity log: written by the database itself, so the app can't skip or edit it.
create function public.write_audit()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  r record;
  kind text := coalesce(nullif(current_setting('startready.actor_kind', true), ''), case when (select auth.uid()) is null then 'server' else 'user' end);
  v_hire uuid;
  v_detail jsonb := '{}'::jsonb;
begin
  if tg_op = 'DELETE' then r := old; else r := new; end if;
  if tg_table_name = 'hires' then v_hire := r.id;
  elsif tg_table_name in ('documents', 'sensitive_values', 'invites') then v_hire := r.hire_id;
  end if;
  if tg_table_name = 'documents' then v_detail := jsonb_build_object('doc_type', r.doc_type, 'source', r.source, 'signed', r.signed_at is not null);
  elsif tg_table_name = 'hires' and tg_op = 'UPDATE' then
    v_detail := jsonb_build_object('approved', new.approved_at is not null and old.approved_at is null, 'unapproved', new.approved_at is null and old.approved_at is not null);
  elsif tg_table_name = 'sensitive_values' then v_detail := jsonb_build_object('kind', r.kind);
  elsif tg_table_name = 'members' then v_detail := jsonb_build_object('user_id', r.user_id, 'role', r.role);
  end if;
  insert into public.audit_log (org_id, hire_id, actor, actor_kind, action, detail)
  values (r.org_id, v_hire, (select auth.uid()), kind, tg_table_name || '.' || lower(tg_op), v_detail);
  return null;
end;
$$;
create trigger hires_audit after insert or update or delete on public.hires for each row execute function public.write_audit();
create trigger documents_audit after insert or update or delete on public.documents for each row execute function public.write_audit();
create trigger templates_audit after insert or update or delete on public.job_templates for each row execute function public.write_audit();
create trigger members_audit after insert or update or delete on public.members for each row execute function public.write_audit();
create trigger sensitive_audit after insert or delete on public.sensitive_values for each row execute function public.write_audit();
create trigger invites_audit after insert or update on public.invites for each row execute function public.write_audit();
create trigger integrations_audit after insert or update on public.integrations for each row execute function public.write_audit();

-- An org always keeps at least one owner.
create function public.keep_an_owner()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if old.role = 'owner' and (tg_op = 'DELETE' or new.role <> 'owner')
     and not exists (select 1 from public.members m where m.org_id = old.org_id and m.role = 'owner' and m.user_id <> old.user_id)
     and exists (select 1 from public.orgs o where o.id = old.org_id) then
    raise exception 'A company needs at least one owner';
  end if;
  if tg_op = 'DELETE' then return old; end if;
  return new;
end;
$$;
create trigger members_keep_owner before update or delete on public.members for each row execute function public.keep_an_owner();

-- ---------- row level security ----------
alter table public.orgs enable row level security;
alter table public.members enable row level security;
alter table public.job_templates enable row level security;
alter table public.hires enable row level security;
alter table public.documents enable row level security;
alter table public.sensitive_values enable row level security;
alter table public.invites enable row level security;
alter table public.integrations enable row level security;
alter table public.audit_log enable row level security;

create policy "members see their company" on public.orgs for select to authenticated using (public.is_member(id));
create policy "owners and admins rename their company" on public.orgs for update to authenticated
  using (public.has_role(id, '{owner,admin}')) with check (public.has_role(id, '{owner,admin}'));

create policy "members see their team" on public.members for select to authenticated using (public.is_member(org_id));
create policy "owners and admins add people" on public.members for insert to authenticated with check (public.has_role(org_id, '{owner,admin}'));
create policy "owners and admins change roles" on public.members for update to authenticated
  using (public.has_role(org_id, '{owner,admin}')) with check (public.has_role(org_id, '{owner,admin}'));
create policy "owners and admins remove people" on public.members for delete to authenticated using (public.has_role(org_id, '{owner,admin}'));

create policy "members read checklists" on public.job_templates for select to authenticated using (public.is_member(org_id));
create policy "members add checklists" on public.job_templates for insert to authenticated with check (public.is_member(org_id));
create policy "members edit checklists" on public.job_templates for update to authenticated using (public.is_member(org_id)) with check (public.is_member(org_id));
create policy "members delete checklists" on public.job_templates for delete to authenticated using (public.is_member(org_id));

create policy "members read files" on public.hires for select to authenticated using (public.is_member(org_id));
create policy "members add files" on public.hires for insert to authenticated with check (public.is_member(org_id));
create policy "members edit files" on public.hires for update to authenticated using (public.is_member(org_id)) with check (public.is_member(org_id));
create policy "owners and admins delete files" on public.hires for delete to authenticated using (public.has_role(org_id, '{owner,admin}'));

create policy "members read documents" on public.documents for select to authenticated using (public.is_member(org_id));
create policy "members add documents" on public.documents for insert to authenticated with check (public.is_member(org_id));
create policy "members edit documents" on public.documents for update to authenticated using (public.is_member(org_id)) with check (public.is_member(org_id));
create policy "members remove documents" on public.documents for delete to authenticated using (public.is_member(org_id));

create policy "members see the last 4 digits" on public.sensitive_values for select to authenticated using (public.is_member(org_id));
create policy "members see their links" on public.invites for select to authenticated using (public.is_member(org_id));
create policy "owners and admins read settings" on public.integrations for select to authenticated using (public.has_role(org_id, '{owner,admin}'));
create policy "owners and admins add settings" on public.integrations for insert to authenticated with check (public.has_role(org_id, '{owner,admin}'));
create policy "owners and admins change settings" on public.integrations for update to authenticated
  using (public.has_role(org_id, '{owner,admin}')) with check (public.has_role(org_id, '{owner,admin}'));
create policy "owners and admins read the activity log" on public.audit_log for select to authenticated using (public.has_role(org_id, '{owner,admin}'));

-- Visitors who aren't signed in get nothing from the tables. The encrypted column is never readable by the app.
revoke all on all tables in schema public from anon;
revoke all on public.audit_log from authenticated;
grant select on public.audit_log to authenticated;
revoke all on public.sensitive_values from authenticated;
grant select (id, org_id, hire_id, kind, last4, created_at) on public.sensitive_values to authenticated;
revoke all on public.invites from authenticated;
grant select (id, org_id, hire_id, sent_to, expires_at, revoked_at, last_used_at, created_by, created_at) on public.invites to authenticated;

-- ---------- functions the site calls ----------
-- Sign-up: make a company and make the caller its owner.
create function public.create_org(p_name text)
returns uuid language plpgsql security definer set search_path = '' as $$
declare v_org uuid;
begin
  if (select auth.uid()) is null then raise exception 'Sign in first'; end if;
  insert into public.orgs (name) values (trim(p_name)) returning id into v_org;
  insert into public.members (org_id, user_id, role) values (v_org, (select auth.uid()), 'owner');
  return v_org;
end;
$$;

-- Make a link for a new hire. Returns the token once; only its hash is kept.
create function public.create_invite(p_hire uuid, p_sent_to text default '', p_days int default 30)
returns text language plpgsql security definer set search_path = '' as $$
declare v_org uuid; v_token text;
begin
  select h.org_id into v_org from public.hires h where h.id = p_hire;
  if v_org is null or not public.is_member(v_org) then raise exception 'File not found'; end if;
  v_token := translate(encode(extensions.gen_random_bytes(24), 'base64'), '+/=', '-_');
  insert into public.invites (org_id, hire_id, token_hash, sent_to, expires_at, created_by)
  values (v_org, p_hire, extensions.digest(v_token, 'sha256'), coalesce(p_sent_to, ''), now() + make_interval(days => greatest(1, least(coalesce(p_days, 30), 90))), (select auth.uid()));
  return v_token;
end;
$$;

create function public.revoke_invite(p_invite uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare v_org uuid;
begin
  select i.org_id into v_org from public.invites i where i.id = p_invite;
  if v_org is null or not public.is_member(v_org) then raise exception 'Link not found'; end if;
  update public.invites set revoked_at = now() where id = p_invite and revoked_at is null;
end;
$$;

-- Internal: find a live invite from a token.
create function public.invite_from_token(p_token text)
returns public.invites language plpgsql security definer set search_path = '' as $$
declare v public.invites;
begin
  select * into v from public.invites i where i.token_hash = extensions.digest(coalesce(p_token, ''), 'sha256');
  if v.id is null or v.revoked_at is not null or v.expires_at < now() then
    raise exception 'This link has expired or is no longer valid. Ask for a new one.';
  end if;
  return v;
end;
$$;

-- The new hire opens their link: their checklist and what they've already sent. Nothing else.
create function public.invite_open(p_token text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare v public.invites; out jsonb;
begin
  v := public.invite_from_token(p_token);
  update public.invites set last_used_at = now() where id = v.id;
  select jsonb_build_object(
    'hire', jsonb_build_object('id', h.id, 'full_name', h.full_name, 'start_date', h.start_date),
    'company', o.name,
    'checklist', case when t.id is null then null else jsonb_build_object('name', t.name, 'client_name', t.client_name, 'work_state', t.work_state, 'weeks', t.weeks, 'period', t.period, 'requirements', t.requirements) end,
    'documents', coalesce((select jsonb_agg(jsonb_build_object('id', d.id, 'doc_type', d.doc_type, 'name_on_doc', d.name_on_doc, 'issuing_state', d.issuing_state, 'issued_on', d.issued_on, 'expires_on', d.expires_on, 'multistate', d.multistate, 'signed_at', d.signed_at) order by d.created_at)
                           from public.documents d where d.hire_id = h.id and d.source = 'new_hire'), '[]'::jsonb))
  into out
  from public.hires h join public.orgs o on o.id = h.org_id left join public.job_templates t on t.id = h.template_id
  where h.id = v.hire_id;
  return out;
end;
$$;

-- The new hire sends one document or signed form. Full sensitive numbers are refused here;
-- they go through the server's encryption step instead.
create function public.invite_add_document(p_token text, p_doc jsonb)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  v public.invites; v_id uuid; k text; val text; n int;
  sens text[] := array['ssn', 'ac', 'ac2', 'an3', 'an4', 'i94', 'pp', 'dl', 'ein'];
begin
  v := public.invite_from_token(p_token);
  if jsonb_typeof(p_doc) is distinct from 'object' then raise exception 'Bad document'; end if;
  select count(*) into n from public.documents d where d.hire_id = v.hire_id and d.source = 'new_hire';
  if n >= 200 then raise exception 'Too many documents on this file'; end if;
  if p_doc ? 'form' and jsonb_typeof(p_doc -> 'form' -> 'v') = 'object' then
    for k, val in select * from jsonb_each_text(p_doc -> 'form' -> 'v') loop
      if k = any (sens) and val is not null and val <> '' and val !~ '^•••• [A-Za-z0-9]{1,4}$' then
        raise exception 'Sensitive numbers must go through the secure step, not in the form';
      end if;
    end loop;
  end if;
  perform set_config('startready.actor_kind', 'new_hire', true);
  insert into public.documents (org_id, hire_id, doc_type, name_on_doc, doc_number, issuing_state, issued_on, expires_on, multistate, reference, source, form, signed_name, signed_at)
  values (v.org_id, v.hire_id,
    left(coalesce(p_doc ->> 'doc_type', ''), 160),
    left(coalesce(p_doc ->> 'name_on_doc', ''), 160),
    left(coalesce(p_doc ->> 'doc_number', ''), 80),
    upper(left(coalesce(p_doc ->> 'issuing_state', ''), 2)),
    nullif(p_doc ->> 'issued_on', '')::date,
    nullif(p_doc ->> 'expires_on', '')::date,
    coalesce((p_doc ->> 'multistate')::boolean, false),
    left(coalesce(p_doc ->> 'reference', ''), 300),
    'new_hire',
    case when p_doc ? 'form' then p_doc -> 'form' end,
    nullif(left(coalesce(p_doc ->> 'signed_name', ''), 160), ''),
    case when p_doc ? 'signed_name' and coalesce(p_doc ->> 'signed_name', '') <> '' then now() end)
  returning id into v_id;
  update public.invites set last_used_at = now() where id = v.id;
  return v_id;
end;
$$;

-- Who may call what. Everything is closed by default, then opened one by one.
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function public.is_member(uuid), public.has_role(uuid, public.member_role[]) to authenticated;
grant execute on function public.create_org(text), public.create_invite(uuid, text, int), public.revoke_invite(uuid) to authenticated;
grant execute on function public.invite_open(text), public.invite_add_document(text, jsonb) to anon, authenticated;

-- ---------- file storage for document photos and signed PDFs ----------
-- Private bucket. Files live under <company id>/<file id>/..., and only that company's team can reach them.
insert into storage.buckets (id, name, public) values ('documents', 'documents', false) on conflict (id) do nothing;

create policy "team reads its company's files" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and public.is_member(((storage.foldername(name))[1])::uuid));
create policy "team adds files for its company" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and public.is_member(((storage.foldername(name))[1])::uuid));
create policy "team removes its company's files" on storage.objects for delete to authenticated
  using (bucket_id = 'documents' and public.is_member(((storage.foldername(name))[1])::uuid));
