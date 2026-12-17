-- Full sensitive numbers, stored by the secure-values server function.
-- One stored number of each kind per file; a newer one replaces the older.
create unique index sensitive_values_one_per_kind on public.sensitive_values (hire_id, kind);

-- Small extras the site keeps with a document (time sent, photo file name, amount).
alter table public.documents add column meta jsonb not null default '{}'::jsonb
  check (jsonb_typeof(meta) = 'object' and pg_column_size(meta) < 4000);

-- The activity log can name the person behind a server action, not just "server".
create or replace function public.write_audit()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  r record;
  v_actor uuid := coalesce((select auth.uid()), nullif(current_setting('startready.actor', true), '')::uuid);
  kind text := coalesce(nullif(current_setting('startready.actor_kind', true), ''), case when v_actor is null then 'server' else 'user' end);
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
  elsif tg_table_name = 'sensitive_values' then v_detail := jsonb_build_object('kind', r.kind, 'last4', r.last4);
  elsif tg_table_name = 'members' then v_detail := jsonb_build_object('user_id', r.user_id, 'role', r.role);
  end if;
  insert into public.audit_log (org_id, hire_id, actor, actor_kind, action, detail)
  values (r.org_id, v_hire, v_actor, kind, tg_table_name || '.' || lower(tg_op), v_detail);
  return null;
end;
$$;
drop trigger sensitive_audit on public.sensitive_values;
create trigger sensitive_audit after insert or update or delete on public.sensitive_values for each row execute function public.write_audit();

-- Called only by the secure-values server function, after it has checked who is sending and encrypted the numbers.
create function public.sr_store_sensitive(p_org uuid, p_hire uuid, p_rows jsonb, p_actor uuid, p_actor_kind text)
returns void language plpgsql security definer set search_path = '' as $$
declare x jsonb;
begin
  if p_actor_kind not in ('user', 'new_hire') then raise exception 'Bad actor'; end if;
  perform set_config('startready.actor_kind', p_actor_kind, true);
  perform set_config('startready.actor', coalesce(p_actor::text, ''), true);
  for x in select * from jsonb_array_elements(p_rows) loop
    insert into public.sensitive_values (org_id, hire_id, kind, last4, ciphertext)
    values (p_org, p_hire, x ->> 'kind', x ->> 'last4', decode(x ->> 'ciphertext', 'hex'))
    on conflict (hire_id, kind) do update set last4 = excluded.last4, ciphertext = excluded.ciphertext, created_at = now();
  end loop;
end;
$$;

-- Called only by the secure-values server function when an owner or admin views a full number.
create function public.sr_log_reveal(p_org uuid, p_hire uuid, p_actor uuid, p_kind text)
returns void language sql security definer set search_path = '' as $$
  insert into public.audit_log (org_id, hire_id, actor, actor_kind, action, detail)
  values (p_org, p_hire, p_actor, 'user', 'sensitive_values.reveal', jsonb_build_object('kind', p_kind));
$$;

-- New hires can send small extras with a document.
create or replace function public.invite_add_document(p_token text, p_doc jsonb)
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
  insert into public.documents (org_id, hire_id, doc_type, name_on_doc, doc_number, issuing_state, issued_on, expires_on, multistate, reference, source, form, signed_name, signed_at, meta)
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
    case when p_doc ? 'signed_name' and coalesce(p_doc ->> 'signed_name', '') <> '' then now() end,
    case when jsonb_typeof(p_doc -> 'meta') = 'object' and pg_column_size(p_doc -> 'meta') < 2000 then p_doc -> 'meta' else '{}'::jsonb end)
  returning id into v_id;
  update public.invites set last_used_at = now() where id = v.id;
  return v_id;
end;
$$;

revoke execute on function public.sr_store_sensitive(uuid, uuid, jsonb, uuid, text), public.sr_log_reveal(uuid, uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.sr_store_sensitive(uuid, uuid, jsonb, uuid, text), public.sr_log_reveal(uuid, uuid, uuid, text), public.invite_from_token(text) to service_role;
revoke execute on function public.invite_add_document(text, jsonb) from public;
grant execute on function public.invite_add_document(text, jsonb) to anon, authenticated;
