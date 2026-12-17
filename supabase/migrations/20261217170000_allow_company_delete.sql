-- Deleting a whole company removes its files, documents and log with it. While that happens the
-- activity log must not try to record each removed row under a company that no longer exists.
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
  if tg_op = 'DELETE' and not exists (select 1 from public.orgs o where o.id = r.org_id) then return null; end if;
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
