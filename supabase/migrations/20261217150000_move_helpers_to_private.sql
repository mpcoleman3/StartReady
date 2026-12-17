-- The membership checks used by the security rules don't need to be callable from the app.
-- Move them to a schema the app's API doesn't expose. Security rules keep working (they point to the function itself).
create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;
alter function public.is_member(uuid) set schema private;
alter function public.has_role(uuid, public.member_role[]) set schema private;

create or replace function public.create_invite(p_hire uuid, p_sent_to text default '', p_days int default 30)
returns text language plpgsql security definer set search_path = '' as $$
declare v_org uuid; v_token text;
begin
  select h.org_id into v_org from public.hires h where h.id = p_hire;
  if v_org is null or not private.is_member(v_org) then raise exception 'File not found'; end if;
  v_token := translate(encode(extensions.gen_random_bytes(24), 'base64'), '+/=', '-_');
  insert into public.invites (org_id, hire_id, token_hash, sent_to, expires_at, created_by)
  values (v_org, p_hire, extensions.digest(v_token, 'sha256'), coalesce(p_sent_to, ''), now() + make_interval(days => greatest(1, least(coalesce(p_days, 30), 90))), (select auth.uid()));
  return v_token;
end;
$$;

create or replace function public.revoke_invite(p_invite uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare v_org uuid;
begin
  select i.org_id into v_org from public.invites i where i.id = p_invite;
  if v_org is null or not private.is_member(v_org) then raise exception 'Link not found'; end if;
  update public.invites set revoked_at = now() where id = p_invite and revoked_at is null;
end;
$$;
