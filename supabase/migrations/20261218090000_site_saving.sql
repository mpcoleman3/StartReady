-- Saving the site's dashboard to the server.
-- The site keeps a few extra details on each file and checklist (activity notes, how the checklist was
-- sent, export status). They get a small jsonb column each, the same way documents already have one.
alter table public.hires add column meta jsonb not null default '{}'::jsonb
  check (jsonb_typeof(meta) = 'object' and pg_column_size(meta) < 16000);
alter table public.job_templates add column meta jsonb not null default '{}'::jsonb
  check (jsonb_typeof(meta) = 'object' and pg_column_size(meta) < 8000);
alter table public.hires add constraint hires_exported_is_object check (jsonb_typeof(exported) = 'object' and pg_column_size(exported) < 8000);

-- A file may only use a checklist from its own company. Deleting a checklist clears the link
-- on its files instead of deleting them. (The original single-column link stays as well.)
alter table public.job_templates add constraint job_templates_id_org_key unique (id, org_id);
alter table public.hires add constraint hires_template_same_company
  foreign key (template_id, org_id) references public.job_templates (id, org_id) on delete set null (template_id);

-- The signed-in person's companies and role, in one call, for the site's start-up.
create function public.my_companies()
returns table (org_id uuid, name text, role public.member_role)
language sql stable security invoker set search_path = '' as $$
  select m.org_id, o.name, m.role from public.members m join public.orgs o on o.id = m.org_id
  where m.user_id = (select auth.uid()) order by m.created_at;
$$;
revoke execute on function public.my_companies() from public, anon;
grant execute on function public.my_companies() to authenticated;
