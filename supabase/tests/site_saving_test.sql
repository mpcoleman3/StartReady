-- Checks for saving the site's dashboard to the server: the writes the site makes, as the signed-in
-- person, with row level security on. Run after local_stub.sql and the migrations (run_local.sh does).
\set ON_ERROR_STOP on
\set QUIET on

create or replace function pg_temp.ok(label text, cond boolean) returns void language plpgsql as $$
begin
  if cond then raise notice 'PASS  %', label; else raise exception 'FAIL  %', label; end if;
end $$;
create or replace function pg_temp.fails(label text, stmt text, want text default '') returns void language plpgsql as $$
begin
  begin
    execute stmt;
  exception when others then
    if want = '' or sqlerrm ilike '%' || want || '%' then raise notice 'PASS  % (refused: %)', label, sqlerrm; return; end if;
    raise exception 'FAIL  % (wrong error: %)', label, sqlerrm;
  end;
  raise exception 'FAIL  % (it was allowed)', label;
end $$;
grant execute on function pg_temp.ok(text, boolean), pg_temp.fails(text, text, text) to anon, authenticated, service_role;

reset role;
insert into auth.users values ('a0000000-0000-4000-8000-000000000001', 'owner@site.test'), ('b0000000-0000-4000-8000-000000000002', 'other@site.test'), ('c0000000-0000-4000-8000-000000000003', 'reviewer@site.test');
insert into public.orgs (id, name) values ('a1111111-0000-4000-8000-00000000000a', 'Site Test Staffing'), ('b1111111-0000-4000-8000-00000000000b', 'Other Company');
insert into public.members values ('a1111111-0000-4000-8000-00000000000a', 'a0000000-0000-4000-8000-000000000001', 'owner'),
  ('b1111111-0000-4000-8000-00000000000b', 'b0000000-0000-4000-8000-000000000002', 'owner'),
  ('a1111111-0000-4000-8000-00000000000a', 'c0000000-0000-4000-8000-000000000003', 'reviewer');

-- The owner's browser saves a checklist, a file and a signed form, the way the site sends them
set role authenticated;
select set_config('request.jwt.claim.sub', 'a0000000-0000-4000-8000-000000000001', false);
select pg_temp.ok('The site can list the signed-in person''s companies and role', (select count(*) from public.my_companies() where name = 'Site Test Staffing' and role = 'owner') = 1);
insert into public.job_templates (id, org_id, name, client_name, work_state, weeks, period, hiring_for, requirements, meta, created_at)
select id, org_id, name, client_name, work_state, weeks, period, hiring_for, requirements, meta, created_at from jsonb_populate_recordset(null::public.job_templates,
  '[{"id":"a2222222-0000-4000-8000-000000000001","org_id":"a1111111-0000-4000-8000-00000000000a","name":"Travel RN, ICU","client_name":"Lakeside Regional","work_state":"FL","weeks":13,"period":"assignment","hiring_for":"client","requirements":[{"id":"q1","title":"RN license","doc":"RN license","expires":true}],"meta":{"note":"kept"},"created_at":"2026-12-18T14:00:00.000Z"}]')
on conflict (id) do update set name = excluded.name, requirements = excluded.requirements, meta = excluded.meta;
insert into public.hires (id, org_id, template_id, full_name, start_date, contact, approved_at, exported, meta, created_at)
select id, org_id, template_id, full_name, start_date, contact, approved_at, exported, meta, created_at from jsonb_populate_recordset(null::public.hires,
  '[{"id":"a3333333-0000-4000-8000-000000000001","org_id":"a1111111-0000-4000-8000-00000000000a","template_id":"a2222222-0000-4000-8000-000000000001","full_name":"Jordan Rivera","start_date":"2027-01-11","contact":"(407) 555-0142","approved_at":null,"exported":{"sync":{"ok":true}},"meta":{"log":[{"t":"9:41 AM","text":"Checklist sent by text"}],"inv":{"i":"abc","by":"sms","to":"(407) 555-0142"}},"created_at":"2026-12-18T14:00:01.000Z"}]')
on conflict (id) do update set full_name = excluded.full_name, meta = excluded.meta;
insert into public.documents (id, org_id, hire_id, doc_type, name_on_doc, doc_number, issuing_state, issued_on, expires_on, multistate, reference, source, form, signed_name, signed_at, meta, created_at)
select id, org_id, hire_id, doc_type, name_on_doc, doc_number, issuing_state, issued_on, expires_on, multistate, reference, source, form, signed_name, signed_at, meta, created_at from jsonb_populate_recordset(null::public.documents,
  '[{"id":"a4444444-0000-4000-8000-000000000001","org_id":"a1111111-0000-4000-8000-00000000000a","hire_id":"a3333333-0000-4000-8000-000000000001","doc_type":"W-4 tax form","name_on_doc":"Jordan Rivera","doc_number":"","issuing_state":"","issued_on":"2026-12-17","expires_on":null,"multistate":false,"reference":"","source":"new_hire","form":{"k":"w4","v":{"ssn":"•••• 6789"},"s":{"n":"Jordan Rivera","at":"2026-12-17T14:41:00.000Z","p":"M1 1L5 5"}},"signed_name":"Jordan Rivera","signed_at":"2026-12-17T14:41:00.000Z","meta":{"at":"9:41 AM","amount":""},"created_at":"2026-12-18T14:00:02.000Z"}]')
on conflict (id) do update set doc_type = excluded.doc_type, form = excluded.form, meta = excluded.meta;
select pg_temp.ok('A checklist saves with its extra details', (select meta ->> 'note' from public.job_templates where id = 'a2222222-0000-4000-8000-000000000001') = 'kept');
select pg_temp.ok('A file saves with its activity notes and send details', (select jsonb_array_length(meta -> 'log') from public.hires where id = 'a3333333-0000-4000-8000-000000000001') = 1);
select pg_temp.ok('A signed form saves with who signed and when', (select signed_name = 'Jordan Rivera' and signed_at is not null and meta ->> 'at' = '9:41 AM' from public.documents where id = 'a4444444-0000-4000-8000-000000000001'));
-- saving the same file again updates it in place
insert into public.hires (id, org_id, template_id, full_name, start_date, contact, approved_at, exported, meta, created_at)
values ('a3333333-0000-4000-8000-000000000001', 'a1111111-0000-4000-8000-00000000000a', 'a2222222-0000-4000-8000-000000000001', 'Jordan Rivera-Lopez', '2027-01-11', '', now(), '{}', '{}', '2026-12-18T14:00:01.000Z')
on conflict (id) do update set full_name = excluded.full_name, approved_at = excluded.approved_at, meta = excluded.meta;
select pg_temp.ok('Saving a file again updates it instead of making a copy', (select count(*) from public.hires) = 1 and (select full_name from public.hires) = 'Jordan Rivera-Lopez');
select pg_temp.ok('Approving through a save records who approved', (select approved_by from public.hires) = 'a0000000-0000-4000-8000-000000000001');
select pg_temp.fails('Extra details must be an object, not a list', 'update public.hires set meta = ''[]''::jsonb', 'check constraint');
select pg_temp.fails('Oversized extra details are refused', format('update public.hires set meta = jsonb_build_object(%L, %L)', 'x', (select string_agg(md5(i::text), '') from generate_series(1, 2000) i)), 'check constraint');

-- Another company can't borrow a checklist, or see anything
select set_config('request.jwt.claim.sub', 'b0000000-0000-4000-8000-000000000002', false);
insert into public.job_templates (id, org_id, name) values ('b2222222-0000-4000-8000-000000000001', 'b1111111-0000-4000-8000-00000000000b', 'Other checklist');
insert into public.hires (id, org_id, full_name) values ('b3333333-0000-4000-8000-000000000001', 'b1111111-0000-4000-8000-00000000000b', 'Their hire');
select pg_temp.ok('The other company lists only its own company', (select count(*) from public.my_companies()) = 1 and (select name from public.my_companies()) = 'Other Company');
select pg_temp.ok('The other company sees none of the first company''s files', (select count(*) from public.hires) = 1);
select pg_temp.fails('A file can''t use another company''s checklist', 'update public.hires set template_id = ''a2222222-0000-4000-8000-000000000001''', 'hires_template_same_company');
select pg_temp.fails('Another company can''t overwrite a file by its id', $q$insert into public.hires (id, org_id, full_name) values ('a3333333-0000-4000-8000-000000000001', 'b1111111-0000-4000-8000-00000000000b', 'Hijack') on conflict (id) do update set full_name = excluded.full_name$q$, '');

-- The reviewer can save changes but can't remove files or change connected systems
select set_config('request.jwt.claim.sub', 'c0000000-0000-4000-8000-000000000003', false);
select pg_temp.ok('A reviewer sees their role', (select role::text from public.my_companies()) = 'reviewer');
update public.hires set start_date = '2027-02-01';
select pg_temp.ok('A reviewer''s edit saves', (select start_date from public.hires) = '2027-02-01');
delete from public.hires;
select pg_temp.ok('A reviewer''s remove does nothing', (select count(*) from public.hires) = 1);
select pg_temp.fails('A reviewer can''t save connected-system settings', $q$insert into public.integrations (org_id, settings) values ('a1111111-0000-4000-8000-00000000000a', '{"kind":"webhook"}')$q$, 'row-level security');

-- Removing a checklist leaves its files, just unlinked
select set_config('request.jwt.claim.sub', 'a0000000-0000-4000-8000-000000000001', false);
delete from public.job_templates where id = 'a2222222-0000-4000-8000-000000000001';
select pg_temp.ok('Deleting a checklist keeps its files and clears the link', (select count(*) from public.hires where template_id is null) = 1);
delete from public.hires;
select pg_temp.ok('The owner can remove a file, and its documents go with it', (select count(*) from public.hires) = 0 and (select count(*) from public.documents) = 0);

reset role;
select set_config('request.jwt.claim.sub', '', false);
set role anon;
select pg_temp.fails('Visitors can''t list companies', 'select * from public.my_companies()', 'permission denied');
reset role;
\echo 'All site saving checks passed.'
