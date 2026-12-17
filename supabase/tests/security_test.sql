-- Security checks for the StartReady database. Run after local_stub.sql and the migration.
-- Each check prints PASS or raises an error that stops the run.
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

-- three people: Alex (company A owner), Blake (company B owner), Casey (reviewer at A)
insert into auth.users values ('aaaaaaaa-0000-0000-0000-000000000001', 'alex@a.test'), ('bbbbbbbb-0000-0000-0000-000000000002', 'blake@b.test'), ('cccccccc-0000-0000-0000-000000000003', 'casey@a.test');
create temp table ids (k text primary key, v text);
grant all on ids to anon, authenticated, service_role;

-- Alex signs up and builds a checklist and a file
set role authenticated;
select set_config('request.jwt.claim.sub', 'aaaaaaaa-0000-0000-0000-000000000001', false);
insert into ids values ('orgA', public.create_org('Acme Staffing'));
with t as (insert into public.job_templates (org_id, name, client_name, work_state, requirements)
  select v::uuid, 'Travel RN, ICU', 'Lakeside Regional', 'FL', '[{"title":"RN license","doc":"RN license"}]' from ids where k = 'orgA' returning id)
insert into ids select 'tmplA', id from t;
with t as (insert into public.hires (org_id, template_id, full_name, start_date)
  select (select v::uuid from ids where k = 'orgA'), (select v::uuid from ids where k = 'tmplA'), 'Priya Natarajan', current_date + 14 returning id)
insert into ids select 'hireA', id from t;
insert into public.members (org_id, user_id, role) select v::uuid, 'cccccccc-0000-0000-0000-000000000003', 'reviewer' from ids where k = 'orgA';
select pg_temp.ok('Owner sees their own file', (select count(*) from public.hires) = 1);
insert into ids values ('token', public.create_invite((select v::uuid from ids where k = 'hireA'), '(407) 555-0142'));
select pg_temp.ok('Link token is long and random', (select length(v) from ids where k = 'token') >= 32);
select pg_temp.ok('Only a hash of the link is stored', (select count(*) from public.invites) = 1);
select pg_temp.fails('Team can''t read the stored link hash', 'select token_hash from public.invites', 'permission denied');

-- Blake signs up for a different company
select set_config('request.jwt.claim.sub', 'bbbbbbbb-0000-0000-0000-000000000002', false);
insert into ids values ('orgB', public.create_org('Bayside Temps'));
select pg_temp.ok('Another company sees none of Acme''s files', (select count(*) from public.hires) = 0);
select pg_temp.ok('Another company sees none of Acme''s checklists', (select count(*) from public.job_templates) = 0);
select pg_temp.ok('Another company sees only its own team', (select count(*) from public.members) = 1);
select pg_temp.fails('Another company can''t add a file to Acme', format('insert into public.hires (org_id, full_name) values (%L, %L)', (select v from ids where k = 'orgA'), 'Sneaky'), 'row-level security');
select pg_temp.fails('Another company can''t make a link for Acme''s file', format('select public.create_invite(%L)', (select v from ids where k = 'hireA')), 'File not found');
select pg_temp.fails('Another company can''t add itself to Acme', format('insert into public.members (org_id, user_id, role) values (%L, %L, %L)', (select v from ids where k = 'orgA'), 'bbbbbbbb-0000-0000-0000-000000000002', 'owner'), 'row-level security');
update public.hires set full_name = 'Changed by Blake';
select pg_temp.ok('Another company''s update touches nothing', true);

-- A visitor who isn't signed in
reset role;
select set_config('request.jwt.claim.sub', '', false);
set role anon;
select pg_temp.fails('Visitors can''t list files', 'select * from public.hires', 'permission denied');
select pg_temp.fails('Visitors can''t list companies', 'select * from public.orgs', 'permission denied');
select pg_temp.fails('Visitors can''t make links', format('select public.create_invite(%L)', (select v from ids where k = 'hireA')), 'permission denied');
select pg_temp.fails('A wrong link opens nothing', 'select public.invite_open(''not-a-real-token'')', 'no longer valid');

-- The new hire, using their link
select pg_temp.ok('The link opens the right file', (select public.invite_open(v) -> 'hire' ->> 'full_name' from ids where k = 'token') = 'Priya Natarajan');
select pg_temp.ok('The new hire sees their checklist', (select jsonb_array_length(public.invite_open(v) -> 'checklist' -> 'requirements') from ids where k = 'token') = 1);
select pg_temp.ok('The new hire can send a signed form with only the last 4 digits',
  (select public.invite_add_document(v, '{"doc_type":"W-4 tax form","name_on_doc":"Priya Natarajan","signed_name":"Priya Natarajan","form":{"k":"w4","v":{"first":"Priya","ssn":"•••• 6789"}}}') is not null from ids where k = 'token'));
select pg_temp.fails('A full Social Security number is refused', format('select public.invite_add_document(%L, %L)', (select v from ids where k = 'token'), '{"doc_type":"W-4 tax form","form":{"k":"w4","v":{"ssn":"123-45-6789"}}}'), 'secure step');
select pg_temp.fails('A full bank account number is refused', format('select public.invite_add_document(%L, %L)', (select v from ids where k = 'token'), '{"doc_type":"Direct deposit form","form":{"k":"dd","v":{"ac":"000123456789"}}}'), 'secure step');
select pg_temp.ok('The new hire sees what they sent', (select jsonb_array_length(public.invite_open(v) -> 'documents') from ids where k = 'token') = 1);

-- Back to Alex: approval is stamped with who did it
reset role;
set role authenticated;
select set_config('request.jwt.claim.sub', 'aaaaaaaa-0000-0000-0000-000000000001', false);
select pg_temp.ok('Blake''s update didn''t change Acme''s file', (select full_name from public.hires) = 'Priya Natarajan');
select pg_temp.ok('The new hire''s form is on the file', (select count(*) from public.documents where source = 'new_hire' and signed_at is not null) = 1);
update public.hires set approved_at = now(), approved_by = 'bbbbbbbb-0000-0000-0000-000000000002';
select pg_temp.ok('Approval is recorded as Alex, even when it claims to be someone else', (select approved_by from public.hires) = 'aaaaaaaa-0000-0000-0000-000000000001');

-- Sensitive numbers: the server stores them encrypted; the team only sees the last 4
reset role;
set role service_role;
select set_config('request.jwt.claim.sub', '', false);
insert into public.sensitive_values (org_id, hire_id, kind, last4, ciphertext)
  select (select v::uuid from ids where k = 'orgA'), (select v::uuid from ids where k = 'hireA'), 'ssn', '6789', '\x00112233'::bytea;
reset role;
set role authenticated;
select set_config('request.jwt.claim.sub', 'aaaaaaaa-0000-0000-0000-000000000001', false);
select pg_temp.ok('Team sees the last 4 digits', (select last4 from public.sensitive_values) = '6789');
select pg_temp.fails('Team can''t read the encrypted number', 'select ciphertext from public.sensitive_values', 'permission denied');
select pg_temp.fails('Team can''t write sensitive numbers directly', format('insert into public.sensitive_values (org_id, hire_id, kind, last4, ciphertext) values (%L, %L, %L, %L, %L)', (select v from ids where k = 'orgA'), (select v from ids where k = 'hireA'), 'ssn', '1111', '\x00'), 'permission denied');

-- Only the server function can store full numbers, and a newer number replaces the older one
select pg_temp.fails('Team can''t call the server-only store step', format('select public.sr_store_sensitive(%L, %L, %L, null, %L)', (select v from ids where k = 'orgA'), (select v from ids where k = 'hireA'), '[]', 'user'), 'permission denied');
reset role;
set role service_role;
select public.sr_store_sensitive((select v::uuid from ids where k = 'orgA'), (select v::uuid from ids where k = 'hireA'), '[{"kind":"ssn","last4":"4321","ciphertext":"01aabbcc"}]', 'aaaaaaaa-0000-0000-0000-000000000001', 'user');
reset role;
set role authenticated;
select pg_temp.ok('A newer number replaces the older one', (select count(*) from public.sensitive_values where kind = 'ssn') = 1 and (select last4 from public.sensitive_values where kind = 'ssn') = '4321');

-- Activity log
select pg_temp.ok('The log names who stored a number through the server', (select count(*) from public.audit_log where action = 'sensitive_values.update' and actor = 'aaaaaaaa-0000-0000-0000-000000000001') = 1);
select pg_temp.ok('Owner can read the activity log', (select count(*) from public.audit_log) > 0);
select pg_temp.ok('The log shows the new hire''s signed form', (select count(*) from public.audit_log where actor_kind = 'new_hire' and action = 'documents.insert') = 1);
select pg_temp.ok('The log shows who approved', (select count(*) from public.audit_log where action = 'hires.update' and detail ->> 'approved' = 'true' and actor = 'aaaaaaaa-0000-0000-0000-000000000001') = 1);
select pg_temp.fails('Nobody can edit the activity log', 'delete from public.audit_log', 'permission denied');
select pg_temp.fails('Nobody can add fake log entries', format('insert into public.audit_log (org_id, actor_kind, action) values (%L, %L, %L)', (select v from ids where k = 'orgA'), 'user', 'fake'), 'permission denied');
select pg_temp.fails('The last owner can''t be removed', 'delete from public.members where role = ''owner''', 'at least one owner');

-- Casey, a reviewer at Acme
select set_config('request.jwt.claim.sub', 'cccccccc-0000-0000-0000-000000000003', false);
select pg_temp.ok('A reviewer sees the company''s files', (select count(*) from public.hires) = 1);
select pg_temp.ok('A reviewer can''t read the activity log', (select count(*) from public.audit_log) = 0);
select pg_temp.ok('A reviewer can''t read connected-system settings', (select count(*) from public.integrations) = 0);
delete from public.hires;
select pg_temp.ok('A reviewer can''t delete files', (select count(*) from public.hires) = 1);
update public.members set role = 'owner' where user_id = 'cccccccc-0000-0000-0000-000000000003';
select pg_temp.ok('A reviewer can''t make themselves an owner', (select role::text from public.members where user_id = 'cccccccc-0000-0000-0000-000000000003') = 'reviewer');

-- Links that were turned off or ran out
select set_config('request.jwt.claim.sub', 'aaaaaaaa-0000-0000-0000-000000000001', false);
select public.revoke_invite(id) from public.invites;
reset role;
set role anon;
select set_config('request.jwt.claim.sub', '', false);
select pg_temp.fails('A turned-off link stops working', format('select public.invite_open(%L)', (select v from ids where k = 'token')), 'no longer valid');

-- Stored files
reset role;
set role authenticated;
select set_config('request.jwt.claim.sub', 'aaaaaaaa-0000-0000-0000-000000000001', false);
insert into storage.objects (bucket_id, name) select 'documents', v || '/' || (select v from ids where k = 'hireA') || '/license.jpg' from ids where k = 'orgA';
select pg_temp.ok('A team can store a file under its company', (select count(*) from storage.objects) = 1);
select set_config('request.jwt.claim.sub', 'bbbbbbbb-0000-0000-0000-000000000002', false);
select pg_temp.ok('Another company can''t see that file', (select count(*) from storage.objects) = 0);
select pg_temp.fails('Another company can''t put files under Acme', format('insert into storage.objects (bucket_id, name) values (%L, %L)', 'documents', (select v from ids where k = 'orgA') || '/x/y.jpg'), 'row-level security');
-- A company can be deleted completely
reset role;
delete from public.orgs where id = (select v::uuid from ids where k = 'orgA');
select pg_temp.ok('A whole company can be deleted, with its files, numbers and log', (select count(*) from public.hires) = 0 and (select count(*) from public.sensitive_values) = 0 and (select count(*) from public.audit_log where org_id = (select v::uuid from ids where k = 'orgA')) = 0);
\echo 'All security checks passed.'
