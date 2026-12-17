# StartReady server (Supabase)

The database behind StartReady once companies sign in. The public demo at
https://mpcoleman3.github.io/StartReady/ keeps working without it.

## What's in the database

| Table | Holds |
| --- | --- |
| `orgs` | Each company using StartReady |
| `members` | Who's on each company's team, as owner, admin or reviewer |
| `job_templates` | Job titles and their checklists |
| `hires` | Each new hire's file, with who approved it and when |
| `documents` | Documents and signed forms on a file |
| `sensitive_values` | Social Security, bank and ID numbers, encrypted by the server; the team sees the last 4 digits only |
| `invites` | New hire links (only a hash of each link is stored) |
| `integrations` | Connected-system settings, like a webhook address or Oracle names |
| `audit_log` | Every change, written by the database itself |

## How it's protected

- Row Level Security is on for every table. A signed-in person only sees their own company's rows.
- New hires never get an account. Their link opens one file through `invite_open` and `invite_add_document`, and nothing else.
- Full sensitive numbers sent through the link are refused; they go through the server's encryption step instead.
- Approvals are always recorded as the signed-in person who clicked Approve.
- The activity log can't be edited or faked from the app.
- Document photos and signed PDFs go in a private storage bucket, under each company's own folder.

## Setting it up

The setup is one file: `migrations/20261217140000_startready_core.sql`. Run it once on a new Supabase
project, either through the Supabase connector or by pasting it into the project's SQL Editor.

## Testing it

`tests/security_test.sql` runs 42 checks, such as "another company can't see Acme's files" and
"a full Social Security number is refused". To run them on a local Postgres (not Supabase):

```sh
PGHOST=localhost PGPORT=5432 PGUSER=postgres sh supabase/tests/run_local.sh
```

`tests/local_stub.sql` stands in for the parts of Supabase the setup expects, so it only runs locally.
