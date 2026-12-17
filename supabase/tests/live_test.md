# Live test of locked storage (December 17, 2026)

Run on the live project from inside Supabase, using the same requests a new hire's phone and the
dashboard send to the `secure-values` function. All test data was removed afterward, and the temporary
web-call extension (pg_net) was turned off again.

| Step | Expected | Result |
| --- | --- | --- |
| New hire link sends SSN 123-45-6789 and bank account 000123456789 | Stored | 200, stored with last 4 digits 6789 |
| What's in the database | Encrypted bytes, no plain number | 38 and 41 bytes; neither plain number present |
| Wrong link | Refused | 403 |
| Impossible SSN (000-12-3456) | Refused | 422 |
| Owner opens the SSN and the bank number | Full numbers | 200, 123456789 and 000123456789 |
| Reviewer at the same company | Refused | 403 |
| Owner of another company | Refused | 404 |
| Not signed in, or with only the new hire's link | Refused | 401 |
| Activity log | Both stores (by the new hire) and both views (by the owner) | All four recorded |
| Delete the test companies | Everything removed | Found a bug (log blocked company deletes); fixed in `20261217170000_allow_company_delete.sql`, then removed cleanly |
