// secure-values: stores and reveals full sensitive numbers (Social Security, bank account, ID numbers).
//   store  - a new hire (with their link) or a signed-in team member sends full numbers; they're
//            encrypted here and only the encrypted value plus the last 4 digits are saved.
//   reveal - an owner or admin views one full number; every view goes in the activity log.
// The encryption key lives only in this function's STARTREADY_ENCRYPTION_KEY secret.
import { createClient } from 'npm:@supabase/supabase-js@2';
import { clean, fromHex, KINDS, keyFrom, seal, toHex, unseal } from './crypto.js';

const SUPABASE_URL = Deno.env.get('SUPABASE_URL') ?? '';
const SECRET_KEYS = (() => { try { return JSON.parse(Deno.env.get('SUPABASE_SECRET_KEYS') ?? '{}'); } catch { return {}; } })();
const ADMIN_KEY = SECRET_KEYS['default'] ?? Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
const admin = createClient(SUPABASE_URL, ADMIN_KEY, { auth: { persistSession: false, autoRefreshToken: false } });
const ALLOWED_ORIGINS = ['https://mpcoleman3.github.io'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

let cachedKey: CryptoKey | null = null;
async function encryptionKey() {
  if (!cachedKey) cachedKey = await keyFrom(Deno.env.get('STARTREADY_ENCRYPTION_KEY') ?? '');
  return cachedKey;
}

function cors(req: Request) {
  const origin = req.headers.get('origin') ?? '';
  return {
    'Access-Control-Allow-Origin': ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0],
    'Access-Control-Allow-Headers': 'authorization, apikey, content-type, x-client-info',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Vary': 'Origin',
  };
}
function reply(req: Request, status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { ...cors(req), 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}

async function signedInUser(req: Request) {
  const h = req.headers.get('authorization') ?? '';
  const jwt = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!jwt || jwt.startsWith('sb_') || jwt.split('.').length !== 3) return null;
  const { data, error } = await admin.auth.getUser(jwt);
  return error || !data?.user ? null : data.user;
}
async function roleIn(userId: string, orgId: string) {
  const { data } = await admin.from('members').select('role').eq('org_id', orgId).eq('user_id', userId).maybeSingle();
  return (data?.role as string | undefined) ?? null;
}
async function fileFor(hireId: unknown) {
  if (typeof hireId !== 'string' || !UUID.test(hireId)) return null;
  const { data } = await admin.from('hires').select('id, org_id').eq('id', hireId).maybeSingle();
  return data as { id: string; org_id: string } | null;
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors(req) });
  if (req.method !== 'POST') return reply(req, 405, { error: 'Use POST.' });

  let body: Record<string, unknown>;
  try {
    const text = await req.text();
    if (text.length > 4000) return reply(req, 413, { error: 'Too much data.' });
    body = JSON.parse(text);
  } catch {
    return reply(req, 400, { error: 'Bad request.' });
  }

  let key: CryptoKey;
  try { key = await encryptionKey(); } catch (e) {
    const why = e instanceof Error && e.message === 'short-key'
      ? 'The encryption key is too short. It needs at least 32 characters.'
      : 'The encryption key is not set up yet. Add the STARTREADY_ENCRYPTION_KEY secret.';
    return reply(req, 503, { error: why });
  }

  if (body.action === 'store') {
    let org: string, hire: string, actor: string | null = null, actorKind: 'user' | 'new_hire';
    if (typeof body.token === 'string' && body.token) {
      const { data, error } = await admin.rpc('invite_from_token', { p_token: body.token });
      if (error || !data?.hire_id) return reply(req, 403, { error: 'This link has expired or is no longer valid. Ask for a new one.' });
      org = data.org_id; hire = data.hire_id; actorKind = 'new_hire';
    } else {
      const user = await signedInUser(req);
      if (!user) return reply(req, 401, { error: 'Sign in first.' });
      const f = await fileFor(body.hire_id);
      if (!f || !(await roleIn(user.id, f.org_id))) return reply(req, 404, { error: 'File not found.' });
      org = f.org_id; hire = f.id; actor = user.id; actorKind = 'user';
    }
    const values = body.values && typeof body.values === 'object' ? body.values as Record<string, unknown> : {};
    const rows: { kind: string; last4: string; ciphertext: string }[] = [];
    const bad: string[] = [];
    for (const [kind, raw] of Object.entries(values)) {
      const v = KINDS.includes(kind) ? clean(kind, raw) : null;
      if (!v) { bad.push(kind); continue; }
      rows.push({ kind, last4: v.slice(-4), ciphertext: toHex(await seal(key, v, `${org}|${hire}|${kind}`)) });
    }
    if (bad.length) return reply(req, 422, { error: `Check these numbers: ${bad.join(', ')}.` });
    if (!rows.length || rows.length > 8) return reply(req, 400, { error: 'Send one to eight numbers.' });
    const { error } = await admin.rpc('sr_store_sensitive', { p_org: org, p_hire: hire, p_rows: rows, p_actor: actor, p_actor_kind: actorKind });
    if (error) return reply(req, 500, { error: 'Could not store the numbers. Try again.' });
    return reply(req, 200, { stored: rows.map((r) => ({ kind: r.kind, last4: r.last4 })) });
  }

  if (body.action === 'reveal') {
    const user = await signedInUser(req);
    if (!user) return reply(req, 401, { error: 'Sign in first.' });
    const f = await fileFor(body.hire_id);
    const role = f ? await roleIn(user.id, f.org_id) : null;
    if (!f || !role) return reply(req, 404, { error: 'File not found.' });
    if (role !== 'owner' && role !== 'admin') return reply(req, 403, { error: 'Only owners and admins can view full numbers.' });
    const kind = String(body.kind ?? '');
    if (!KINDS.includes(kind)) return reply(req, 400, { error: 'Unknown kind of number.' });
    const { data: sv } = await admin.from('sensitive_values').select('ciphertext').eq('hire_id', f.id).eq('kind', kind).maybeSingle();
    if (!sv) return reply(req, 404, { error: 'No number of that kind on file.' });
    let value: string;
    try { value = await unseal(key, fromHex(sv.ciphertext), `${f.org_id}|${f.id}|${kind}`); } catch { return reply(req, 500, { error: 'Could not unlock that number.' }); }
    const { error } = await admin.rpc('sr_log_reveal', { p_org: f.org_id, p_hire: f.id, p_actor: user.id, p_kind: kind });
    if (error) return reply(req, 500, { error: 'Could not log the view, so the number was not shown.' });
    return reply(req, 200, { kind, value });
  }

  return reply(req, 400, { error: 'Unknown action.' });
});
