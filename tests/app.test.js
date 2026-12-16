// De app als geheel: besloten (inloggen + tweestapsverificatie verplicht), noindex, CSRF, herkomstcontrole,
// rechten per rol en auditregels. Elke route die gegevens geeft, weigert zonder volledige sessie.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startApp, client, ownerSession, loginWithNewTotp, PASSWORD } from './helpers/app.js';
import { totp } from '../src/platform/auth/totp.js';

const app = await startApp();
const skip = !app && 'Geen PostgreSQL beschikbaar';
test.after(async () => { await app?.close(); });

let owner;
test('installatie: alleen met de installatiecode, eenmalig; daarna inloggen met verplichte tweede factor', { skip }, async () => {
  const c = client(app.base);
  assert.deepEqual((await c.get('/api/auth/state')).json, { loggedIn: false, setup: true });
  assert.equal((await c.post('/api/setup', { token: 'fout', email: 'tom@example.com', password: PASSWORD })).status, 403);
  owner = await ownerSession(app);
  assert.equal((await c.post('/api/setup', { token: 'installatie-token-voor-tests', email: 'b@example.com', password: PASSWORD })).status, 410);
  assert.equal((await owner.c.get('/api/session')).json.role, 'owner');
});

test('besloten: zonder sessie geen pagina en geen gegevens; robots en noindex overal', { skip }, async () => {
  const anon = client(app.base);
  for (const p of ['/api/office/state', '/api/office/events', '/api/work-items', '/api/audit', '/api/session', '/api/system/status']) assert.equal((await anon.get(p)).status, 401, p);
  const home = await anon.get('/');
  assert.equal(home.status, 302); assert.equal(home.headers.get('location'), '/login');
  assert.equal((await anon.get('/js/office.js')).status, 401, 'app-code alleen na inloggen');
  const login = await anon.get('/login');
  assert.equal(login.status, 200); assert.match(login.text, /noindex/);
  for (const r of [home, login, await anon.get('/api/office/state')]) assert.match(r.headers.get('x-robots-tag') || '', /noindex/);
  assert.match((await anon.get('/robots.txt')).text, /Disallow: \//);
  assert.match(login.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  const h = await anon.get('/api/health');
  assert.deepEqual(h.json, { status: 'ok' }, 'health toont geen versie- of systeemgegevens');
});

test('tweede factor: wachtwoord alleen is niet genoeg; foute code geweigerd; code werkt maar één keer', { skip }, async () => {
  const c = client(app.base);
  const l = await c.post('/api/auth/login', { email: 'tom@example.com', password: PASSWORD });
  assert.equal(l.status, 200); assert.equal(l.json.mfa, 'verify');
  assert.match(l.setCookie, /HttpOnly/); assert.match(l.setCookie, /SameSite=Lax/);
  assert.equal((await c.get('/api/office/state')).status, 401);
  assert.equal((await c.get('/')).status, 302);
  assert.equal((await c.post('/api/auth/mfa/verify', { code: '000000' })).status, 401);
  const code = totp(owner.secret);
  // De code is al gebruikt bij het instellen als hij in dezelfde tijdstap valt; gebruik dan een herstelcode.
  let v = await c.post('/api/auth/mfa/verify', { code });
  if (v.status !== 200) v = await c.post('/api/auth/mfa/verify', { recoveryCode: owner.recoveryCodes[0] });
  assert.equal(v.status, 200);
  assert.equal((await c.get('/api/office/state')).status, 200);
  const c2 = client(app.base);
  await c2.post('/api/auth/login', { email: 'tom@example.com', password: PASSWORD });
  assert.equal((await c2.post('/api/auth/mfa/verify', { code })).status, 401, 'dezelfde code werkt geen tweede keer');
  assert.equal((await client(app.base).post('/api/auth/login', { email: 'tom@example.com', password: 'Verkeerd-Wachtwoord-1' })).status, 401);
});

test('CSRF, herkomst en JSON: muterende verzoeken zonder geldig token of van een ander domein worden geweigerd', { skip }, async () => {
  const body = { title: 'Briefing maandag', employeeId: 'marketing_director' };
  const noCsrf = await owner.c.raw('POST', '/api/work-items', body);
  assert.equal(noCsrf.status, 403);
  assert.equal((await owner.c.post('/api/work-items', body, { origin: 'https://evil.example' })).status, 403);
  const form = await owner.c.raw('POST', '/api/work-items', undefined, { 'x-csrf-token': owner.c.csrf, 'content-type': 'application/x-www-form-urlencoded' });
  assert.equal(form.status, 415);
  assert.equal((await owner.c.post('/api/auth/login', { email: 'x@y.nl', password: 'x' }, { origin: 'https://evil.example' })).status, 403);
  const ok = await owner.c.post('/api/work-items', body);
  assert.equal(ok.status, 200); assert.equal(ok.json.item.department, 'leiding'); assert.equal(ok.json.item.externalEffect, false);
});

test('werkopdrachten via de API: aanmaken, status wijzigen, in de toestand en het auditlog', { skip }, async () => {
  const created = await owner.c.post('/api/work-items', { title: 'Blog week 2', employeeId: 'content_specialist', priority: 'hoog' });
  const id = created.json.item.id;
  const t1 = await owner.c.post(`/api/work-items/${id}/transition`, { to: 'ingepland', version: 1 });
  assert.equal(t1.status, 200);
  assert.equal((await owner.c.post(`/api/work-items/${id}/transition`, { to: 'afgerond', version: 2 })).status, 409);
  const st = await owner.c.get('/api/office/state');
  assert.equal(st.json.employees.find((e) => e.id === 'content_specialist').openWorkItems, 1);
  assert.equal(st.json.externalWritesEnabled, false);
  const ev = await owner.c.get('/api/office/events?after=0&limit=200');
  assert.ok(ev.json.events.some((e) => e.workItemId === id && e.type === 'werkopdracht_status'));
  const audit = await owner.c.get('/api/audit?limit=200');
  const actions = audit.json.entries.map((e) => e.action);
  for (const a of ['auth.setup_completed', 'auth.mfa_enrolled', 'auth.login', 'workitem.created', 'workitem.transition']) assert.ok(actions.includes(a), a);
  assert.equal((await owner.c.get('/api/audit/verify')).json.ok, true);
  assert.equal((await owner.c.post('/api/work-items', { title: 'Xx', employeeId: 'onbekend' })).status, 400);
});

test('rollen: een meekijker leest wel, maar maakt geen opdrachten en ziet geen auditlog', { skip }, async () => {
  const org = (await app.db.query('SELECT id FROM organizations LIMIT 1')).rows[0];
  await app.auth.createUser({ email: 'kijker@example.com', password: PASSWORD, orgId: org.id, role: 'viewer' });
  const { c } = await loginWithNewTotp(app, 'kijker@example.com');
  assert.equal((await c.get('/api/office/state')).status, 200);
  assert.equal((await c.get('/api/work-items')).status, 200);
  assert.equal((await c.post('/api/work-items', { title: 'Mag niet', employeeId: 'seo_specialist' })).status, 403);
  assert.equal((await c.get('/api/audit')).status, 403);
  assert.equal((await c.get('/api/system/status')).status, 403);
  assert.equal((await c.post('/api/iets-anders', {})).status, 403, 'onbekende mutatie vraagt org:manage');
});

test('uitloggen: sessie ingetrokken, cookie gewist; alle sessies beëindigen werkt', { skip }, async () => {
  const s = await loginWithNewTotp(app, 'kijker2@example.com').catch(() => null);
  assert.equal(s, null, 'onbekende gebruiker kan niet inloggen');
  const tmp = client(app.base);
  tmp.cookie = owner.c.cookie; tmp.csrf = owner.c.csrf;
  const out = await tmp.post('/api/auth/logout-all', {});
  assert.equal(out.status, 200); assert.match(out.setCookie, /Max-Age=0/);
  assert.equal((await owner.c.get('/api/office/state')).status, 401, 'alle sessies van de gebruiker zijn ingetrokken');
});
