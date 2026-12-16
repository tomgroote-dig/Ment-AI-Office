// Start de AI Office-app op een willekeurige poort met een verse database, en helpt met inloggen inclusief TOTP.
import http from 'node:http';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../../src/platform/config.js';
import { createLogger } from '../../src/platform/log.js';
import { createAuth } from '../../src/platform/auth/service.js';
import { createApp } from '../../src/app.js';
import { totp } from '../../src/platform/auth/totp.js';
import { freshDatabase } from './pg.js';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
export const PASSWORD = 'Lange-Zin-Met-Cijfers-42';

export async function startApp(env = {}, options = {}) {
  const fresh = await freshDatabase();
  if (!fresh) return null;
  const config = loadConfig({ PORT: '0', SETUP_TOKEN: 'installatie-token-voor-tests', CREDENTIALS_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'), SESSION_SECRET: 's'.repeat(40), ...env });
  const log = createLogger({ level: 'error', stream: { write() {} } });
  const auth = createAuth({ db: fresh.db, config, log });
  const server = http.createServer(createApp({ config, log, db: fresh.db, auth, root: ROOT, options }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, db: fresh.db, auth, config, close: async () => { server.closeAllConnections(); await new Promise((r) => server.close(r)); await fresh.cleanup(); } };
}

/** Kleine HTTP-client met cookiebeheer (één sessie). */
export function client(base) {
  let cookie = '';
  let csrf = '';
  async function req(method, p, body, headers = {}) {
    const r = await fetch(base + p, { method, redirect: 'manual', headers: { ...(cookie ? { cookie } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...headers }, body: body !== undefined ? JSON.stringify(body) : undefined });
    const sc = r.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0].endsWith('=') ? '' : sc.split(';')[0];
    const text = await r.text();
    let json = null; try { json = JSON.parse(text); } catch { /* geen JSON */ }
    return { status: r.status, headers: r.headers, json, text, setCookie: sc };
  }
  return {
    get: (p, h) => req('GET', p, undefined, h),
    post: (p, body = {}, h = {}) => req('POST', p, body, { 'x-csrf-token': csrf, ...h }),
    raw: req,
    set csrf(v) { csrf = v; }, get csrf() { return csrf; },
    get cookie() { return cookie; }, set cookie(v) { cookie = v; },
  };
}

/** Installeert de eerste eigenaar, logt in en stelt TOTP in. Geeft { c, secret, recoveryCodes } terug. */
export async function ownerSession(app, email = 'tom@example.com') {
  const c = client(app.base);
  const s = await c.post('/api/setup', { token: 'installatie-token-voor-tests', email, password: PASSWORD, name: 'Tom' });
  if (s.status !== 200) throw new Error(`setup ${s.status} ${s.text}`);
  return loginWithNewTotp(app, email);
}

export async function loginWithNewTotp(app, email) {
  const c = client(app.base);
  const l = await c.post('/api/auth/login', { email, password: PASSWORD });
  if (l.status !== 200 || l.json.mfa !== 'enroll') throw new Error(`login ${l.status} ${l.text}`);
  const st = await c.post('/api/auth/mfa/start', {});
  const secret = st.json.secret.replace(/\s/g, '');
  const e = await c.post('/api/auth/mfa/enroll', { code: totp(secret) });
  if (e.status !== 200) throw new Error(`enroll ${e.status} ${e.text}`);
  const sess = await c.get('/api/session');
  c.csrf = sess.json.csrfToken;
  return { c, secret, recoveryCodes: e.json.recoveryCodes };
}
