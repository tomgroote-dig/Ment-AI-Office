// Optionele Cloudflare Access-laag: tokens worden echt cryptografisch gecontroleerd (RS256, aud, iss, exp).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createCfAccessVerifier } from '../src/server/auth/cfAccess.js';
import { loadConfig } from '../src/server/config.js';
import { createLogger } from '../src/server/log.js';
import { createApp } from '../src/server/app.js';
import { createDemoContext } from '../src/server/contexts/demo.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TEAM = 'mente.cloudflareaccess.com', AUD = 'a'.repeat(64);
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function sign(payload, { key = privateKey, kid = 'k1', alg = 'RS256' } = {}) {
  const head = b64({ alg, kid, typ: 'JWT' }), body = b64(payload);
  return `${head}.${body}.${crypto.sign('RSA-SHA256', Buffer.from(`${head}.${body}`), key).toString('base64url')}`;
}
const now = Math.floor(Date.now() / 1000);
const good = () => sign({ aud: [AUD], iss: `https://${TEAM}`, email: 'eigenaar@mente-essentials.com', sub: 'u1', exp: now + 3600, iat: now, nbf: now - 5 });
let certCalls = 0;
const fetchImpl = async (url) => { certCalls++; assert.equal(url, `https://${TEAM}/cdn-cgi/access/certs`); return { ok: true, status: 200, json: async () => ({ keys: [jwk] }) }; };

test('Cloudflare Access: geldig token geaccepteerd; vervalst, verlopen, verkeerde aud/iss/alg geweigerd', async () => {
  const v = createCfAccessVerifier({ teamDomain: TEAM, aud: AUD, fetchImpl });
  assert.deepEqual(await v.verify(good()), { email: 'eigenaar@mente-essentials.com', sub: 'u1' });
  assert.equal(await v.verify(sign({ aud: [AUD], iss: `https://${TEAM}`, exp: now + 60 }, { key: other.privateKey })), null, 'andere sleutel');
  assert.equal(await v.verify(sign({ aud: [AUD], iss: `https://${TEAM}`, exp: now - 120 })), null, 'verlopen');
  assert.equal(await v.verify(sign({ aud: ['andere-app'], iss: `https://${TEAM}`, exp: now + 60 })), null, 'verkeerde aud');
  assert.equal(await v.verify(sign({ aud: [AUD], iss: 'https://evil.cloudflareaccess.com', exp: now + 60 })), null, 'verkeerde iss');
  assert.equal(await v.verify(sign({ aud: [AUD], iss: `https://${TEAM}`, exp: now + 60 }, { alg: 'none' })), null, 'alg none');
  const t = good(); const [h, p] = t.split('.');
  assert.equal(await v.verify(`${h}.${b64({ aud: [AUD], iss: `https://${TEAM}`, exp: now + 99999, email: 'aanvaller@x' })}.${t.split('.')[2]}`), null, 'gemanipuleerde inhoud');
  assert.equal(await v.verify('rommel'), null); assert.equal(await v.verify(null), null);
  assert.ok(p && certCalls <= 3, 'sleutels worden gecachet');
});

test('Cloudflare Access: app weigert elk verzoek zonder geldig token (ook directe Railway-URL), health blijft bereikbaar', async () => {
  const config = loadConfig({ PORT: '0', CF_ACCESS_TEAM_DOMAIN: TEAM, CF_ACCESS_AUD: AUD, STATE_FILE: path.join(ROOT, '.tmp', 'cf-state.json') });
  assert.throws(() => loadConfig({ CF_ACCESS_AUD: AUD }), /CF_ACCESS_TEAM_DOMAIN/);
  const log = createLogger({ level: 'error', stream: { write() {} } });
  const ctx = createDemoContext({ config, root: ROOT });
  const server = http.createServer(createApp({ config, log, ctx, root: ROOT, options: { cfFetch: fetchImpl } }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await fetch(`${base}/api/health`)).status, 200);
    for (const p of ['/', '/login', '/api/data', '/js/main.js']) {
      const r = await fetch(base + p, { redirect: 'manual' });
      assert.equal(r.status, 403, p);
      assert.match(r.headers.get('x-robots-tag'), /noindex/);
    }
    const forged = await fetch(`${base}/api/session`, { headers: { 'cf-access-jwt-assertion': sign({ aud: [AUD], iss: `https://${TEAM}`, exp: now + 60 }, { key: other.privateKey }), 'x-requested-with': 'mce' } });
    assert.equal(forged.status, 403);
    const ok = await fetch(`${base}/api/session`, { headers: { 'cf-access-jwt-assertion': good(), 'x-requested-with': 'mce' } });
    assert.equal(ok.status, 200, 'met geldig Access-token door naar de app (daar gelden de eigen regels)');
    const cookie = await fetch(`${base}/`, { headers: { cookie: `CF_Authorization=${good()}` } });
    assert.equal(cookie.status, 200);
  } finally { server.closeAllConnections(); await new Promise((r) => server.close(r)); }
});
