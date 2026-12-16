// Optionele Cloudflare Access-laag: tokens worden echt cryptografisch gecontroleerd (RS256, aud, iss, exp).
// Overgenomen uit Menté Dashboard 0.4.0; de app-test draait nu tegen de AI Office-app.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createCfAccessVerifier } from '../src/platform/auth/cfAccess.js';
import { loadConfig } from '../src/platform/config.js';
import { startApp } from './helpers/app.js';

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

test('Cloudflare Access: app weigert elk verzoek zonder geldig token, health blijft bereikbaar', async (t) => {
  assert.throws(() => loadConfig({ CF_ACCESS_AUD: AUD }), /CF_ACCESS_TEAM_DOMAIN/);
  const app = await startApp({ CF_ACCESS_TEAM_DOMAIN: TEAM, CF_ACCESS_AUD: AUD }, { cfFetch: fetchImpl });
  if (!app) return t.skip('Geen PostgreSQL beschikbaar');
  try {
    assert.equal((await fetch(`${app.base}/api/health`)).status, 200);
    for (const p of ['/', '/login', '/api/auth/state', '/js/office.js']) {
      const r = await fetch(app.base + p, { redirect: 'manual' });
      assert.equal(r.status, 403, p);
      assert.match(r.headers.get('x-robots-tag'), /noindex/);
    }
    const forged = await fetch(`${app.base}/api/auth/state`, { headers: { 'cf-access-jwt-assertion': sign({ aud: [AUD], iss: `https://${TEAM}`, exp: now + 60 }, { key: other.privateKey }) } });
    assert.equal(forged.status, 403);
    const ok = await fetch(`${app.base}/api/auth/state`, { headers: { 'cf-access-jwt-assertion': good() } });
    assert.equal(ok.status, 200, 'met geldig Access-token door naar de app (daar gelden de eigen regels)');
    const office = await fetch(`${app.base}/api/office/state`, { headers: { 'cf-access-jwt-assertion': good() } });
    assert.equal(office.status, 401, 'Access alleen is niet genoeg: eigen login met tweede factor blijft verplicht');
  } finally { await app.close(); }
});
