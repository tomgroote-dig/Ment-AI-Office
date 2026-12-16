// De client voor de Office-API: ondertekent elke aanvraag, leest alleen, volgt geen omleidingen, weigert vreemde
// contractversies en lekt de privésleutel nergens.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createDashboardClient, privateKeyFromSeed, publicKeyBase64, DashboardError } from '../src/office/dashboardClient.js';
import { startFakeDashboard } from './helpers/fake-dashboard.js';

const seed = crypto.randomBytes(32);
const SEED_B64 = seed.toString('base64');
const PUB = publicKeyBase64(privateKeyFromSeed(seed));
const KEY_ID = 'k3y1d0aa';

async function setup(opts = {}) {
  const fake = await startFakeDashboard({ keyId: KEY_ID, publicKeyB64: PUB, ...opts });
  const client = createDashboardClient({ url: fake.url, keyId: KEY_ID, signingKey: SEED_B64, timeoutMs: 2000 });
  return { fake, client };
}

test('client: ondertekend verzoek wordt geaccepteerd; elke nonce is uniek; privésleutel staat nergens in het verzoek', async () => {
  const { fake, client } = await setup();
  try {
    const s = await client.get('status');
    assert.equal(s.readOnly, true);
    await client.get('status');
    assert.equal(fake.calls.length, 2);
    assert.notEqual(fake.calls[0].headers['x-office-nonce'], fake.calls[1].headers['x-office-nonce']);
    const raw = JSON.stringify(fake.calls);
    assert.ok(!raw.includes(SEED_B64) && !raw.includes(seed.toString('hex')), 'geen privésleutel in headers of URL');
    assert.equal(fake.calls[0].method, 'GET');
    assert.equal(fake.calls[0].route, '/mente-office/v1/status');
  } finally { await fake.close(); }
});

test('client: andere sleutel of ander sleutel-ID wordt door het dashboard geweigerd', async () => {
  const { fake } = await setup();
  try {
    const wrong = createDashboardClient({ url: fake.url, keyId: KEY_ID, signingKey: crypto.randomBytes(32).toString('base64') });
    await assert.rejects(wrong.get('status'), (e) => e instanceof DashboardError && e.code === 'unauthorized');
    const wrongId = createDashboardClient({ url: fake.url, keyId: 'anders00', signingKey: SEED_B64 });
    await assert.rejects(wrongId.get('status'), (e) => e.code === 'unauthorized');
  } finally { await fake.close(); }
});

test('client: alleen routes en queryparameters uit het contract; geen schrijfmethode', async () => {
  const { fake, client } = await setup();
  try {
    await assert.rejects(client.get('approve'), /niet-toegestane route/);
    await assert.rejects(client.get('events', { query: { after: '1', evil: 'x' } }), /niet toegestaan/);
    await assert.rejects(client.get('events', { query: { after: '1&limit=9999' } }), /niet toegestaan/);
    await assert.rejects(client.get('data', { part: '../../wp-admin' }), /Ongeldig onderdeel/);
    assert.deepEqual(Object.keys(client).sort(), ['get', 'origin'], 'de client heeft geen methode om te schrijven');
    assert.equal(fake.calls.length, 0, 'ongeldige verzoeken verlaten het proces niet');
  } finally { await fake.close(); }
});

test('client: geen omleidingen, tijdslimiet, maximale grootte, verkeerde contractversie', async () => {
  const { fake, client } = await setup();
  try {
    fake.state.redirect = true;
    await assert.rejects(client.get('status'), (e) => e.code === 'unreachable');
    fake.state.redirect = false;
    fake.state.hugeBody = true;
    await assert.rejects(client.get('status'), (e) => e.code === 'too_large');
    fake.state.hugeBody = false;
    fake.state.contract = '2.0.0';
    await assert.rejects(client.get('status'), (e) => e.code === 'contract');
    fake.state.contract = '1.0.0';
    fake.state.failNext = 429;
    await assert.rejects(client.get('status'), (e) => e.code === 'rate_limited' && e.status === 429);
    fake.state.delayMs = 2500;
    await assert.rejects(client.get('status'), (e) => e.code === 'unreachable' && /op tijd/.test(e.message));
  } finally { await fake.close(); }
});

test('client: alleen https (of lokaal voor tests) en geldige sleutelgegevens', () => {
  assert.throws(() => createDashboardClient({ url: 'http://mente-essentials.com', keyId: KEY_ID, signingKey: SEED_B64 }), /DASHBOARD_URL/);
  assert.throws(() => createDashboardClient({ url: 'https://mente-essentials.com/pad', keyId: KEY_ID, signingKey: SEED_B64 }), /DASHBOARD_URL/);
  assert.throws(() => createDashboardClient({ url: 'https://mente-essentials.com', keyId: 'X', signingKey: SEED_B64 }), /OFFICE_KEY_ID/);
  assert.throws(() => createDashboardClient({ url: 'https://mente-essentials.com', keyId: KEY_ID, signingKey: 'kort' }), /OFFICE_SIGNING_KEY/);
  const c = createDashboardClient({ url: 'https://mente-essentials.com', keyId: KEY_ID, signingKey: SEED_B64 });
  assert.equal(c.origin, 'https://mente-essentials.com');
});
