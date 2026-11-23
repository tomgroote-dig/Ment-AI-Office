// Fase 4 — eenheidstests zonder database: configuratie (Railway), logredactie, headers, wachtwoorden, TOTP, rechten, versleuteling.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { loadConfig, ConfigError, describeConfig } from '../src/server/config.js';
import { createLogger, redact, redactString } from '../src/server/log.js';
import { securityHeaders, clientIp } from '../src/server/http.js';
import { hashPassword, verifyPassword, validatePassword } from '../src/server/auth/passwords.js';
import { hotp, totp, verifyTotp, base32Encode, base32Decode, generateRecoveryCodes, normalizeRecoveryCode, otpauthUri } from '../src/server/auth/totp.js';
import { requiredPermission, permissionsFor, ROLES } from '../src/server/auth/permissions.js';
import { encryptSecret, decryptSecret } from '../src/server/connectors/secrets.js';

const KEY = crypto.randomBytes(32).toString('hex');
const PROD = { NODE_ENV: 'production', DATABASE_URL: 'postgres://u:p@db.railway.internal:5432/railway', SESSION_SECRET: 'x'.repeat(48), APP_URL: 'https://dashboard.mente-essentials.com', CREDENTIALS_ENCRYPTION_KEY: KEY };

// ---------------- Configuratie / Railway ----------------
test('config: productie luistert op 0.0.0.0 en gebruikt PORT van Railway', () => {
  const c = loadConfig({ ...PROD, PORT: '8080' });
  assert.equal(c.mode, 'production'); assert.equal(c.isProd, true);
  assert.equal(c.host, '0.0.0.0'); assert.equal(c.port, 8080);
  assert.equal(c.trustProxy, true); assert.equal(c.mfaRequired, true); assert.equal(c.externalWritesEnabled, false);
});

test('config: Railway-omgeving is altijd productie (demo kan daar niet draaien)', () => {
  assert.throws(() => loadConfig({ RAILWAY_PROJECT_ID: 'p' }), /DATABASE_URL ontbreekt/);
  const c = loadConfig({ ...PROD, NODE_ENV: undefined, RAILWAY_ENVIRONMENT_ID: 'e' });
  assert.equal(c.isProd, true); assert.equal(c.host, '0.0.0.0'); assert.equal(c.mode, 'production');
});

test('config: lokaal (demo) luistert alleen op 127.0.0.1', () => {
  const c = loadConfig({});
  assert.equal(c.mode, 'demo'); assert.equal(c.host, '127.0.0.1'); assert.equal(c.port, 3000);
});

test('config: productie weigert ontbrekende of zwakke instellingen met Nederlandse melding', () => {
  const bad = (env, re) => assert.throws(() => loadConfig(env), (e) => e instanceof ConfigError && re.test(e.message));
  bad({ ...PROD, DATABASE_URL: '' }, /DATABASE_URL ontbreekt/);
  bad({ ...PROD, SESSION_SECRET: 'kort' }, /SESSION_SECRET/);
  bad({ ...PROD, APP_URL: 'http://dashboard.mente-essentials.com' }, /APP_URL moet in productie met https/);
  bad({ ...PROD, CREDENTIALS_ENCRYPTION_KEY: '' }, /CREDENTIALS_ENCRYPTION_KEY ontbreekt/);
  bad({ ...PROD, CREDENTIALS_ENCRYPTION_KEY: 'abc' }, /32 bytes/);
  bad({ ...PROD, WOOCOMMERCE_URL: 'http://mente-essentials.com' }, /WOOCOMMERCE_URL moet met https/);
  bad({ ...PROD, WOOCOMMERCE_URL: 'http://127.0.0.1:9999' }, /WOOCOMMERCE_URL moet met https/); // ook localhost niet in NODE_ENV=production
  bad({ ...PROD, APP_MODE: 'demo' }, /APP_MODE=demo is niet toegestaan/);
});

test('config: MFA is in productie niet uit te schakelen; sync-interval minimaal 15 minuten', () => {
  const c = loadConfig({ ...PROD, MFA_REQUIRED: 'false', WOOCOMMERCE_SYNC_INTERVAL_MINUTES: '1' });
  assert.equal(c.mfaRequired, true);
  assert.equal(c.woo.syncIntervalMinutes, 15);
});

test('config: describeConfig bevat geen geheimen', () => {
  const c = loadConfig({ ...PROD, SETUP_TOKEN: 'geheime-setup-token-123', WOOCOMMERCE_URL: 'https://mente-essentials.com', WOOCOMMERCE_CONSUMER_KEY: 'ck_abc123', WOOCOMMERCE_CONSUMER_SECRET: 'cs_def456' });
  const s = JSON.stringify(describeConfig(c));
  for (const secret of ['x'.repeat(48), KEY, 'geheime-setup-token-123', 'ck_abc123', 'cs_def456', 'u:p@']) assert.ok(!s.includes(secret), `lek: ${secret}`);
});

// ---------------- Logging ----------------
test('log: geheimen en sleutels worden gemaskeerd', () => {
  const lines = [];
  const log = createLogger({ level: 'debug', stream: { write: (l) => lines.push(l) } });
  log.info('test', { password: 'Wachtwoord123!', consumer_secret: 'cs_abcdef', nested: { authorization: 'Basic Y2s6Y3M=', token: 't0k3n' }, url: 'postgres://user:supersecret@host/db', text: 'key ck_1234567890abcdef en Bearer abc.def' });
  const out = lines.join('');
  for (const s of ['Wachtwoord123!', 'cs_abcdef', 'Y2s6Y3M=', 't0k3n', 'supersecret', 'ck_1234567890abcdef', 'abc.def']) assert.ok(!out.includes(s), `lek in log: ${s}`);
  assert.match(redactString('https://x.nl/?consumer_key=ck_aaaa&consumer_secret=cs_bbbb'), /ck_\*|\[verborgen\]|\*\*\*/);
  assert.equal(typeof redact({ a: 1 }).a, 'number');
});

test('log: tellers voor fouten en waarschuwingen worden gedeeld met child-loggers', () => {
  const log = createLogger({ level: 'debug', stream: { write() {} } });
  log.child({ x: 1 }).error('fout'); log.warn('let op');
  assert.equal(log.stats().error, 1); assert.equal(log.stats().warn, 1);
});

// ---------------- HTTP-beveiliging ----------------
test('headers: noindex, CSP en (productie) HSTS', () => {
  const dev = securityHeaders({ isProd: false });
  const prod = securityHeaders({ isProd: true });
  for (const h of [dev, prod]) {
    assert.match(h['X-Robots-Tag'], /noindex/); assert.match(h['X-Robots-Tag'], /nofollow/);
    assert.match(h['Content-Security-Policy'], /frame-ancestors 'none'/);
    assert.match(h['Content-Security-Policy'], /script-src 'self'/);
    assert.equal(h['X-Content-Type-Options'], 'nosniff');
  }
  assert.match(prod['Strict-Transport-Security'], /max-age=\d+/);
  assert.equal(dev['Strict-Transport-Security'], undefined);
});

test('clientIp: X-Forwarded-For alleen vertrouwd achter de proxy', () => {
  const req = { headers: { 'x-forwarded-for': '1.2.3.4, 10.0.0.1' }, socket: { remoteAddress: '10.0.0.2' } };
  assert.equal(clientIp(req, false), '10.0.0.2');
  assert.notEqual(clientIp(req, true), '10.0.0.2');
});

// ---------------- Wachtwoorden ----------------
test('wachtwoorden: scrypt-hash, verificatie en minimale eisen', async () => {
  assert.ok(validatePassword('kort'));
  assert.ok(validatePassword('aaaaaaaaaaaa'));
  assert.equal(validatePassword('Lange-Zin-Met-Cijfers-42'), null);
  const hsh = await hashPassword('Lange-Zin-Met-Cijfers-42');
  assert.match(hsh, /^scrypt\$/);
  assert.ok(!hsh.includes('Lange-Zin'));
  assert.equal(await verifyPassword('Lange-Zin-Met-Cijfers-42', hsh), true);
  assert.equal(await verifyPassword('lange-zin-met-cijfers-42', hsh), false);
  assert.notEqual(await hashPassword('Lange-Zin-Met-Cijfers-42'), hsh); // unieke salt
});

// ---------------- TOTP (RFC 6238 / 4226) ----------------
test('TOTP: officiële testvectoren RFC 4226 en RFC 6238 (SHA-1)', () => {
  const secret = Buffer.from('12345678901234567890');
  const rfc4226 = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  rfc4226.forEach((code, i) => assert.equal(hotp(secret, i), code));
  const b32 = base32Encode(secret);
  assert.deepEqual(base32Decode(b32), secret);
  const vectors = [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']];
  for (const [t, code] of vectors) assert.equal(totp(b32, t * 1000, 8), code);
});

test('TOTP: venster ±1 stap, replay-bescherming, verkeerde code', () => {
  const s = base32Encode(crypto.randomBytes(20));
  const now = Date.now();
  const code = totp(s, now);
  const step = verifyTotp(s, code, { ms: now });
  assert.ok(Number.isInteger(step));
  assert.equal(verifyTotp(s, code, { ms: now, lastUsedStep: step }), null, 'dezelfde code mag niet twee keer werken');
  assert.ok(Number.isInteger(verifyTotp(s, totp(s, now - 30_000), { ms: now })), 'vorige stap toegestaan (klokafwijking)');
  assert.equal(verifyTotp(s, totp(s, now - 120_000), { ms: now }), null, 'oude code geweigerd');
  assert.equal(verifyTotp(s, '000000x', { ms: now }), null);
  assert.match(otpauthUri({ secret: s, account: 'a@b.nl' }), /^otpauth:\/\/totp\/.+secret=.+issuer=/);
});

test('herstelcodes: 10 unieke codes, normalisatie', () => {
  const codes = generateRecoveryCodes();
  assert.equal(codes.length, 10); assert.equal(new Set(codes).size, 10);
  assert.equal(normalizeRecoveryCode(codes[0].toUpperCase().replace('-', ' - ')), normalizeRecoveryCode(codes[0]));
});

// ---------------- Rechten ----------------
test('rechten: rolmodel en routekaart (onbekende mutaties zijn streng)', () => {
  assert.deepEqual(ROLES, ['owner', 'admin', 'analyst', 'viewer']);
  assert.ok(permissionsFor('owner').includes('org:manage'));
  assert.ok(!permissionsFor('admin').includes('org:manage'));
  assert.ok(!permissionsFor('viewer').includes('sync:run'));
  assert.ok(!permissionsFor('analyst').includes('approvals:decide'));
  assert.equal(requiredPermission('GET', '/api/data'), 'data:read');
  assert.equal(requiredPermission('POST', '/api/integrations/woocommerce/sync'), 'sync:run');
  assert.equal(requiredPermission('POST', '/api/recommendations/R1/decision'), 'approvals:decide');
  assert.equal(requiredPermission('GET', '/api/audit'), 'audit:read');
  assert.equal(requiredPermission('POST', '/api/iets-nieuws'), 'settings:write');
  assert.equal(requiredPermission('DELETE', '/api/integrations/woocommerce'), 'settings:write');
  assert.deepEqual(permissionsFor('hacker'), []);
});

// ---------------- Versleuteling van geheimen ----------------
test('geheimen: AES-256-GCM, manipulatie wordt gedetecteerd, verkeerde sleutel faalt', () => {
  const blob = encryptSecret({ consumerSecret: 'cs_geheim' }, KEY);
  assert.ok(!blob.includes('cs_geheim'));
  assert.deepEqual(decryptSecret(blob, KEY), { consumerSecret: 'cs_geheim' });
  const parts = blob.split(':'); parts[3] = Buffer.from('xx' + Buffer.from(parts[3], 'base64').toString('base64')).toString('base64');
  assert.throws(() => decryptSecret(parts.join(':'), KEY));
  assert.throws(() => decryptSecret(blob, crypto.randomBytes(32).toString('hex')));
});
