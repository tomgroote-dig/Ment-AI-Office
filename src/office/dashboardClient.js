// Client voor de Office-API van het Menté Dashboard (mente-office/v1). Alleen lezen.
//
// Beveiliging:
//  * elke aanvraag is ondertekend met de eigen service-identiteit (Ed25519); de privésleutel verlaat dit proces nooit
//    en verschijnt niet in logs of foutmeldingen;
//  * alleen GET en alleen de routes uit het contract; queryparameters alleen uit de toegestane lijst van de route;
//  * vaste host (DASHBOARD_URL), geen omleidingen (redirect: 'error'), tijdslimiet en maximale antwoordgrootte;
//  * het dashboard moet dezelfde hoofdversie van het contract melden, anders wordt het antwoord niet gebruikt.
// Er bestaat in deze client bewust geen methode om iets te wijzigen: externe wijzigingen lopen uitsluitend via de
// beleidsmotor in het dashboard (zie docs/ARCHITECTUUR.md).
import crypto from 'node:crypto';
import { CONTRACT, CONTRACT_MAJOR } from './contract.js';
import { decodeKey } from '../platform/config.js';

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const QUERY_VALUE = /^[A-Za-z0-9_.:-]{0,64}$/;
const PART = /^[a-z][a-zA-Z0-9_]{0,39}$/;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

export class DashboardError extends Error {
  constructor(message, { status = null, code = 'dashboard_error' } = {}) { super(message); this.name = 'DashboardError'; this.status = status; this.code = code; }
}

export const sha256Hex = (s) => crypto.createHash('sha256').update(s).digest('hex');

/** Canonieke tekst die wordt ondertekend; identiek aan Office_Api::canonical() in het dashboard. */
export function canonical(method, route, query, timestamp, nonce, body = '') {
  const keys = Object.keys(query || {}).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))); // bytegewijs, zoals ksort in PHP
  const q = keys.map((k) => `${k}=${query[k]}`).join('&');
  return [CONTRACT.signing.canonical[0], String(method).toUpperCase(), route, q, String(timestamp), nonce, sha256Hex(body)].join('\n');
}

export function privateKeyFromSeed(seed) {
  const buf = Buffer.isBuffer(seed) ? seed : decodeKey(seed);
  if (!buf || buf.length !== 32) throw new DashboardError('OFFICE_SIGNING_KEY is ongeldig (32 bytes verwacht).', { code: 'config' });
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, buf]), format: 'der', type: 'pkcs8' });
}

export function publicKeyBase64(privateKey) {
  // De laatste 32 bytes van de SPKI-codering zijn de ruwe publieke sleutel.
  return crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
}

export const signCanonical = (text, privateKey) => crypto.sign(null, Buffer.from(text, 'utf8'), privateKey).toString('base64');

const ROUTES = new Map(CONTRACT.routes.map((r) => [r.name, r]));

export function createDashboardClient({ url, keyId, signingKey, restStyle = 'query', timeoutMs = 15000, fetchImpl = fetch, now = () => Date.now(), log = null }) {
  if (!/^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(url || '') && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(url || '')) throw new DashboardError('DASHBOARD_URL is ongeldig.', { code: 'config' });
  if (!/^[a-z0-9]{8}$/.test(keyId || '')) throw new DashboardError('OFFICE_KEY_ID is ongeldig.', { code: 'config' });
  const key = privateKeyFromSeed(signingKey);
  const origin = new URL(url).origin;
  const ns = `/${CONTRACT.namespace}`;

  function buildUrl(route, query) {
    const qs = Object.entries(query).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
    if (restStyle === 'pretty') return `${origin}/wp-json${route}${qs.length ? `?${qs.join('&')}` : ''}`;
    return `${origin}/?rest_route=${encodeURIComponent(route)}${qs.length ? `&${qs.join('&')}` : ''}`;
  }

  /** Leest één route uit het contract. name: status | registry | overview | data | knowledge | proposals | mandates | executions | events. */
  async function get(name, { part = null, query = {} } = {}) {
    const def = ROUTES.get(name);
    if (!def || def.method !== 'GET') throw new DashboardError(`Onbekende of niet-toegestane route: ${name}`, { code: 'route' });
    let p = def.path;
    if (p.includes('{part}')) {
      if (!PART.test(String(part || ''))) throw new DashboardError('Ongeldig onderdeel.', { code: 'route' });
      p = p.replace('{part}', part);
    }
    for (const [k, v] of Object.entries(query)) {
      if (!def.query.includes(k) || typeof v !== 'string' || !QUERY_VALUE.test(v)) throw new DashboardError(`Queryparameter ${k} is niet toegestaan.`, { code: 'route' });
    }
    const route = `${ns}/${p}`;
    const ts = Math.floor(now() / 1000);
    const nonce = crypto.randomBytes(18).toString('base64url'); // 24 tekens, [A-Za-z0-9_-]
    const signature = signCanonical(canonical('GET', route, query, ts, nonce, ''), key);
    const h = CONTRACT.signing.headers;
    let res;
    try {
      res = await fetchImpl(buildUrl(route, query), {
        method: 'GET', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
        headers: { Accept: 'application/json', 'User-Agent': 'Mente-AI-Office/1', [h.key]: keyId, [h.timestamp]: String(ts), [h.nonce]: nonce, [h.signature]: signature },
      });
    } catch (e) {
      throw new DashboardError(e?.name === 'TimeoutError' ? 'Het dashboard reageerde niet op tijd.' : 'Het dashboard is niet bereikbaar.', { code: 'unreachable' });
    }
    const len = Number(res.headers.get('content-length') || 0);
    if (len > MAX_RESPONSE_BYTES) throw new DashboardError('Antwoord van het dashboard is te groot.', { status: res.status, code: 'too_large' });
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_RESPONSE_BYTES) throw new DashboardError('Antwoord van het dashboard is te groot.', { status: res.status, code: 'too_large' });
    let body = null;
    try { body = JSON.parse(buf.toString('utf8')); } catch { /* geen JSON */ }
    if (!res.ok) {
      const code = res.status === 401 || res.status === 403 ? 'unauthorized' : res.status === 429 ? 'rate_limited' : 'http';
      throw new DashboardError(`Dashboard weigerde (${res.status})${body?.code ? `: ${String(body.code).slice(0, 40)}` : ''}.`, { status: res.status, code });
    }
    const version = String(res.headers.get('x-office-contract') || '');
    if (Number(version.split('.')[0]) !== CONTRACT_MAJOR) throw new DashboardError(`Contractversie van het dashboard (${version.slice(0, 20) || 'onbekend'}) past niet bij ${CONTRACT.contract}.`, { status: res.status, code: 'contract' });
    if (body === null || typeof body !== 'object') throw new DashboardError('Ongeldig antwoord van het dashboard.', { status: res.status, code: 'invalid' });
    log?.debug('Office-API gelezen', { event: 'dashboard_read', route: name, status: res.status });
    return body;
  }

  return { get, origin };
}
