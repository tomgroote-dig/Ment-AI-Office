// Nagebootst Menté Dashboard voor tests: controleert handtekening, tijdvenster en nonce zoals Office_Api::authorize()
// in de plugin, en geeft gebeurtenissen terug met cursor. Draait alleen lokaal (127.0.0.1).
import http from 'node:http';
import crypto from 'node:crypto';
import { canonical } from '../../src/office/dashboardClient.js';

export async function startFakeDashboard({ keyId, publicKeyB64, events = [], contract = '1.0.0', now = () => Date.now() } = {}) {
  const pub = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(publicKeyB64, 'base64')]), format: 'der', type: 'spki' });
  const seen = new Set();
  const calls = [];
  const state = { events, contract, failNext: null, redirect: false, delayMs: 0, hugeBody: false };
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://x');
    const route = u.searchParams.get('rest_route') || u.pathname.replace(/^\/wp-json/, '');
    const query = {};
    for (const [k, v] of u.searchParams) if (k !== 'rest_route') query[k] = v;
    const h = (n) => req.headers[n] || '';
    calls.push({ method: req.method, route, query, headers: { ...req.headers } });
    const reply = (status, body, extra = {}) => { res.writeHead(status, { 'content-type': 'application/json', 'x-office-contract': state.contract, ...extra }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };
    if (state.delayMs) await new Promise((r) => setTimeout(r, state.delayMs));
    if (state.redirect) { res.writeHead(302, { location: 'http://127.0.0.1:1/elders' }); return res.end(); }
    if (state.failNext) { const s = state.failNext; state.failNext = null; return reply(s, { code: 'office_test' }); }
    const ts = Number(h('x-office-timestamp'));
    const ok = h('x-office-key') === keyId && /^[A-Za-z0-9_-]{16,64}$/.test(h('x-office-nonce')) && Math.abs(Math.floor(now() / 1000) - ts) <= 60
      && crypto.verify(null, Buffer.from(canonical(req.method, route, query, ts, h('x-office-nonce'), '')), pub, Buffer.from(h('x-office-signature'), 'base64'));
    if (!ok) return reply(401, { code: 'office_auth' });
    if (seen.has(h('x-office-nonce'))) return reply(401, { code: 'office_auth' });
    seen.add(h('x-office-nonce'));
    if (state.hugeBody) return reply(200, JSON.stringify({ x: 'a'.repeat(3 * 1024 * 1024) }));
    if (route === '/mente-office/v1/status') return reply(200, { contract: state.contract, readOnly: true });
    if (route === '/mente-office/v1/events') {
      const after = Number(query.after || 0), limit = Number(query.limit || 100);
      const list = state.events.filter((e) => e.seq > after);
      const page = list.slice(0, limit);
      return reply(200, { events: page, next: String(page.length ? page[page.length - 1].seq : after), more: list.length > limit });
    }
    return reply(404, { code: 'rest_no_route' });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${server.address().port}`, calls, state, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) };
}
