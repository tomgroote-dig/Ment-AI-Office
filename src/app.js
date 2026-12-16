// HTTP-applicatie van het AI Office.
// Elke pagina, elk applicatiebestand en elke API-route vereist een ingelogde sessie mét tweede factor, behalve de
// inlogpagina, de healthcheck en robots.txt. Rechten worden per route server-side gecontroleerd (permissions.js).
// Er is geen route die iets buiten het AI Office wijzigt: externe wijzigingen lopen alleen via het dashboard.
// Overgenomen uit Menté Dashboard 0.4.0 (src/server/app.js): headers, herkomstcontrole, CSRF, Cloudflare Access,
// health en verzoeklogging. Niet overgenomen: goedkeuringen, connectoren en adviseur (tweede uitvoeringsroute).
import { makeSend, serveFile, readJson, fail, clientIp, createRateLimiter } from './platform/http.js';
import { createCfAccessVerifier, ACCESS_DENIED_HTML } from './platform/auth/cfAccess.js';
import { requiredPermission } from './platform/auth/permissions.js';
import { AuthError } from './platform/auth/service.js';
import { audit, listAudit, verifyAudit } from './office/audit.js';
import { createWorkItem, transitionWorkItem, listWorkItems, WorkItemError } from './office/workItems.js';
import { officeState, officeEvents } from './office/state.js';
import { CONTRACT } from './office/contract.js';

const PUBLIC_FILES = new Set(['/login', '/login.html', '/css/office.css', '/js/login.js', '/robots.txt', '/favicon.ico']);
const PUBLIC_API = new Set(['/api/auth/login', '/api/auth/logout', '/api/auth/state', '/api/auth/mfa/start', '/api/auth/mfa/enroll', '/api/auth/mfa/verify', '/api/setup']);

export function createApp({ config, log, db, auth, root, startedAt = new Date(), options = {} }) {
  const send = makeSend(config);
  const limiter = options.limiter || createRateLimiter({ windowMs: 60_000, max: 600 });
  const metrics = { requests: 0, errors5xx: 0, errors4xx: 0, slow: 0, authFailures: 0, cfAccessDenied: 0, startedAt: startedAt.toISOString() };
  const appOrigin = config.appUrl ? new URL(config.appUrl).origin : null;
  const dashboardConfigured = !!config.dashboard;

  const originOk = (req) => {
    const origin = req.headers.origin;
    if (!origin) return true; // niet-browserclients; CSRF-token blijft vereist voor sessies
    const expected = appOrigin || `${req.headers['x-forwarded-proto'] || 'http'}://${req.headers.host}`;
    return origin === expected;
  };
  const jsonOnly = (req) => /^application\/json\b/i.test(String(req.headers['content-type'] || ''));
  const actorOf = (ctx) => ({ userId: ctx.user.id, label: `user:${ctx.user.email}` });

  async function health() {
    const out = { status: 'ok', version: config.version, commit: config.commit, checks: {} };
    try { out.checks.database = { status: 'ok', latencyMs: await db.ping() }; } catch { out.checks.database = { status: 'fout' }; out.status = 'degraded'; }
    return out;
  }

  // ---------------- Inloggen, tweede factor en installatie ----------------
  async function authApi(req, res, url, ip) {
    const m = req.method, p = url.pathname;
    const meta = { ip, userAgent: req.headers['user-agent'] };
    if (m !== 'GET') {
      if (!originOk(req)) throw fail(403, 'Ongeldige herkomst van het verzoek.');
      if (!jsonOnly(req)) throw fail(415, 'Alleen JSON-verzoeken.');
    }
    if (m === 'POST' && p === '/api/auth/login') {
      if (limiter(`login:${ip}`, 20)) throw fail(429, 'Te veel inlogpogingen vanaf dit adres. Wacht een minuut.');
      const b = await readJson(req, 10_000);
      try {
        const r = await auth.login({ email: b.email, password: b.password, ...meta });
        return send(req, res, 200, { ok: true, mfa: r.mfa }, undefined, { 'Set-Cookie': r.cookie });
      } catch (e) { if (e instanceof AuthError && e.status === 401) metrics.authFailures++; throw e; }
    }
    if (m === 'POST' && p === '/api/auth/logout') {
      const ctx = await auth.resolve(req);
      if (ctx?.sessionId) {
        if (ctx.mfaVerified && !auth.verifyCsrf(ctx, req.headers['x-csrf-token'])) throw fail(403, 'Ongeldig of ontbrekend CSRF-token.');
        await auth.logout(ctx.sessionId);
      }
      return send(req, res, 200, { ok: true }, undefined, { 'Set-Cookie': auth.clearCookie() });
    }
    if (m === 'GET' && p === '/api/auth/state') {
      const ctx = await auth.resolve(req);
      return send(req, res, 200, ctx ? { loggedIn: true, mfa: ctx.mfaState } : { loggedIn: false, setup: !!config.setupToken && await auth.needsSetup() });
    }
    if (p.startsWith('/api/auth/mfa/') && m === 'POST') {
      const ctx = await auth.resolve(req);
      if (!ctx) throw fail(401, 'Log eerst in met je wachtwoord.');
      if (limiter(`mfa:${ip}`, 30)) throw fail(429, 'Te veel pogingen. Wacht een minuut.');
      const b = await readJson(req, 10_000);
      if (p === '/api/auth/mfa/start') return send(req, res, 200, await auth.mfaStart(ctx));
      if (p === '/api/auth/mfa/enroll') {
        const r = await auth.mfaEnroll(ctx, b.code, meta);
        await audit(db, { actor: `user:${ctx.user.email}`, action: 'auth.mfa_enrolled', subject: ctx.user.id });
        return send(req, res, 200, { ok: true, recoveryCodes: r.recoveryCodes }, undefined, { 'Set-Cookie': r.cookie });
      }
      if (p === '/api/auth/mfa/verify') {
        const r = await auth.mfaVerify(ctx, { code: b.code, recoveryCode: b.recoveryCode }, meta);
        await audit(db, { actor: `user:${ctx.user.email}`, action: 'auth.login', subject: ctx.user.id, details: { recoveryCode: !!b.recoveryCode } });
        return send(req, res, 200, { ok: true }, undefined, { 'Set-Cookie': r.cookie });
      }
    }
    if (m === 'POST' && p === '/api/setup') {
      if (limiter(`setup:${ip}`, 10)) throw fail(429, 'Te veel pogingen. Wacht een minuut.');
      const b = await readJson(req, 10_000);
      const r = await auth.setup({ token: b.token, email: b.email, password: b.password, name: b.name });
      await audit(db, { actor: 'system:setup', action: 'auth.setup_completed', subject: r.userId });
      return send(req, res, 200, { ok: true, next: 'Log nu in en stel tweestapsverificatie in.' });
    }
    throw fail(404, 'Onbekend pad');
  }

  // ---------------- Kantoor-API (sessie mét tweede factor) ----------------
  async function api(req, url, ctx) {
    const m = req.method, p = url.pathname;
    const seg = p.split('/').filter(Boolean);
    if (m === 'GET' && p === '/api/session') {
      return { user: { name: ctx.user.name, email: ctx.user.email }, organization: { name: ctx.org.name }, role: ctx.role, permissions: ctx.permissions, csrfToken: ctx.csrfToken, externalWritesEnabled: false };
    }
    if (m === 'POST' && p === '/api/auth/logout-all') {
      await auth.logoutAll(ctx.user.id);
      await audit(db, { actor: `user:${ctx.user.email}`, action: 'auth.logout_all', subject: ctx.user.id });
      return { __cookie: auth.clearCookie(), ok: true };
    }
    if (m === 'GET' && p === '/api/office/state') return officeState(db, { dashboardConfigured });
    if (m === 'GET' && p === '/api/office/events') return officeEvents(db, { after: url.searchParams.get('after') || 0, limit: url.searchParams.get('limit') || 50 });
    if (m === 'GET' && p === '/api/work-items') return { items: await listWorkItems(db, { status: url.searchParams.get('status') || null }) };
    if (m === 'POST' && p === '/api/work-items') return { item: await createWorkItem(db, await readJson(req, 20_000), actorOf(ctx)) };
    if (m === 'POST' && seg.length === 4 && seg[1] === 'work-items' && seg[3] === 'transition') {
      const b = await readJson(req, 2_000);
      return { item: await transitionWorkItem(db, seg[2], { to: b.to, version: b.version }, actorOf(ctx)) };
    }
    if (m === 'GET' && p === '/api/audit') return { entries: await listAudit(db, { limit: url.searchParams.get('limit'), before: url.searchParams.get('before') }) };
    if (m === 'GET' && p === '/api/audit/verify') return verifyAudit(db);
    if (m === 'GET' && p === '/api/system/status') {
      const h = await health();
      const mig = (await db.query('SELECT max(version) AS v, count(*)::int AS n FROM schema_migrations').catch(() => ({ rows: [{}] }))).rows[0];
      const ls = log.stats();
      return { ...h, node: process.version, uptimeSeconds: Math.round(process.uptime()), memoryMb: Math.round(process.memoryUsage().rss / 1048576), startedAt: metrics.startedAt, migrations: mig,
        requests: metrics.requests, errors5xx: metrics.errors5xx, errors4xx: metrics.errors4xx, slowRequests: metrics.slow, authFailures: metrics.authFailures, cfAccessDenied: metrics.cfAccessDenied,
        logErrors: ls.error, logWarnings: ls.warn, recentProblems: ls.recent, contract: CONTRACT.contract, dashboardConfigured, cloudflareAccess: !!config.cfAccess, externalWritesEnabled: false };
    }
    throw fail(404, 'Onbekend API-pad');
  }

  // ---------------- Verzoekafhandeling ----------------
  const cfAccess = config.cfAccess ? createCfAccessVerifier({ ...config.cfAccess, log, fetchImpl: options.cfFetch || fetch }) : null;
  return async function handler(req, res) {
    const t0 = process.hrtime.bigint();
    let url;
    try { url = new URL(req.url, 'http://localhost'); } catch { return send(req, res, 400, { error: 'Ongeldig pad' }); }
    const ip = clientIp(req, config.trustProxy);
    let ctx = null;
    metrics.requests++;
    res.on('finish', () => {
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      if (res.statusCode >= 500) metrics.errors5xx++; else if (res.statusCode >= 400) metrics.errors4xx++;
      const slow = ms > config.slowRequestMs;
      if (slow) metrics.slow++;
      if (url.pathname.startsWith('/api/') || res.statusCode >= 400 || slow) {
        log[slow || res.statusCode >= 500 ? 'warn' : 'info']('request', { event: 'http', method: req.method, path: url.pathname, status: res.statusCode, ms: Math.round(ms), slow, userId: ctx?.user?.id || null });
      }
    });
    try {
      if (config.isProd && config.trustProxy && req.headers['x-forwarded-proto'] === 'http' && url.pathname !== '/api/health') {
        res.writeHead(308, { Location: `${config.appUrl || `https://${req.headers.host}`}${url.pathname}${url.search}` }); return res.end();
      }
      if (url.pathname === '/api/health') { const h = await health(); return send(req, res, h.status === 'ok' ? 200 : 503, { status: h.status }); }
      if (cfAccess) { // optionele Cloudflare Access-laag: zonder geldig Access-token geen enkele pagina of API
        const id = await cfAccess.verify(cfAccess.tokenFrom(req));
        if (!id) {
          metrics.cfAccessDenied++;
          if (url.pathname.startsWith('/api/')) return send(req, res, 403, { error: 'Toegang geweigerd.' });
          return send(req, res, 403, ACCESS_DENIED_HTML, 'text/html; charset=utf-8');
        }
      }
      if (url.pathname === '/robots.txt') return send(req, res, 200, 'User-agent: *\nDisallow: /\n', 'text/plain; charset=utf-8');

      if (url.pathname.startsWith('/api/')) {
        if (limiter(`api:${ip}`)) return send(req, res, 429, { error: 'Te veel verzoeken, probeer het zo opnieuw.' });
        if (PUBLIC_API.has(url.pathname)) return await authApi(req, res, url, ip);
        ctx = await auth.resolve(req);
        if (!ctx) return send(req, res, 401, { error: 'Niet ingelogd' });
        if (!ctx.mfaVerified) return send(req, res, 401, { error: 'Tweede verificatiestap vereist', mfa: ctx.mfaState });
        const method = req.method;
        if (method !== 'GET' && method !== 'HEAD') {
          if (!originOk(req)) return send(req, res, 403, { error: 'Ongeldige herkomst van het verzoek.' });
          if (!auth.verifyCsrf(ctx, req.headers['x-csrf-token'])) return send(req, res, 403, { error: 'Ongeldig of ontbrekend CSRF-token.' });
          if (!jsonOnly(req)) return send(req, res, 415, { error: 'Alleen JSON-verzoeken.' });
        }
        const perm = requiredPermission(method, url.pathname);
        if (!ctx.permissions.includes(perm)) return send(req, res, 403, { error: 'Niet bevoegd voor deze actie.' });
        const out = await api(req, url, ctx);
        if (out && out.__cookie) { const { __cookie, ...rest } = out; return send(req, res, 200, rest, undefined, { 'Set-Cookie': __cookie }); }
        return send(req, res, 200, out);
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') return send(req, res, 405, { error: 'Methode niet toegestaan' });
      if (url.pathname === '/login') return serveFile(send, req, res, root, '/login.html');
      if (!PUBLIC_FILES.has(url.pathname)) {
        ctx = await auth.resolve(req);
        if (!ctx || !ctx.mfaVerified) {
          if (url.pathname === '/' || url.pathname.endsWith('.html')) { res.writeHead(302, { Location: '/login', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' }); return res.end(); }
          return send(req, res, 401, 'Niet ingelogd', 'text/plain; charset=utf-8');
        }
      }
      return serveFile(send, req, res, root, url.pathname);
    } catch (err) {
      const status = err instanceof WorkItemError || err instanceof AuthError ? err.status : err.status || 500;
      if (status === 500) log.error('Onverwachte serverfout', { event: 'http_error', path: url.pathname, error: err });
      return send(req, res, status, { error: status === 500 ? 'Interne fout' : err.message, ...(err.retryAfter ? { retryAfter: err.retryAfter } : {}) }, undefined, err.retryAfter ? { 'Retry-After': String(err.retryAfter) } : {});
    }
  };
}
