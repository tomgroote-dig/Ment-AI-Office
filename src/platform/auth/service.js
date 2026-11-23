// Authenticatie: login, sessies (server-side opgeslagen, alleen hash van het token), CSRF-tokens,
// bescherming tegen brute-force, eerste installatie (setup) en API-tokens voor de toekomstige mobiele app.
import crypto from 'node:crypto';
import { hashPassword, verifyPassword, burnPasswordCheck, validatePassword } from './passwords.js';
import { permissionsFor, ROLES } from './permissions.js';
import { generateSecret, verifyTotp, otpauthUri, generateRecoveryCodes, normalizeRecoveryCode } from './totp.js';
import { encryptSecret, decryptSecret } from '../connectors/secrets.js';

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;
const MAX_FAILURES = 5;
export const SESSION_TOUCH_MS = 5 * 60 * 1000;

export class AuthError extends Error { constructor(status, message, extra = {}) { super(message); this.status = status; Object.assign(this, extra); } }

export function createAuth({ db, config, log }) {
  const secret = config.sessionSecret || 'alleen-voor-lokale-ontwikkeling-niet-in-productie-gebruiken';
  const hmac = (data) => crypto.createHmac('sha256', secret).update(data).digest('base64url');
  const idleMs = config.sessionIdleHours * 3600e3, absMs = config.sessionAbsoluteDays * 86400e3;
  const cookieName = config.isProd ? '__Host-mente_sid' : 'mente_sid';
  const ipKey = (ip) => `ip:${hmac(`ip:${ip}`).slice(0, 32)}`;
  const emailKey = (email) => `email:${hmac(`email:${email.toLowerCase()}`).slice(0, 32)}`;
  const csrfFor = (sessionId) => hmac(`csrf:${sessionId}`);
  const mfaRequired = config.mfaRequired;
  const encKey = config.credentialsKey || crypto.createHash('sha256').update(`dev-only:${secret}`).digest('hex');

  function cookie(token, maxAgeSec) {
    const parts = [`${cookieName}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAgeSec}`];
    if (config.isProd) parts.push('Secure');
    return parts.join('; ');
  }
  const clearCookie = () => cookie('', 0);
  function readCookie(header = '') {
    for (const part of header.split(';')) { const [k, ...v] = part.trim().split('='); if (k === cookieName) return v.join('='); }
    return null;
  }

  async function isLocked(keys) {
    const r = await db.query('SELECT key, locked_until FROM login_throttle WHERE key = ANY($1) AND locked_until > now()', [keys]);
    if (!r.rows.length) return null;
    const until = Math.max(...r.rows.map((x) => new Date(x.locked_until).getTime()));
    return Math.max(1, Math.ceil((until - Date.now()) / 60000));
  }

  async function recordFailure(keys) {
    for (const key of keys) {
      await db.query(`
        INSERT INTO login_throttle (key, failures, first_failure_at) VALUES ($1, 1, now())
        ON CONFLICT (key) DO UPDATE SET
          failures = CASE WHEN login_throttle.first_failure_at < now() - interval '1 hour' THEN 1 ELSE login_throttle.failures + 1 END,
          first_failure_at = CASE WHEN login_throttle.first_failure_at < now() - interval '1 hour' THEN now() ELSE login_throttle.first_failure_at END,
          locked_until = CASE WHEN (CASE WHEN login_throttle.first_failure_at < now() - interval '1 hour' THEN 1 ELSE login_throttle.failures + 1 END) >= ${MAX_FAILURES}
            THEN now() + least(interval '30 minutes', interval '1 minute' * power(2, (login_throttle.failures + 1 - ${MAX_FAILURES})))
            ELSE NULL END`, [key]);
    }
  }

  async function createSession({ userId, orgId, ip, userAgent, mfaVerified = false }) {
    const token = crypto.randomBytes(32).toString('base64url');
    const r = await db.query(`INSERT INTO sessions (user_id, organization_id, token_hash, idle_expires_at, absolute_expires_at, user_agent, ip_hash, mfa_verified)
      VALUES ($1, $2, $3, now() + ($4 || ' milliseconds')::interval, now() + ($5 || ' milliseconds')::interval, $6, $7, $8) RETURNING id`,
    [userId, orgId, sha256(token), String(idleMs), String(absMs), String(userAgent || '').slice(0, 200), ipKey(ip || ''), mfaVerified]);
    return { token, sessionId: r.rows[0].id, cookie: cookie(token, Math.floor(absMs / 1000)) };
  }

  async function login({ email, password, ip, userAgent }) {
    email = String(email || '').trim().toLowerCase();
    if (!EMAIL.test(email) || typeof password !== 'string' || !password) throw new AuthError(400, 'Vul een geldig e-mailadres en wachtwoord in.');
    const keys = [ipKey(ip || ''), emailKey(email)];
    const lockedMin = await isLocked(keys);
    if (lockedMin) {
      log?.warn('Login geblokkeerd door te veel pogingen', { event: 'auth_locked', key: keys[1].slice(0, 14) });
      throw new AuthError(429, `Te veel mislukte inlogpogingen. Probeer het over ${lockedMin} ${lockedMin === 1 ? 'minuut' : 'minuten'} opnieuw.`, { retryAfter: lockedMin * 60 });
    }
    const u = (await db.query('SELECT id, email, display_name, password_hash, disabled_at FROM users WHERE lower(email) = $1', [email])).rows[0];
    const ok = u && !u.disabled_at && u.password_hash ? await verifyPassword(password, u.password_hash) : await burnPasswordCheck(password);
    if (!ok) {
      await recordFailure(keys);
      log?.warn('Mislukte login', { event: 'auth_failed', key: keys[1].slice(0, 14) });
      throw new AuthError(401, 'E-mailadres of wachtwoord onjuist.');
    }
    const m = (await db.query(`SELECT m.role, o.id, o.name, o.slug FROM memberships m JOIN organizations o ON o.id = m.organization_id
      WHERE m.user_id = $1 AND o.status = 'active' ORDER BY m.created_at LIMIT 1`, [u.id])).rows[0];
    if (!m) throw new AuthError(403, 'Je account is niet gekoppeld aan een actieve organisatie.');
    await db.query('DELETE FROM login_throttle WHERE key = ANY($1)', [keys]);
    await db.query('UPDATE users SET last_login_at = now() WHERE id = $1', [u.id]);
    const enrolled = (await db.query('SELECT 1 FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL', [u.id])).rowCount > 0;
    const mfa = enrolled ? 'verify' : mfaRequired ? 'enroll' : 'none';
    const s = await createSession({ userId: u.id, orgId: m.id, ip, userAgent, mfaVerified: mfa === 'none' });
    log?.info('Wachtwoord geverifieerd', { event: 'auth_password_ok', userId: u.id, orgId: m.id, mfa });
    return { ...s, mfa, csrfToken: csrfFor(s.sessionId), user: { id: u.id, email: u.email, name: u.display_name }, organization: { id: m.id, name: m.name, slug: m.slug }, role: m.role };
  }

  /** Bepaalt de ingelogde gebruiker uit cookie (browser) of Bearer-token (mobiele app). Geeft null als niet ingelogd. */
  async function resolve(req) {
    const auth = req.headers.authorization || '';
    if (auth.startsWith('Bearer mdt_')) return resolveApiToken(auth.slice(7));
    const token = readCookie(req.headers.cookie);
    if (!token || token.length < 20) return null;
    const r = await db.query(`SELECT s.id, s.user_id, s.organization_id, s.last_seen_at, s.absolute_expires_at, s.mfa_verified, u.email, u.display_name, m.role, o.name AS org_name, o.slug,
        EXISTS (SELECT 1 FROM mfa_factors f WHERE f.user_id = s.user_id AND f.confirmed_at IS NOT NULL) AS mfa_enrolled
      FROM sessions s JOIN users u ON u.id = s.user_id
      JOIN memberships m ON m.user_id = s.user_id AND m.organization_id = s.organization_id
      JOIN organizations o ON o.id = s.organization_id
      WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.idle_expires_at > now() AND s.absolute_expires_at > now()
        AND u.disabled_at IS NULL AND o.status = 'active'`, [sha256(token)]);
    const s = r.rows[0];
    if (!s) return null;
    if (Date.now() - new Date(s.last_seen_at).getTime() > SESSION_TOUCH_MS) {
      await db.query(`UPDATE sessions SET last_seen_at = now(), idle_expires_at = least(now() + ($2 || ' milliseconds')::interval, absolute_expires_at) WHERE id = $1`, [s.id, String(idleMs)]);
    }
    const mfaVerified = s.mfa_verified || (!mfaRequired && !s.mfa_enrolled);
    return { via: 'cookie', sessionId: s.id, csrfToken: csrfFor(s.id), mfaVerified, mfaState: mfaVerified ? 'ok' : s.mfa_enrolled ? 'verify' : 'enroll',
      user: { id: s.user_id, email: s.email, name: s.display_name }, org: { id: s.organization_id, name: s.org_name, slug: s.slug }, role: s.role, permissions: permissionsFor(s.role) };
  }

  async function resolveApiToken(token) {
    const r = await db.query(`SELECT t.id, t.user_id, t.organization_id, t.scopes, u.email, u.display_name, m.role, o.name AS org_name, o.slug
      FROM api_tokens t JOIN users u ON u.id = t.user_id JOIN memberships m ON m.user_id = t.user_id AND m.organization_id = t.organization_id
      JOIN organizations o ON o.id = t.organization_id
      WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now()) AND u.disabled_at IS NULL AND o.status = 'active'`, [sha256(token)]);
    const t = r.rows[0];
    if (!t) return null;
    db.query('UPDATE api_tokens SET last_used_at = now() WHERE id = $1', [t.id]).catch(() => {});
    const scopes = Array.isArray(t.scopes) ? t.scopes : String(t.scopes).replace(/[{}]/g, '').split(',').filter(Boolean);
    return { via: 'token', tokenId: t.id, mfaVerified: true, mfaState: 'ok', user: { id: t.user_id, email: t.email, name: t.display_name }, org: { id: t.organization_id, name: t.org_name, slug: t.slug }, role: t.role, permissions: permissionsFor(t.role).filter((p) => scopes.includes(p)) };
  }

  async function createApiToken({ userId, orgId, name, scopes = ['data:read'], days = 90 }) {
    const token = `mdt_${crypto.randomBytes(32).toString('base64url')}`;
    await db.query(`INSERT INTO api_tokens (user_id, organization_id, name, token_hash, scopes, expires_at) VALUES ($1, $2, $3, $4, $5, now() + ($6 || ' days')::interval)`,
      [userId, orgId, name, sha256(token), scopes, String(days)]);
    return token; // wordt alleen nu getoond; daarna is alleen de hash bekend
  }

  // ---------------- Tweefactorauthenticatie (TOTP) ----------------
  const rcHash = (code) => hmac(`rc:${normalizeRecoveryCode(code)}`);

  async function upgradeSession(ctx, meta) {
    const s = await createSession({ userId: ctx.user.id, orgId: ctx.org.id, ip: meta?.ip, userAgent: meta?.userAgent, mfaVerified: true });
    await logout(ctx.sessionId); // nieuw token na de tweede factor (voorkomt sessiefixatie)
    return { cookie: s.cookie, csrfToken: csrfFor(s.sessionId) };
  }

  async function mfaStart(ctx) {
    if (ctx.mfaState !== 'enroll') throw new AuthError(400, 'Tweefactorauthenticatie is al ingesteld.');
    const secret = generateSecret();
    await db.query('DELETE FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NULL', [ctx.user.id]);
    await db.query(`INSERT INTO mfa_factors (user_id, type, secret_enc) VALUES ($1, 'totp', $2)`, [ctx.user.id, encryptSecret({ secret }, encKey)]);
    return { secret: secret.match(/.{1,4}/g).join(' '), uri: otpauthUri({ secret, account: ctx.user.email }) };
  }

  async function guardMfaAttempts(userId) {
    const key = `mfa:${hmac(`mfa:${userId}`).slice(0, 32)}`;
    const locked = await isLocked([key]);
    if (locked) throw new AuthError(429, `Te veel onjuiste codes. Probeer het over ${locked} ${locked === 1 ? 'minuut' : 'minuten'} opnieuw.`);
    return key;
  }

  async function mfaEnroll(ctx, code, meta) {
    if (ctx.mfaState !== 'enroll') throw new AuthError(400, 'Tweefactorauthenticatie is al ingesteld.');
    const key = await guardMfaAttempts(ctx.user.id);
    const f = (await db.query('SELECT id, secret_enc FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NULL ORDER BY created_at DESC LIMIT 1', [ctx.user.id])).rows[0];
    if (!f) throw new AuthError(400, 'Start eerst het instellen van tweefactorauthenticatie.');
    const step = verifyTotp(decryptSecret(f.secret_enc, encKey).secret, code);
    if (step === null) { await recordFailure([key]); throw new AuthError(401, 'De code klopt niet. Controleer de tijd op je telefoon en probeer de nieuwste code.'); }
    const codes = generateRecoveryCodes(10);
    await db.tx(async (q) => {
      await q.query('UPDATE mfa_factors SET confirmed_at = now(), last_used_step = $2 WHERE id = $1', [f.id, step]);
      await q.query('DELETE FROM mfa_recovery_codes WHERE user_id = $1', [ctx.user.id]);
      for (const c of codes) await q.query('INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1, $2)', [ctx.user.id, rcHash(c)]);
      await q.query('DELETE FROM login_throttle WHERE key = $1', [key]);
    });
    log?.info('Tweefactorauthenticatie ingesteld', { event: 'mfa_enrolled', userId: ctx.user.id });
    return { recoveryCodes: codes, ...(await upgradeSession(ctx, meta)) };
  }

  async function mfaVerify(ctx, { code, recoveryCode }, meta) {
    if (ctx.mfaState !== 'verify') throw new AuthError(400, 'Er is geen tweede stap nodig.');
    const key = await guardMfaAttempts(ctx.user.id);
    let ok = false;
    if (recoveryCode) {
      const r = await db.query('UPDATE mfa_recovery_codes SET used_at = now() WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL RETURNING id', [ctx.user.id, rcHash(recoveryCode)]);
      ok = r.rowCount === 1;
      if (ok) log?.warn('Herstelcode gebruikt', { event: 'mfa_recovery_used', userId: ctx.user.id });
    } else {
      const f = (await db.query('SELECT id, secret_enc, last_used_step FROM mfa_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL', [ctx.user.id])).rows[0];
      const step = f ? verifyTotp(decryptSecret(f.secret_enc, encKey).secret, code, { lastUsedStep: f.last_used_step === null ? null : Number(f.last_used_step) }) : null;
      if (step !== null) { await db.query('UPDATE mfa_factors SET last_used_step = $2 WHERE id = $1', [f.id, step]); ok = true; }
    }
    if (!ok) { await recordFailure([key]); log?.warn('Onjuiste tweede factor', { event: 'mfa_failed', userId: ctx.user.id }); throw new AuthError(401, 'De code klopt niet of is al gebruikt.'); }
    await db.query('DELETE FROM login_throttle WHERE key = $1', [key]);
    log?.info('Ingelogd met tweede factor', { event: 'auth_login', userId: ctx.user.id, orgId: ctx.org.id });
    return upgradeSession(ctx, meta);
  }

  /** Beheer (CLI): tweede factor resetten als een gebruiker telefoon én herstelcodes kwijt is. Trekt alle sessies in. */
  async function resetMfa(userId) {
    await db.query('DELETE FROM mfa_factors WHERE user_id = $1', [userId]);
    await db.query('DELETE FROM mfa_recovery_codes WHERE user_id = $1', [userId]);
    await logoutAll(userId);
  }

  const logout = (sessionId) => db.query('UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL', [sessionId]);
  const logoutAll = (userId) => db.query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [userId]);
  const verifyCsrf = (ctx, header) => {
    if (!ctx || ctx.via !== 'cookie') return ctx?.via === 'token';
    const a = Buffer.from(String(header || '')), b = Buffer.from(ctx.csrfToken);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  };

  async function needsSetup() { return Number((await db.query('SELECT count(*)::int AS n FROM users')).rows[0].n) === 0; }

  /** Eenmalige installatie: maakt de eerste organisatie en eigenaar aan. Alleen mogelijk met SETUP_TOKEN en zolang er geen gebruikers zijn. */
  async function setup({ token, email, password, name }) {
    if (!config.setupToken) throw new AuthError(404, 'Installatie is niet ingeschakeld.');
    const a = Buffer.from(String(token || '')), b = Buffer.from(config.setupToken);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw new AuthError(403, 'De installatiecode is onjuist.');
    email = String(email || '').trim().toLowerCase();
    if (!EMAIL.test(email)) throw new AuthError(400, 'Vul een geldig e-mailadres in.');
    const pwErr = validatePassword(password, { email });
    if (pwErr) throw new AuthError(400, pwErr);
    const hash = await hashPassword(password);
    return db.tx(async (q) => {
      await q.query('LOCK TABLE users IN EXCLUSIVE MODE');
      if (Number((await q.query('SELECT count(*)::int AS n FROM users')).rows[0].n) > 0) throw new AuthError(410, 'De installatie is al voltooid.');
      const org = (await q.query(`INSERT INTO organizations (slug, name) VALUES ($1, $2) ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name RETURNING id`, [config.bootstrapOrgSlug, config.bootstrapOrgName])).rows[0];
      const user = (await q.query('INSERT INTO users (email, display_name, password_hash) VALUES ($1, $2, $3) RETURNING id', [email, String(name || '').slice(0, 80) || null, hash])).rows[0];
      await q.query(`INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, 'owner')`, [org.id, user.id]);
      log?.info('Installatie voltooid: eerste organisatie en eigenaar aangemaakt', { event: 'setup_complete', orgId: org.id, userId: user.id });
      return { orgId: org.id, userId: user.id };
    });
  }

  /** Voor beheerscripts/tests: gebruiker met lidmaatschap aanmaken. */
  async function createUser({ email, password, orgId, role = 'viewer', name = null }) {
    if (!ROLES.includes(role)) throw new AuthError(400, `Onbekende rol. Kies uit: ${ROLES.join(', ')}.`);
    const existing = (await db.query('SELECT id FROM users WHERE lower(email) = lower($1)', [email])).rows[0];
    let id = existing?.id;
    if (!id) {
      const pwErr = validatePassword(password, { email });
      if (pwErr) throw new AuthError(400, pwErr);
      const hash = await hashPassword(password);
      id = (await db.query('INSERT INTO users (email, display_name, password_hash) VALUES ($1, $2, $3) RETURNING id', [email.toLowerCase(), name, hash])).rows[0].id;
    }
    await db.query('INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, $3) ON CONFLICT (organization_id, user_id) DO UPDATE SET role = EXCLUDED.role', [orgId, id, role]);
    return id;
  }

  const cleanup = () => db.query(`DELETE FROM sessions WHERE absolute_expires_at < now() - interval '7 days' OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '7 days');
    DELETE FROM login_throttle WHERE coalesce(locked_until, first_failure_at) < now() - interval '1 day';`);

  return { cookieName, login, resolve, logout, logoutAll, verifyCsrf, clearCookie, needsSetup, setup, createUser, createApiToken, cleanup, readCookie, mfaStart, mfaEnroll, mfaVerify, resetMfa };
}
