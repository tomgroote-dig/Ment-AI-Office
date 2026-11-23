// Optionele extra laag: Cloudflare Access. Als CF_ACCESS_TEAM_DOMAIN en CF_ACCESS_AUD zijn ingesteld,
// accepteert de server alleen verzoeken met een geldig, door Cloudflare ondertekend Access-token
// (header Cf-Access-Jwt-Assertion of cookie CF_Authorization). Zo kan niemand Cloudflare omzeilen
// via de directe Railway-URL. De eigen login + tweestapsverificatie blijven daarnaast gewoon verplicht.
// Verificatie: RS256-handtekening tegen de publieke sleutels van https://<team>/cdn-cgi/access/certs,
// plus aud (Application Audience-tag), iss, exp en nbf. Alleen node:crypto, geen extra pakketten.
import crypto from 'node:crypto';

const b64url = (s) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');

export function createCfAccessVerifier({ teamDomain, aud, fetchImpl = fetch, now = () => Date.now(), log = null }) {
  const host = String(teamDomain).replace(/^https?:\/\//, '').replace(/\/+$/, '');
  const issuer = `https://${host}`;
  let keys = new Map(), fetchedAt = 0, lastAttempt = 0;

  async function refresh(force = false) {
    const t = now();
    if (!force && keys.size && t - fetchedAt < 3600_000) return;
    if (t - lastAttempt < 30_000 && keys.size) return; // niet vaker dan eens per 30 s opnieuw proberen
    lastAttempt = t;
    const res = await fetchImpl(`${issuer}/cdn-cgi/access/certs`, { redirect: 'error' });
    if (!res.ok) throw new Error(`Cloudflare Access-sleutels niet op te halen (${res.status}).`);
    const body = await res.json();
    const next = new Map();
    for (const k of body.keys || []) {
      if (k.kty !== 'RSA' || !k.kid) continue;
      try { next.set(k.kid, crypto.createPublicKey({ key: k, format: 'jwk' })); } catch { /* ongeldige sleutel overslaan */ }
    }
    if (next.size) { keys = next; fetchedAt = t; }
  }

  /** Geeft { email, sub } terug bij een geldig token, anders null. Gooit nooit. */
  async function verify(token) {
    try {
      if (typeof token !== 'string' || token.length > 8192) return null;
      const parts = token.split('.');
      if (parts.length !== 3) return null;
      const header = JSON.parse(b64url(parts[0]).toString('utf8'));
      if (header.alg !== 'RS256' || !header.kid) return null;
      await refresh();
      if (!keys.has(header.kid)) await refresh(true);
      const key = keys.get(header.kid);
      if (!key) return null;
      const ok = crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), key, b64url(parts[2]));
      if (!ok) return null;
      const p = JSON.parse(b64url(parts[1]).toString('utf8'));
      const t = Math.floor(now() / 1000);
      const auds = Array.isArray(p.aud) ? p.aud : [p.aud];
      if (!auds.includes(aud)) return null;
      if (p.iss !== issuer) return null;
      if (typeof p.exp !== 'number' || p.exp < t - 30) return null;
      if (typeof p.nbf === 'number' && p.nbf > t + 30) return null;
      return { email: p.email || null, sub: p.sub || null };
    } catch (e) {
      log?.warn('Cloudflare Access-controle mislukt', { event: 'cf_access_error', error: e });
      return null;
    }
  }

  function tokenFrom(req) {
    const h = req.headers['cf-access-jwt-assertion'];
    if (h) return String(h);
    const m = /(?:^|;\s*)CF_Authorization=([^;]+)/.exec(req.headers.cookie || '');
    return m ? decodeURIComponent(m[1]) : null;
  }

  return { verify, tokenFrom, issuer };
}

export const ACCESS_DENIED_HTML = `<!doctype html><html lang="nl"><head><meta charset="utf-8"><meta name="robots" content="noindex, nofollow"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Toegang geweigerd</title>
<style>body{font-family:system-ui,sans-serif;background:#f7f8fa;color:#13263d;display:grid;place-items:center;min-height:100vh;margin:0}main{max-width:420px;padding:32px;text-align:center}h1{font-size:1.3rem}p{color:#556}</style></head>
<body><main><h1>Toegang geweigerd</h1><p>Deze privéomgeving is alleen bereikbaar via de beveiligde toegangspagina van de organisatie.</p></main></body></html>`;
