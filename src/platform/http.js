// HTTP-hulpfuncties: beveiligingsheaders, antwoorden, statische bestanden, body-parsing, client-IP en rate limiting.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

export function securityHeaders(config) {
  const h = {
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin',
    // Privé-applicatie: nooit indexeren, volgen, archiveren of snippets tonen.
    'X-Robots-Tag': 'noindex, nofollow, noarchive, nosnippet, noimageindex',
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
  };
  if (config.isProd) h['Strict-Transport-Security'] = 'max-age=31536000';
  return h;
}

export function makeSend(config) {
  const SEC = securityHeaders(config);
  return function send(req, res, status, body, type = 'application/json; charset=utf-8', extra = {}) {
    let buf = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const headers = { ...SEC, 'Content-Type': type, 'Cache-Control': 'no-store', ...extra };
    if (buf.length > 1024 && /gzip/.test(req.headers['accept-encoding'] || '')) { buf = zlib.gzipSync(buf); headers['Content-Encoding'] = 'gzip'; headers.Vary = 'Accept-Encoding'; }
    headers['Content-Length'] = buf.length;
    res.writeHead(status, headers);
    res.end(req.method === 'HEAD' ? undefined : buf);
  };
}

export const fail = (status, message, extra = {}) => Object.assign(new Error(message), { status, ...extra });

export async function readJson(req, limit = 100_000) {
  let size = 0; const chunks = [];
  for await (const c of req) { size += c.length; if (size > limit) throw fail(413, 'Verzoek te groot'); chunks.push(c); }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw fail(400, 'Ongeldige JSON'); }
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.webmanifest': 'application/manifest+json', '.txt': 'text/plain; charset=utf-8' };

export function serveFile(send, req, res, root, urlPath) {
  const [base, rel] = urlPath.startsWith('/shared/') ? [path.join(root, 'src', 'shared'), urlPath.slice(8)] : [path.join(root, 'public'), urlPath === '/' ? 'index.html' : urlPath.slice(1)];
  let file;
  try { file = path.resolve(base, decodeURIComponent(rel)); } catch { return send(req, res, 400, { error: 'Ongeldig pad' }); }
  if (!file.startsWith(base + path.sep)) return send(req, res, 403, { error: 'Verboden' });
  fs.readFile(file, (err, buf) => {
    if (err) return send(req, res, 404, { error: 'Niet gevonden' });
    send(req, res, 200, buf, MIME[path.extname(file)] || 'application/octet-stream');
  });
}

/** Client-IP: achter de Railway-proxy het door de proxy toegevoegde adres, anders het socketadres. */
export function clientIp(req, trustProxy) {
  if (trustProxy) {
    const real = req.headers['x-real-ip'];
    if (real) return String(real).trim();
    const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (xff.length) return xff[xff.length - 1];
  }
  return req.socket.remoteAddress || 'onbekend';
}

export function createRateLimiter({ windowMs = 60_000, max = 600 } = {}) {
  const hits = new Map();
  setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (now - v.start > windowMs) hits.delete(k); }, windowMs).unref();
  return (key, limit = max) => {
    const now = Date.now(); let e = hits.get(key);
    if (!e || now - e.start > windowMs) { e = { start: now, n: 0 }; hits.set(key, e); }
    e.n++;
    return e.n > limit;
  };
}
