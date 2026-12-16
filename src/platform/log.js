// Gestructureerde JSON-logging naar stdout (Railway toont dit in Deploy Logs).
// Alle velden gaan door redact(): geheimen, wachtwoorden, tokens, sleutels en handtekeningen verschijnen nooit in logs.
const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };
const SECRET_KEY = /pass(word)?|secret|token|authorization|cookie|consumer_?key|consumer_?secret|api_?key|credential|session|signing_?key|private_?key|seed|signature/i;
const SECRET_VALUE = [
  /\bck_[0-9a-z_]{10,}/gi, /\bcs_[0-9a-z_]{10,}/gi, // WooCommerce-sleutels
  /\bmdt_[A-Za-z0-9_-]{10,}/g, // API-tokens van dit dashboard
  /(consumer_(key|secret)=)[^&\s]+/gi,
  /(Basic|Bearer)\s+[A-Za-z0-9._~+/=-]{4,}/g,
  /(postgres(?:ql)?:\/\/[^:\s]+:)[^@\s]+@/gi, // wachtwoord in database-URL
];

export function redactString(s) {
  let out = String(s);
  for (const re of SECRET_VALUE) out = out.replace(re, (m, p1) => (p1 && /=$|:$/.test(p1) ? `${p1}[verborgen]${m.endsWith('@') ? '@' : ''}` : '[verborgen]'));
  return out;
}

export function redact(value, depth = 0) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactString(value);
  if (typeof value !== 'object' || depth > 5) return value;
  if (value instanceof Error) return { name: value.name, message: redactString(value.message), code: value.code };
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redact(v, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) out[k] = SECRET_KEY.test(k) ? '[verborgen]' : redact(v, depth + 1);
  return out;
}

export function createLogger({ level = 'info', stream = process.stdout, base = {}, shared = null } = {}) {
  const min = LEVELS[level] ?? 20;
  const sh = shared || { counters: { error: 0, warn: 0 }, recent: [] }; // gedeeld met child-loggers
  const { counters, recent } = sh; // recent: laatste fouten (zonder gevoelige data) voor de systeemstatus
  const write = (lvl, msg, fields) => {
    if (LEVELS[lvl] < min) return;
    if (lvl === 'error' || lvl === 'warn') {
      counters[lvl]++;
      recent.unshift({ ts: new Date().toISOString(), level: lvl, msg, event: fields?.event || null });
      recent.length = Math.min(recent.length, 50);
    }
    const line = JSON.stringify({ ts: new Date().toISOString(), level: lvl, msg, ...redact({ ...base, ...fields }) });
    stream.write(`${line}\n`);
  };
  return {
    debug: (m, f) => write('debug', m, f), info: (m, f) => write('info', m, f),
    warn: (m, f) => write('warn', m, f), error: (m, f) => write('error', m, f),
    child: (extra) => createLogger({ level, stream, base: { ...base, ...extra }, shared: sh }),
    stats: () => ({ ...counters, recent: recent.slice(0, 20) }),
  };
}

export const silentLogger = () => createLogger({ level: 'error', stream: { write() {} } });
