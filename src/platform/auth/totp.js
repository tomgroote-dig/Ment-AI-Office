// Tweefactorauthenticatie met TOTP — open standaard RFC 6238 (HOTP RFC 4226), compatibel met o.a.
// Google Authenticator, Microsoft Authenticator, 1Password en Apple Wachtwoorden.
// Cryptografie: HMAC-SHA1 uit de ingebouwde Node.js-cryptobibliotheek; getest tegen de officiële RFC-testvectoren.
import crypto from 'node:crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) { value = (value << 8) | byte; bits += 8; while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
export function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, value = 0; const out = [];
  for (const ch of clean) { const i = B32.indexOf(ch); if (i < 0) throw new Error('Ongeldige base32-sleutel'); value = (value << 5) | i; bits += 5; if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; } }
  return Buffer.from(out);
}

export const STEP_SECONDS = 30;
export const generateSecret = () => base32Encode(crypto.randomBytes(20)); // 160 bits, zoals RFC 4226 aanbeveelt

export function hotp(secretBuf, counter, digits = 6, algo = 'sha1') {
  const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac(algo, secretBuf).update(c).digest();
  const off = h[h.length - 1] & 0xf;
  const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}
export const stepAt = (ms = Date.now()) => Math.floor(ms / 1000 / STEP_SECONDS);
export const totp = (secretB32, ms = Date.now(), digits = 6) => hotp(base32Decode(secretB32), stepAt(ms), digits);

/** Controleert een code binnen ±1 tijdstap. Geeft de gebruikte stap terug (voor replay-bescherming) of null. */
export function verifyTotp(secretB32, code, { ms = Date.now(), window = 1, lastUsedStep = null } = {}) {
  const c = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return null;
  const key = base32Decode(secretB32), now = stepAt(ms);
  for (let w = -window; w <= window; w++) {
    const s = now + w;
    if (lastUsedStep !== null && s <= Number(lastUsedStep)) continue; // dezelfde code mag niet opnieuw worden gebruikt
    const expected = Buffer.from(hotp(key, s)), given = Buffer.from(c);
    if (crypto.timingSafeEqual(expected, given)) return s;
  }
  return null;
}

export function otpauthUri({ secret, account, issuer = 'Menté AI Office' }) {
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=${STEP_SECONDS}`;
}

/** Eenmalige herstelcodes (bijv. 'k7mq-4xvd-p2'). Alleen de hash wordt opgeslagen. */
export function generateRecoveryCodes(n = 10) {
  const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789';
  return Array.from({ length: n }, () => { const b = crypto.randomBytes(10); const s = [...b].map((x) => alphabet[x % alphabet.length]).join(''); return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 10)}`; });
}
export const normalizeRecoveryCode = (c) => String(c || '').toLowerCase().replace(/[^a-z0-9]/g, '');
