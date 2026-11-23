// Wachtwoordhashing met scrypt uit de ingebouwde, geaudite Node.js-cryptobibliotheek (OWASP-aanbevolen algoritme).
// Er wordt geen eigen cryptografie ontwikkeld: alleen parameters, opslagformaat en constant-time vergelijking.
import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt);
const PARAMS = { N: 2 ** 16, r: 8, p: 1, keylen: 64 }; // ~64 MB geheugen per hash
const maxmem = 160 * 1024 * 1024;

export const PASSWORD_MIN_LENGTH = 12;

export function validatePassword(password, { email = '' } = {}) {
  if (typeof password !== 'string' || password.length < PASSWORD_MIN_LENGTH) return `Gebruik minimaal ${PASSWORD_MIN_LENGTH} tekens.`;
  if (password.length > 200) return 'Wachtwoord is te lang (maximaal 200 tekens).';
  if (email && password.toLowerCase().includes(email.split('@')[0].toLowerCase()) && email.split('@')[0].length >= 4) return 'Gebruik geen (deel van je) e-mailadres in je wachtwoord.';
  if (/^(.)\1+$/.test(password) || /^(?:0123456789|1234567890|wachtwoord|password)/i.test(password)) return 'Kies een minder voorspelbaar wachtwoord.';
  return null;
}

export async function hashPassword(password, params = PARAMS) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password.normalize('NFKC'), salt, params.keylen, { N: params.N, r: params.r, p: params.p, maxmem });
  return `scrypt$${params.N}$${params.r}$${params.p}$${salt.toString('base64')}$${hash.toString('base64')}`;
}

export async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, N, r, p, saltB64, hashB64] = parts;
  const expected = Buffer.from(hashB64, 'base64');
  const actual = await scrypt(String(password).normalize('NFKC'), Buffer.from(saltB64, 'base64'), expected.length, { N: Number(N), r: Number(r), p: Number(p), maxmem });
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

/** Dummyhash voor onbekende gebruikers: login duurt even lang, zodat bestaan van accounts niet te raden is. */
let dummy = null;
export async function burnPasswordCheck(password) {
  dummy ||= await hashPassword('dummy-wachtwoord-voor-timing');
  await verifyPassword(password, dummy);
  return false;
}
