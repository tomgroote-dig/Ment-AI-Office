// Versleuteling van koppelingsgeheimen in de database (AES-256-GCM, Node.js crypto).
// Sleutel: CREDENTIALS_ENCRYPTION_KEY (32 bytes). Voor de eerste organisatie mogen sleutels ook uit Railway-secrets komen.
import crypto from 'node:crypto';
import { decodeKey } from '../config.js';

export function encryptSecret(plain, keyStr) {
  const key = decodeKey(keyStr);
  if (!key) throw new Error('CREDENTIALS_ENCRYPTION_KEY ontbreekt of is ongeldig.');
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(JSON.stringify(plain), 'utf8'), c.final()]);
  return `v1:${iv.toString('base64')}:${c.getAuthTag().toString('base64')}:${ct.toString('base64')}`;
}

export function decryptSecret(blob, keyStr) {
  const key = decodeKey(keyStr);
  if (!key) throw new Error('CREDENTIALS_ENCRYPTION_KEY ontbreekt of is ongeldig.');
  const [v, iv, tag, ct] = String(blob).split(':');
  if (v !== 'v1') throw new Error('Onbekend versleutelingsformaat.');
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  d.setAuthTag(Buffer.from(tag, 'base64'));
  return JSON.parse(Buffer.concat([d.update(Buffer.from(ct, 'base64')), d.final()]).toString('utf8'));
}
