// Auditlog van het AI Office: append-only hash-keten (zelfde opzet als het dashboard). Elke regel bevat de hash
// van de vorige; een database-trigger weigert UPDATE, DELETE en TRUNCATE. verify() herberekent de hele keten.
import crypto from 'node:crypto';

const GENESIS = '0'.repeat(64);
const LOCK_ID = 4720261216;
const hashOf = (prev, row) => crypto.createHash('sha256').update(`${prev}\n${JSON.stringify([row.seq, row.ts, row.actor, row.action, row.subject, row.details])}`).digest('hex');

/** Voegt een regel toe. q: db of transactieclient. Moet binnen een transactie lopen (db.tx) voor de advisory lock. */
export async function appendAudit(q, { actor, action, subject = null, details = {} }) {
  if (!/^[a-z][a-z0-9_.]{2,60}$/.test(action)) throw new Error(`Ongeldige auditactie: ${action}`);
  await q.query(`SELECT pg_advisory_xact_lock(${LOCK_ID})`);
  const last = (await q.query('SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1')).rows[0];
  const row = { seq: last ? Number(last.seq) + 1 : 1, ts: new Date().toISOString(), actor: String(actor).slice(0, 120), action, subject: subject === null ? null : String(subject).slice(0, 120), details: JSON.stringify(details ?? {}) };
  const prev = last ? last.hash : GENESIS;
  const hash = hashOf(prev, row);
  await q.query('INSERT INTO audit_log (seq, ts, actor, action, subject, details, prev_hash, hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)',
    [row.seq, row.ts, row.actor, row.action, row.subject, row.details, prev, hash]);
  return { seq: row.seq, hash };
}

/** Schrijft één auditregel in een eigen transactie. */
export const audit = (db, entry) => db.tx((q) => appendAudit(q, entry));

export async function listAudit(db, { limit = 100, before = null } = {}) {
  const lim = Math.max(1, Math.min(500, Number(limit) || 100));
  const r = before
    ? await db.query('SELECT seq, ts, actor, action, subject, details, hash FROM audit_log WHERE seq < $1 ORDER BY seq DESC LIMIT $2', [Number(before), lim])
    : await db.query('SELECT seq, ts, actor, action, subject, details, hash FROM audit_log ORDER BY seq DESC LIMIT $1', [lim]);
  return r.rows.map((x) => ({ seq: Number(x.seq), ts: new Date(x.ts).toISOString(), actor: x.actor, action: x.action, subject: x.subject, details: JSON.parse(x.details), hash: x.hash }));
}

/** Herberekent de keten. Geeft { ok, count, brokenAt } terug. */
export async function verifyAudit(db) {
  const rows = (await db.query('SELECT seq, ts, actor, action, subject, details, prev_hash, hash FROM audit_log ORDER BY seq')).rows;
  let prev = GENESIS, expectSeq = 1;
  for (const r of rows) {
    const row = { seq: Number(r.seq), ts: new Date(r.ts).toISOString(), actor: r.actor, action: r.action, subject: r.subject, details: r.details };
    if (row.seq !== expectSeq || r.prev_hash !== prev || hashOf(prev, row) !== r.hash) return { ok: false, count: rows.length, brokenAt: row.seq };
    prev = r.hash; expectSeq++;
  }
  return { ok: true, count: rows.length, brokenAt: null };
}
