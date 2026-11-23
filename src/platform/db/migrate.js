// Versiebeheerde migraties: elk bestand in db/migrations wordt precies één keer uitgevoerd, in volgorde,
// in een eigen transactie. Een advisory lock voorkomt dat twee instanties tegelijk migreren.
// Een gewijzigd, al uitgevoerd migratiebestand wordt gedetecteerd (checksum) en stopt het opstarten.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const MIGRATIONS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../db/migrations');
const LOCK_ID = 4720261122;

export function listMigrations(dir = MIGRATIONS_DIR) {
  return fs.readdirSync(dir).filter((f) => /^\d{4}_[a-z0-9_]+\.sql$/.test(f)).sort()
    .map((f) => { const sql = fs.readFileSync(path.join(dir, f), 'utf8'); return { version: f.slice(0, 4), name: f, sql, checksum: crypto.createHash('sha256').update(sql).digest('hex') }; });
}

export async function migrate(db, { log, dir } = {}) {
  return db.tx(async (q) => {
    await q.query(`SELECT pg_advisory_xact_lock(${LOCK_ID})`);
    await q.query(`CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, name text NOT NULL, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`);
    const done = new Map((await q.query('SELECT version, checksum, name FROM schema_migrations')).rows.map((r) => [r.version, r]));
    const applied = [];
    for (const m of listMigrations(dir)) {
      const prev = done.get(m.version);
      if (prev) {
        if (prev.checksum !== m.checksum) throw new Error(`Migratie ${m.name} is gewijzigd nadat ze is uitgevoerd. Maak een nieuwe migratie in plaats van een bestaande aan te passen.`);
        continue;
      }
      log?.info('Migratie uitvoeren', { event: 'migration', name: m.name });
      await q.query(m.sql);
      await q.query('INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)', [m.version, m.name, m.checksum]);
      applied.push(m.name);
    }
    const latest = (await q.query('SELECT max(version) AS v FROM schema_migrations')).rows[0].v;
    return { applied, latest };
  });
}
