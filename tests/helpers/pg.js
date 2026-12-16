// Testdatabase: gebruikt TEST_DATABASE_URL (bv. in GitHub Actions) of start een tijdelijke lokale PostgreSQL-server
// als die op deze machine is geïnstalleerd. Zonder PostgreSQL worden de databasetests overgeslagen (met melding).
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { createDb } from '../../src/platform/db/index.js';
import { migrate } from '../../src/platform/db/migrate.js';

function findPgBin() {
  const candidates = ['/usr/lib/postgresql/17/bin', '/usr/lib/postgresql/16/bin', '/usr/lib/postgresql/15/bin', '/opt/homebrew/bin', '/usr/local/bin'];
  for (const d of candidates) if (fs.existsSync(path.join(d, 'initdb')) && fs.existsSync(path.join(d, 'pg_ctl'))) return d;
  const w = spawnSync('which', ['initdb']); if (w.status === 0) return path.dirname(String(w.stdout).trim());
  return null;
}

let cluster = null;
function startCluster() {
  const bin = findPgBin();
  if (!bin) return null;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mente-pg-'));
  const asRoot = process.getuid?.() === 0;
  const run = (cmd, args) => (asRoot ? execFileSync('runuser', ['-u', 'postgres', '--', path.join(bin, cmd), ...args], { stdio: 'ignore' }) : execFileSync(path.join(bin, cmd), args, { stdio: 'ignore' }));
  if (asRoot) execFileSync('chown', ['postgres', dir]);
  const port = 56000 + Math.floor(Math.random() * 3000);
  run('initdb', ['-D', path.join(dir, 'data'), '-A', 'trust', '-U', 'postgres']);
  run('pg_ctl', ['-D', path.join(dir, 'data'), '-o', `-p ${port} -k ${dir} -c listen_addresses=127.0.0.1 -c fsync=off`, '-l', path.join(dir, 'log'), '-w', 'start']);
  cluster = { dir, port, stop: () => { try { run('pg_ctl', ['-D', path.join(dir, 'data'), '-m', 'immediate', 'stop']); } catch {} fs.rmSync(dir, { recursive: true, force: true }); } };
  return `postgres://postgres@127.0.0.1:${port}/postgres`;
}

/** Geeft { db, url, cleanup } met een verse, gemigreerde database, of null als PostgreSQL niet beschikbaar is. */
export async function freshDatabase() {
  let base = process.env.TEST_DATABASE_URL;
  if (!base) { try { base = cluster ? `postgres://postgres@127.0.0.1:${cluster.port}/postgres` : startCluster(); } catch { base = null; } }
  if (!base) { if (process.env.REQUIRE_TEST_DATABASE) throw new Error('REQUIRE_TEST_DATABASE is gezet maar er is geen PostgreSQL beschikbaar.'); return null; }
  const admin = await createDb({ url: base, max: 1, ssl: 'disable' });
  const name = `office_test_${crypto.randomBytes(5).toString('hex')}`;
  await admin.query(`CREATE DATABASE ${name}`);
  const u = new URL(base); u.pathname = `/${name}`;
  const db = await createDb({ url: u.toString(), max: 4, ssl: 'disable' });
  await migrate(db);
  return { db, url: u.toString(), cleanup: async () => { await db.close(); await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`).catch(() => {}); await admin.close(); } };
}

export function stopCluster() { cluster?.stop(); cluster = null; }
process.on('exit', () => stopCluster());
