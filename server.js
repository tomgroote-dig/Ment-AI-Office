// Startpunt van het AI Office: configuratie, database, migraties, HTTP-server en de planner op de achtergrond.
// De planner draait op de server, dus de medewerkers werken ook als niemand het kantoor open heeft.
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig, describeConfig, ConfigError } from './src/platform/config.js';
import { createLogger } from './src/platform/log.js';
import { createDb } from './src/platform/db/index.js';
import { migrate } from './src/platform/db/migrate.js';
import { createAuth } from './src/platform/auth/service.js';
import { createApp } from './src/app.js';
import { createPlanner } from './src/office/planner.js';
import { verifyContractCopy } from './src/office/contract.js';

const ROOT = path.dirname(fileURLToPath(import.meta.url));

async function main() {
  let config;
  try { config = loadConfig(); } catch (e) { if (e instanceof ConfigError) { console.error(e.message); process.exit(1); } throw e; }
  const log = createLogger({ level: config.logLevel, base: { app: 'ai-office' } });
  if (!config.databaseUrl) { log.error('DATABASE_URL ontbreekt. Het AI Office draait altijd met PostgreSQL.', { event: 'startup_failed' }); process.exit(1); }
  const badContract = verifyContractCopy();
  if (badContract.length) { log.error('De kopie van het Office-API-contract wijkt af van SOURCE.json.', { event: 'startup_failed', files: badContract }); process.exit(1); }
  log.info('AI Office start', { event: 'startup', config: describeConfig(config) });

  const db = await createDb({ url: config.databaseUrl, max: config.dbPoolMax, ssl: config.databaseSsl, requirePg: config.isProd, log });
  if (config.migrateOnStart) { const m = await migrate(db, { log }); log.info('Database bijgewerkt', { event: 'migrations', ...m }); }
  const auth = createAuth({ db, config, log });
  const server = http.createServer(createApp({ config, log, db, auth, root: ROOT }));
  server.requestTimeout = 30_000; server.headersTimeout = 15_000;
  const planner = createPlanner({ config, db, auth, log });

  await new Promise((r) => server.listen(config.port, config.host, r));
  log.info('Luistert', { event: 'listening', host: config.host, port: config.port });
  planner.start();

  const stop = async (signal) => {
    log.info('Stoppen', { event: 'shutdown', signal });
    planner.stop();
    server.close();
    setTimeout(() => process.exit(0), 5000).unref();
    await db.close().catch(() => {});
    process.exit(0);
  };
  process.on('SIGTERM', stop); process.on('SIGINT', stop);
}

main().catch((e) => { console.error('Opstarten mislukt:', e?.message || e); process.exit(1); });
