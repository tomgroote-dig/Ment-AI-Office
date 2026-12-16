// Voert de databasemigraties uit (ook automatisch bij het opstarten, tenzij MIGRATE_ON_START=false).
import { loadConfig } from '../src/platform/config.js';
import { createDb } from '../src/platform/db/index.js';
import { migrate } from '../src/platform/db/migrate.js';

const config = loadConfig();
if (!config.databaseUrl) { console.error('DATABASE_URL ontbreekt.'); process.exit(1); }
const db = await createDb({ url: config.databaseUrl, ssl: config.databaseSsl, requirePg: config.isProd });
try { console.log(JSON.stringify(await migrate(db))); } finally { await db.close(); }
