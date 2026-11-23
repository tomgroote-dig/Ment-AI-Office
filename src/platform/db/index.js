// Databaselaag. Productie: het bewezen npm-pakket 'pg'. Ontwikkeling/tests zonder 'pg': ingebouwde testdriver.
// Tenantisolatie: withOrg() zet per transactie app.org_id en schakelt naar de rol 'mente_app',
// waarop PostgreSQL Row Level Security afdwingt dat alleen rijen van die organisatie zichtbaar en schrijfbaar zijn.

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const isUuid = (v) => typeof v === 'string' && UUID.test(v);

async function loadDriver({ requirePg }) {
  try {
    const mod = await import('pg');
    const pg = mod.default || mod;
    return { Pool: pg.Pool, name: 'pg' };
  } catch (e) {
    if (requirePg) throw new Error('Het pakket "pg" ontbreekt. Voer "npm install" uit (Railway doet dit automatisch tijdens de build).');
    const mini = await import('./pgmini.js');
    return { Pool: mini.Pool, name: 'pgmini (alleen ontwikkeling/tests)' };
  }
}

function sslOption(url, mode) {
  if (mode === 'disable') return false;
  if (mode === 'require') return { rejectUnauthorized: false };
  // auto: intern Railway-netwerk (…railway.internal) en localhost zonder SSL; overige hosts met SSL.
  const host = new URL(url).hostname;
  return /\.railway\.internal$|^localhost$|^127\.0\.0\.1$/.test(host) ? false : { rejectUnauthorized: false };
}

export async function createDb({ url, max = 10, ssl = 'auto', requirePg = false, log } = {}) {
  const { Pool, name } = await loadDriver({ requirePg });
  const pool = new Pool({ connectionString: url, max, ssl: name === 'pg' ? sslOption(url, ssl) : undefined, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000 });
  pool.on?.('error', (e) => log?.error('Onverwachte databasefout (inactieve verbinding)', { event: 'db_error', error: e }));

  const query = (text, values) => pool.query(text, values);

  async function tx(fn) {
    const c = await pool.connect();
    try {
      await c.query('BEGIN');
      const r = await fn(c);
      await c.query('COMMIT');
      return r;
    } catch (e) {
      await c.query('ROLLBACK').catch(() => {});
      throw e;
    } finally { c.release(); }
  }

  /** Voert fn uit binnen een transactie die beperkt is tot één organisatie (RLS). */
  function withOrg(orgId, fn) {
    if (!isUuid(orgId)) throw Object.assign(new Error('Ongeldige organisatie-id'), { status: 400 });
    return tx(async (c) => {
      await c.query("SELECT set_config('app.org_id', $1, true)", [orgId]);
      await c.query('SET LOCAL ROLE mente_app');
      return fn(c);
    });
  }

  async function ping() {
    const t0 = Date.now();
    await pool.query('SELECT 1');
    return Date.now() - t0;
  }

  return { driver: name, query, tx, withOrg, ping, close: () => pool.end() };
}
