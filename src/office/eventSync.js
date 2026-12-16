// Haalt de gebeurtenissen van de taakmotor in het dashboard op (GET /events, cursor = volgnummer) en bewaart ze als
// alleen-lezen kopie. Draait op de server, ook als niemand het kantoor open heeft. Idempotent: dezelfde gebeurtenis
// twee keer ophalen levert één regel op. De cursor schuift alleen op in dezelfde transactie als de opslag.
import { isEmployee } from './employees.js';

const NAME = 'dashboard_events';
const TYPE = /^[a-z][a-z0-9_]{0,60}$/;

async function setError(db, message) {
  await db.query(`INSERT INTO sync_state (name, last_error, last_error_at) VALUES ($1, $2, now())
    ON CONFLICT (name) DO UPDATE SET last_error = EXCLUDED.last_error, last_error_at = now()`, [NAME, String(message).slice(0, 300)]);
}

function employeeFrom(details) {
  const id = details && typeof details === 'object' ? details.employee : null;
  return typeof id === 'string' && isEmployee(id) ? id : null;
}

/** Eén synchronisatieronde (max. pages pagina's). Geeft { received, cursor, more } terug. */
export async function syncDashboardEvents({ db, client, log = null, pages = 5, limit = 100 }) {
  let received = 0, more = false;
  let cursor = Number((await db.query('SELECT cursor FROM sync_state WHERE name = $1', [NAME])).rows[0]?.cursor ?? 0);
  try {
    for (let i = 0; i < pages; i++) {
      const body = await client.get('events', { query: { after: String(cursor), limit: String(limit) } });
      const events = Array.isArray(body.events) ? body.events : null;
      const next = Number(body.next);
      if (!events || !Number.isSafeInteger(next) || next < cursor) throw new Error('Ongeldig antwoord op /events.');
      await db.tx(async (q) => {
        for (const ev of events) {
          const seq = Number(ev.seq);
          if (!Number.isSafeInteger(seq) || seq <= cursor || seq > next || !TYPE.test(String(ev.type))) throw new Error('Ongeldige gebeurtenis in /events.');
          const details = ev.details && typeof ev.details === 'object' ? ev.details : {};
          const ts = typeof ev.ts === 'string' && !Number.isNaN(Date.parse(ev.ts)) ? ev.ts : null;
          const taskId = ev.taskId === null || ev.taskId === undefined ? null : String(ev.taskId).slice(0, 80);
          const ins = await q.query('INSERT INTO dashboard_events (seq, ts, type, task_id, details) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (seq) DO NOTHING',
            [seq, ts, ev.type, taskId, JSON.stringify(details)]);
          if (!ins.rowCount) continue;
          // Medewerker: uit de gebeurtenis zelf, anders uit een eerdere gebeurtenis van dezelfde taak.
          let employee = employeeFrom(details);
          if (!employee && taskId) {
            const prev = (await q.query("SELECT details->>'employee' AS e FROM dashboard_events WHERE task_id = $1 AND details ? 'employee' ORDER BY seq LIMIT 1", [taskId])).rows[0];
            employee = prev && isEmployee(prev.e) ? prev.e : null;
          }
          await q.query(`INSERT INTO office_events (source, type, employee_id, dashboard_seq, details) VALUES ('dashboard', $1, $2, $3, $4)`,
            [`taak_${ev.type}`, employee, seq, JSON.stringify({ taskId })]);
          received++;
        }
        await q.query(`INSERT INTO sync_state (name, cursor, last_ok_at) VALUES ($1, $2, now())
          ON CONFLICT (name) DO UPDATE SET cursor = GREATEST(sync_state.cursor, EXCLUDED.cursor), last_ok_at = now(), last_error = NULL`, [NAME, next]);
      });
      cursor = next;
      more = body.more === true;
      if (!more) break;
    }
  } catch (e) {
    await setError(db, e.message).catch(() => {});
    log?.warn('Synchronisatie met het dashboard mislukt', { event: 'dashboard_sync_failed', code: e.code || null, error: e });
    throw e;
  }
  if (received) log?.info('Gebeurtenissen van het dashboard ontvangen', { event: 'dashboard_sync', received, cursor });
  return { received, cursor, more };
}

export async function syncStatus(db) {
  const r = (await db.query('SELECT cursor, last_ok_at, last_error, last_error_at FROM sync_state WHERE name = $1', [NAME])).rows[0];
  return r ? { cursor: Number(r.cursor), lastOkAt: r.last_ok_at ? new Date(r.last_ok_at).toISOString() : null, lastError: r.last_error, lastErrorAt: r.last_error_at ? new Date(r.last_error_at).toISOString() : null }
    : { cursor: 0, lastOkAt: null, lastError: null, lastErrorAt: null };
}
