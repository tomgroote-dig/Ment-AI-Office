// Toestand van het kantoor voor de weergave (lijstweergave nu, isometrisch kantoor in S4).
// Alles is afgeleid van echte gegevens: open werkopdrachten en opgeslagen gebeurtenissen. Zonder gebeurtenis
// staat een medewerker op "geen recente activiteit"; er wordt niets verzonnen of willekeurig geanimeerd.
import { employees, ROOMS } from './employees.js';
import { syncStatus } from './eventSync.js';

const eventView = (r) => ({ id: Number(r.id), ts: new Date(r.ts).toISOString(), source: r.source, type: r.type, employeeId: r.employee_id, workItemId: r.work_item_id, dashboardSeq: r.dashboard_seq === null ? null : Number(r.dashboard_seq), details: r.details });

export async function officeState(db, { dashboardConfigured }) {
  const open = (await db.query(`SELECT employee_id, status, count(*)::int AS n FROM work_items WHERE status NOT IN ('afgerond', 'geannuleerd') GROUP BY employee_id, status`)).rows;
  const last = (await db.query(`SELECT DISTINCT ON (employee_id) id, ts, source, type, employee_id, work_item_id, dashboard_seq, details
    FROM office_events WHERE employee_id IS NOT NULL ORDER BY employee_id, id DESC`)).rows;
  const lastBy = new Map(last.map((r) => [r.employee_id, eventView(r)]));
  const list = employees().map((e) => {
    const mine = open.filter((o) => o.employee_id === e.id);
    const count = (s) => mine.filter((o) => o.status === s).reduce((a, o) => a + o.n, 0);
    const working = count('in_behandeling');
    return { ...e, openWorkItems: mine.reduce((a, o) => a + o.n, 0), activity: working > 0 ? 'bezig' : count('ter_beoordeling') > 0 ? 'wacht_op_beoordeling' : 'beschikbaar', lastEvent: lastBy.get(e.id) || null };
  });
  return {
    rooms: ROOMS.map((r) => ({ ...r, employees: list.filter((e) => e.room === r.id).map((e) => e.id) })),
    employees: list,
    dashboard: dashboardConfigured ? { configured: true, ...(await syncStatus(db)) } : { configured: false },
    externalWritesEnabled: false,
  };
}

export async function officeEvents(db, { after = 0, limit = 50 } = {}) {
  const a = Number.isSafeInteger(Number(after)) && Number(after) >= 0 ? Number(after) : 0;
  const l = Math.max(1, Math.min(200, Number(limit) || 50));
  const rows = a > 0
    ? (await db.query('SELECT * FROM office_events WHERE id > $1 ORDER BY id ASC LIMIT $2', [a, l])).rows
    : (await db.query('SELECT * FROM (SELECT * FROM office_events ORDER BY id DESC LIMIT $1) x ORDER BY id ASC', [l])).rows;
  const events = rows.map(eventView);
  return { events, next: events.length ? events[events.length - 1].id : a };
}
