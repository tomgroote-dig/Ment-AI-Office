// Werkopdrachten: de interne planning van het kantoor (opdrachten van de CEO aan een medewerker).
// Een werkopdracht heeft NOOIT een extern effect: hij wijzigt niets in Google Ads, Meta, WordPress of WooCommerce
// en geeft geen bevoegdheden. Een externe wijziging kan alleen als voorstel via de beleidsmotor in het dashboard.
// De afdeling wordt afgeleid uit het register, nooit uit het verzoek.
import { appendAudit } from './audit.js';
import { isEmployee } from './employees.js';
import { departmentOf } from './contract.js';
import { isUuid } from '../platform/db/index.js';

export const STATUSES = ['nieuw', 'ingepland', 'in_behandeling', 'ter_beoordeling', 'afgerond', 'geannuleerd'];
export const TRANSITIONS = {
  nieuw: ['ingepland', 'geannuleerd'],
  ingepland: ['in_behandeling', 'geannuleerd'],
  in_behandeling: ['ter_beoordeling', 'geannuleerd'],
  ter_beoordeling: ['afgerond', 'in_behandeling'],
  afgerond: [],
  geannuleerd: [],
};
const PRIORITIES = ['laag', 'normaal', 'hoog'];

export class WorkItemError extends Error { constructor(status, message) { super(message); this.status = status; } }

const view = (r) => ({ id: r.id, title: r.title, description: r.description, employeeId: r.employee_id, department: r.department, status: r.status, priority: r.priority,
  dueOn: r.due_on ? new Date(r.due_on).toISOString().slice(0, 10) : null, externalEffect: false, createdAt: new Date(r.created_at).toISOString(), updatedAt: new Date(r.updated_at).toISOString(), version: Number(r.version) });

function validate(input) {
  const allowed = new Set(['title', 'description', 'employeeId', 'priority', 'dueOn']);
  for (const k of Object.keys(input || {})) if (!allowed.has(k)) throw new WorkItemError(400, `Onbekend veld: ${String(k).slice(0, 40)}.`);
  const title = String(input?.title ?? '').trim();
  const description = String(input?.description ?? '').trim();
  const employeeId = String(input?.employeeId ?? '');
  const priority = input?.priority === undefined ? 'normaal' : String(input.priority);
  const dueOn = input?.dueOn ? String(input.dueOn) : null;
  if (title.length < 3 || title.length > 160) throw new WorkItemError(400, 'De titel moet 3 tot 160 tekens zijn.');
  if (description.length > 4000) throw new WorkItemError(400, 'De omschrijving mag maximaal 4000 tekens zijn.');
  if (!isEmployee(employeeId)) throw new WorkItemError(400, 'Onbekende medewerker.');
  if (!PRIORITIES.includes(priority)) throw new WorkItemError(400, 'Prioriteit moet laag, normaal of hoog zijn.');
  if (dueOn !== null && (!/^\d{4}-\d{2}-\d{2}$/.test(dueOn) || Number.isNaN(Date.parse(`${dueOn}T00:00:00Z`)))) throw new WorkItemError(400, 'Ongeldige datum (JJJJ-MM-DD).');
  return { title, description, employeeId, priority, dueOn };
}

export async function createWorkItem(db, input, actor) {
  const v = validate(input);
  return db.tx(async (q) => {
    const r = (await q.query(`INSERT INTO work_items (title, description, employee_id, department, priority, due_on, created_by)
      VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`, [v.title, v.description, v.employeeId, departmentOf(v.employeeId), v.priority, v.dueOn, actor.userId])).rows[0];
    await q.query(`INSERT INTO office_events (source, type, employee_id, work_item_id, details) VALUES ('office', 'werkopdracht_aangemaakt', $1, $2, $3)`,
      [r.employee_id, r.id, JSON.stringify({ title: r.title, priority: r.priority })]);
    await appendAudit(q, { actor: actor.label, action: 'workitem.created', subject: r.id, details: { employeeId: r.employee_id, title: r.title, priority: r.priority } });
    return view(r);
  });
}

export async function transitionWorkItem(db, id, { to, version }, actor) {
  if (!isUuid(id)) throw new WorkItemError(404, 'Werkopdracht niet gevonden.');
  if (!STATUSES.includes(to)) throw new WorkItemError(400, 'Onbekende status.');
  if (!Number.isInteger(version)) throw new WorkItemError(400, 'Versie ontbreekt.');
  return db.tx(async (q) => {
    const cur = (await q.query('SELECT * FROM work_items WHERE id = $1 FOR UPDATE', [id])).rows[0];
    if (!cur) throw new WorkItemError(404, 'Werkopdracht niet gevonden.');
    if (Number(cur.version) !== version) throw new WorkItemError(409, 'De werkopdracht is intussen gewijzigd. Vernieuw en probeer opnieuw.');
    if (!TRANSITIONS[cur.status].includes(to)) throw new WorkItemError(409, `Van "${cur.status}" naar "${to}" is niet toegestaan.`);
    const r = (await q.query('UPDATE work_items SET status = $2, updated_at = now(), version = version + 1 WHERE id = $1 RETURNING *', [id, to])).rows[0];
    await q.query(`INSERT INTO office_events (source, type, employee_id, work_item_id, details) VALUES ('office', 'werkopdracht_status', $1, $2, $3)`,
      [r.employee_id, r.id, JSON.stringify({ from: cur.status, to })]);
    await appendAudit(q, { actor: actor.label, action: 'workitem.transition', subject: r.id, details: { from: cur.status, to } });
    return view(r);
  });
}

export async function listWorkItems(db, { status = null } = {}) {
  if (status !== null && !STATUSES.includes(status)) throw new WorkItemError(400, 'Onbekende status.');
  const r = status
    ? await db.query('SELECT * FROM work_items WHERE status = $1 ORDER BY created_at DESC LIMIT 500', [status])
    : await db.query('SELECT * FROM work_items ORDER BY created_at DESC LIMIT 500');
  return r.rows.map(view);
}
