// Lijstweergave van het kantoor (toegankelijk, ook mobiel). Het isometrische kantoor volgt in fase S4 en gebruikt
// dezelfde gegevens: /api/office/state en /api/office/events.
const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
const say = (t) => { $('melding').textContent = t || ''; $('melding').hidden = !t; };
let session = null, employees = [], lastEventId = 0;

const STATUS = { nieuw: 'Nieuw', ingepland: 'Ingepland', in_behandeling: 'In behandeling', ter_beoordeling: 'Ter beoordeling', afgerond: 'Afgerond', geannuleerd: 'Geannuleerd' };
const NEXT = { nieuw: ['ingepland', 'geannuleerd'], ingepland: ['in_behandeling', 'geannuleerd'], in_behandeling: ['ter_beoordeling', 'geannuleerd'], ter_beoordeling: ['afgerond', 'in_behandeling'], afgerond: [], geannuleerd: [] };
const ACTIVITY = { bezig: 'Bezig met een opdracht', wacht_op_beoordeling: 'Wacht op beoordeling', beschikbaar: 'Beschikbaar' };
const fmt = (iso) => new Date(iso).toLocaleString('nl-NL', { dateStyle: 'short', timeStyle: 'short' });
const nameOf = (id) => employees.find((e) => e.id === id)?.title || id || 'kantoor';

async function api(path, body) {
  const r = await fetch(path, { method: body ? 'POST' : 'GET', credentials: 'same-origin', headers: body ? { 'Content-Type': 'application/json', 'X-CSRF-Token': session?.csrfToken || '' } : {}, body: body ? JSON.stringify(body) : undefined });
  if (r.status === 401) { location.href = '/login'; throw new Error('Niet ingelogd'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `Fout ${r.status}`);
  return j;
}

function renderState(st) {
  employees = st.employees;
  const d = st.dashboard;
  $('koppeling').textContent = !d.configured ? 'Nog niet gekoppeld. Er worden geen gegevens uit het dashboard gelezen.'
    : d.lastError ? `Laatste poging mislukt (${fmt(d.lastErrorAt)}): ${d.lastError}`
      : d.lastOkAt ? `Gekoppeld. Laatst bijgewerkt ${fmt(d.lastOkAt)} (volgnummer ${d.cursor}).` : 'Gekoppeld, nog geen gegevens opgehaald.';
  $('ruimtes').replaceChildren(...st.rooms.map((room) => {
    const people = st.employees.filter((e) => e.room === room.id);
    return el('article', { className: 'room' }, el('h3', { textContent: room.name }),
      people.length ? el('ul', {}, ...people.map((e) => el('li', {},
        el('strong', { textContent: e.title }), ' · ',
        el('span', { className: `badge ${e.activity}`, textContent: ACTIVITY[e.activity] }),
        el('div', { className: 'muted small', textContent: e.lastEvent ? `Laatste gebeurtenis: ${e.lastEvent.type.replace(/_/g, ' ')} (${fmt(e.lastEvent.ts)})` : 'Geen recente activiteit' }),
        e.openWorkItems ? el('div', { className: 'small', textContent: `${e.openWorkItems} open opdracht(en)` }) : '')))
        : el('p', { className: 'muted small', textContent: room.id === 'ceo' ? 'Jouw kantoor' : 'Geen vaste medewerker' }));
  }));
  const sel = $('o-medewerker');
  if (!sel.options.length) sel.append(...employees.map((e) => el('option', { value: e.id, textContent: e.title })));
}

function renderItems(items) {
  const canWrite = session.permissions.includes('workitems:write');
  $('opdrachten').replaceChildren(...(items.length ? items.map((w) => el('tr', {},
    el('td', { textContent: w.title }), el('td', { textContent: nameOf(w.employeeId) }), el('td', { textContent: STATUS[w.status] }), el('td', { textContent: w.priority }),
    el('td', {}, ...(canWrite ? NEXT[w.status].map((to) => el('button', { type: 'button', className: 'small', textContent: STATUS[to], onclick: async () => {
      try { await api(`/api/work-items/${w.id}/transition`, { to, version: w.version }); await refresh(); } catch (e) { say(e.message); }
    } })) : [])))) : [el('tr', {}, el('td', { colSpan: 5, className: 'muted', textContent: 'Nog geen werkopdrachten.' }))]));
}

async function loadEvents() {
  const r = await api(`/api/office/events?after=${lastEventId}&limit=50`);
  if (!r.events.length) return;
  lastEventId = r.next;
  const list = $('gebeurtenissen');
  for (const ev of r.events) list.prepend(el('li', {}, el('time', { dateTime: ev.ts, textContent: fmt(ev.ts) }), ` ${nameOf(ev.employeeId)}: ${ev.type.replace(/_/g, ' ')}${ev.source === 'dashboard' ? ' (dashboard)' : ''}`));
  while (list.children.length > 100) list.lastChild.remove();
}

async function refresh() {
  const [st, wi] = await Promise.all([api('/api/office/state'), api('/api/work-items')]);
  renderState(st); renderItems(wi.items); await loadEvents();
}

$('f-opdracht').addEventListener('submit', async (e) => {
  e.preventDefault(); say('');
  const d = new FormData(e.target);
  const body = { title: d.get('title'), employeeId: d.get('employeeId'), priority: d.get('priority'), description: d.get('description') };
  if (d.get('dueOn')) body.dueOn = d.get('dueOn');
  try { await api('/api/work-items', body); e.target.reset(); await refresh(); } catch (err) { say(err.message); }
});
$('uitloggen').addEventListener('click', async () => { await api('/api/auth/logout', {}).catch(() => {}); location.href = '/login'; });

(async () => {
  try {
    session = await api('/api/session');
    $('wie').textContent = `${session.user.name || session.user.email} · ${session.role === 'owner' ? 'CEO' : 'meekijker'}`;
    $('f-opdracht').hidden = !session.permissions.includes('workitems:write');
    await refresh();
    setInterval(() => refresh().catch((e) => say(e.message)), 30_000);
  } catch (e) { say(e.message); }
})();
