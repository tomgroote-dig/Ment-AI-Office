// Database: migraties, auditketen (append-only), werkopdrachten (geen extern effect, vaste statusovergangen),
// synchronisatie van dashboard-gebeurtenissen (idempotent, cursor) en de kantoortoestand (alleen echte gegevens).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { freshDatabase } from './helpers/pg.js';
import { listMigrations } from '../src/platform/db/migrate.js';
import { audit, verifyAudit, listAudit } from '../src/office/audit.js';
import { createWorkItem, transitionWorkItem, listWorkItems, TRANSITIONS } from '../src/office/workItems.js';
import { syncDashboardEvents } from '../src/office/eventSync.js';
import { officeState, officeEvents } from '../src/office/state.js';
import { createDashboardClient, privateKeyFromSeed, publicKeyBase64 } from '../src/office/dashboardClient.js';
import { startFakeDashboard } from './helpers/fake-dashboard.js';

const fresh = await freshDatabase();
after(async () => { await fresh?.cleanup(); });
const skip = !fresh && 'Geen PostgreSQL beschikbaar';
const db = fresh?.db;

async function user() {
  const org = (await db.query("INSERT INTO organizations (slug, name) VALUES ($1, 'Test') RETURNING id", [`t-${crypto.randomBytes(3).toString('hex')}`])).rows[0];
  const u = (await db.query("INSERT INTO users (email) VALUES ($1) RETURNING id", [`${crypto.randomBytes(4).toString('hex')}@x.nl`])).rows[0];
  await db.query("INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, 'owner')", [org.id, u.id]);
  return { userId: u.id, label: 'user:test' };
}

test('migraties: in volgorde en uniek genummerd', { skip }, async () => {
  const m = listMigrations();
  assert.deepEqual(m.map((x) => x.version), ['0001', '0002']);
  const r = await db.query('SELECT version FROM schema_migrations ORDER BY version');
  assert.deepEqual(r.rows.map((x) => x.version), ['0001', '0002']);
});

test('audit: hash-keten klopt, regels zijn niet te wijzigen of te verwijderen', { skip }, async () => {
  for (let i = 0; i < 5; i++) await audit(db, { actor: 'test', action: 'test.entry', subject: String(i), details: { i, z: 'ä' } });
  const v = await verifyAudit(db);
  assert.equal(v.ok, true); assert.ok(v.count >= 5);
  await assert.rejects(db.query("UPDATE audit_log SET actor = 'aanvaller' WHERE seq = 1"), /append-only/);
  await assert.rejects(db.query('DELETE FROM audit_log WHERE seq = 1'), /append-only/);
  await assert.rejects(db.query('TRUNCATE audit_log'), /append-only/);
  const list = await listAudit(db, { limit: 2 });
  assert.equal(list.length, 2); assert.ok(list[0].seq > list[1].seq);
  // Gelijktijdig schrijven: geen dubbele volgnummers, keten blijft geldig.
  await Promise.all(Array.from({ length: 10 }, (_, i) => audit(db, { actor: 'test', action: 'test.parallel', details: { i } })));
  assert.equal((await verifyAudit(db)).ok, true);
  await assert.rejects(audit(db, { actor: 'x', action: 'DROP TABLE' }), /Ongeldige auditactie/);
});

test('werkopdrachten: afdeling uit het register, nooit extern effect, onbekende velden geweigerd', { skip }, async () => {
  const actor = await user();
  const w = await createWorkItem(db, { title: 'Blogonderwerpen voor januari', employeeId: 'seo_specialist', priority: 'hoog', dueOn: '2027-01-05' }, actor);
  assert.equal(w.department, 'website'); assert.equal(w.status, 'nieuw'); assert.equal(w.externalEffect, false);
  await assert.rejects(createWorkItem(db, { title: 'x', employeeId: 'seo_specialist' }, actor), /titel/);
  await assert.rejects(createWorkItem(db, { title: 'Iets', employeeId: 'hacker' }, actor), /Onbekende medewerker/);
  await assert.rejects(createWorkItem(db, { title: 'Iets', employeeId: 'seo_specialist', department: 'leiding' }, actor), /Onbekend veld/);
  await assert.rejects(createWorkItem(db, { title: 'Iets', employeeId: 'seo_specialist', externalEffect: true }, actor), /Onbekend veld/);
  await assert.rejects(createWorkItem(db, { title: 'Iets', employeeId: 'seo_specialist', dueOn: 'morgen' }, actor), /datum/);
  await assert.rejects(db.query('UPDATE work_items SET external_effect = true WHERE id = $1', [w.id]), /check/i, 'ook rechtstreeks in de database onmogelijk');
  const ev = (await db.query('SELECT type, employee_id FROM office_events WHERE work_item_id = $1', [w.id])).rows;
  assert.deepEqual(ev, [{ type: 'werkopdracht_aangemaakt', employee_id: 'seo_specialist' }]);
});

test('werkopdrachten: alleen toegestane statusovergangen, met versiecontrole en audit', { skip }, async () => {
  const actor = await user();
  const w = await createWorkItem(db, { title: 'Weekrapport', employeeId: 'data_analyst' }, actor);
  await assert.rejects(transitionWorkItem(db, w.id, { to: 'afgerond', version: 1 }, actor), /niet toegestaan/);
  const a = await transitionWorkItem(db, w.id, { to: 'ingepland', version: 1 }, actor);
  await assert.rejects(transitionWorkItem(db, w.id, { to: 'in_behandeling', version: 1 }, actor), /intussen gewijzigd/);
  const b = await transitionWorkItem(db, w.id, { to: 'in_behandeling', version: a.version }, actor);
  const c = await transitionWorkItem(db, w.id, { to: 'ter_beoordeling', version: b.version }, actor);
  const d = await transitionWorkItem(db, w.id, { to: 'afgerond', version: c.version }, actor);
  assert.equal(d.status, 'afgerond');
  await assert.rejects(transitionWorkItem(db, w.id, { to: 'in_behandeling', version: d.version }, actor), /niet toegestaan/);
  await assert.rejects(transitionWorkItem(db, crypto.randomUUID(), { to: 'ingepland', version: 1 }, actor), /niet gevonden/);
  await assert.rejects(transitionWorkItem(db, 'geen-uuid', { to: 'ingepland', version: 1 }, actor), /niet gevonden/);
  assert.deepEqual(TRANSITIONS.afgerond, []); assert.deepEqual(TRANSITIONS.geannuleerd, []);
  const auditRows = (await db.query("SELECT action FROM audit_log WHERE subject = $1 ORDER BY seq", [w.id])).rows.map((r) => r.action);
  assert.deepEqual(auditRows, ['workitem.created', 'workitem.transition', 'workitem.transition', 'workitem.transition', 'workitem.transition']);
  assert.ok((await listWorkItems(db, { status: 'afgerond' })).some((x) => x.id === w.id));
  await assert.rejects(listWorkItems(db, { status: 'alles' }), /Onbekende status/);
});

test('gebeurtenissen: synchronisatie met cursor, idempotent, medewerker uit de taak; fout laat cursor staan', { skip }, async () => {
  const seed = crypto.randomBytes(32);
  const events = [
    { seq: 11, ts: '2026-12-16T10:00:00+00:00', type: 'task_submitted', taskId: 'T1', details: { kind: 'analysis', employee: 'meta_ads_specialist', title: 'x' } },
    { seq: 12, ts: '2026-12-16T10:00:05+00:00', type: 'task_running', taskId: 'T1', details: {} },
    { seq: 15, ts: null, type: 'task_succeeded', taskId: 'T1', details: {} },
    { seq: 16, ts: '2026-12-16T10:01:00+00:00', type: 'task_submitted', taskId: 'T2', details: { employee: 'onbekend_persoon' } },
  ];
  const fake = await startFakeDashboard({ keyId: 'abcdabcd', publicKeyB64: publicKeyBase64(privateKeyFromSeed(seed)), events });
  const client = createDashboardClient({ url: fake.url, keyId: 'abcdabcd', signingKey: seed.toString('base64') });
  try {
    const r1 = await syncDashboardEvents({ db, client, limit: 2 });
    assert.equal(r1.received, 4); assert.equal(r1.cursor, 16);
    const r2 = await syncDashboardEvents({ db, client });
    assert.equal(r2.received, 0, 'tweede ronde voegt niets toe');
    const rows = (await db.query("SELECT type, employee_id, dashboard_seq FROM office_events WHERE source = 'dashboard' ORDER BY dashboard_seq")).rows;
    assert.deepEqual(rows.map((r) => [r.type, r.employee_id, Number(r.dashboard_seq)]), [
      ['taak_task_submitted', 'meta_ads_specialist', 11], ['taak_task_running', 'meta_ads_specialist', 12], ['taak_task_succeeded', 'meta_ads_specialist', 15], ['taak_task_submitted', null, 16]]);
    // Nieuwe gebeurtenis, maar het dashboard faalt: cursor blijft staan en de fout wordt bewaard.
    fake.state.events.push({ seq: 20, ts: null, type: 'task_failed', taskId: 'T2', details: {} });
    fake.state.failNext = 503;
    await assert.rejects(syncDashboardEvents({ db, client }));
    let st = (await db.query("SELECT cursor, last_error FROM sync_state WHERE name = 'dashboard_events'")).rows[0];
    assert.equal(Number(st.cursor), 16); assert.match(st.last_error, /503/);
    await syncDashboardEvents({ db, client });
    st = (await db.query("SELECT cursor, last_error FROM sync_state WHERE name = 'dashboard_events'")).rows[0];
    assert.equal(Number(st.cursor), 20); assert.equal(st.last_error, null);
    // Een dashboard dat terugspringt of rommel stuurt, wordt geweigerd.
    fake.state.events = [{ seq: 3, ts: null, type: 'task_x', taskId: null, details: {} }];
    await db.query("UPDATE sync_state SET cursor = 0 WHERE name = 'dashboard_events'");
    await syncDashboardEvents({ db, client }); // seq 3 is nieuw voor cursor 0 en wordt bewaard
    fake.state.events = [{ seq: 30, ts: null, type: 'DROP TABLE', taskId: null, details: {} }];
    await assert.rejects(syncDashboardEvents({ db, client }), /Ongeldige gebeurtenis/);
  } finally { await fake.close(); }
});

test('kantoortoestand: 13 ruimtes, 10 medewerkers, activiteit alleen uit echte opdrachten en gebeurtenissen', { skip }, async () => {
  const actor = await user();
  const st0 = await officeState(db, { dashboardConfigured: false });
  assert.equal(st0.rooms.length, 13); assert.equal(st0.employees.length, 10);
  assert.equal(st0.dashboard.configured, false); assert.equal(st0.externalWritesEnabled, false);
  const fc = st0.employees.find((e) => e.id === 'financial_controller');
  assert.equal(fc.activity, 'beschikbaar'); assert.equal(fc.lastEvent, null, 'zonder gebeurtenis geen activiteit');
  const w = await createWorkItem(db, { title: 'Kosten december', employeeId: 'financial_controller' }, actor);
  await transitionWorkItem(db, w.id, { to: 'ingepland', version: 1 }, actor);
  await transitionWorkItem(db, w.id, { to: 'in_behandeling', version: 2 }, actor);
  const st1 = await officeState(db, { dashboardConfigured: true });
  const fc1 = st1.employees.find((e) => e.id === 'financial_controller');
  assert.equal(fc1.activity, 'bezig'); assert.equal(fc1.openWorkItems, 1); assert.equal(fc1.lastEvent.type, 'werkopdracht_status');
  assert.equal(st1.dashboard.configured, true);
  const ev = await officeEvents(db, { limit: 3 });
  assert.equal(ev.events.length, 3); assert.ok(ev.events[0].id < ev.events[2].id);
  const more = await officeEvents(db, { after: ev.next });
  assert.equal(more.events.length, 0);
  await assert.rejects(db.query('DELETE FROM office_events'), /append-only/);
});
