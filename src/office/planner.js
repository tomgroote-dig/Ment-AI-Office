// Planner: achtergrondtaken die op de server draaien, onafhankelijk van een geopende browser.
//  * dashboard-gebeurtenissen ophalen (alleen als de koppeling is ingesteld), elke EVENTS_POLL_SECONDS (min. 30 s);
//  * verlopen sessies en inlogblokkades opruimen, elk uur.
// Een taak loopt nooit dubbel; bij een fout wacht de volgende ronde langer (tot 15 minuten).
import { createDashboardClient } from './dashboardClient.js';
import { syncDashboardEvents } from './eventSync.js';

export function createPlanner({ config, db, auth, log, client = null, setTimer = setTimeout, clearTimer = clearTimeout }) {
  const timers = new Map();
  let stopped = true;
  const dash = config.dashboard
    ? client || createDashboardClient({ url: config.dashboard.url, keyId: config.dashboard.keyId, signingKey: config.dashboard.signingKey, restStyle: config.dashboard.restStyle, timeoutMs: config.dashboard.timeoutMs, log })
    : null;

  const jobs = [
    { id: 'dashboard_events', enabled: !!dash, everyMs: (config.dashboard?.pollSeconds || 60) * 1000, run: () => syncDashboardEvents({ db, client: dash, log }) },
    { id: 'auth_cleanup', enabled: true, everyMs: 3600_000, run: () => auth.cleanup() },
  ];
  const state = new Map(jobs.map((j) => [j.id, { running: false, failures: 0, lastRunAt: null, lastStatus: null }]));

  async function tick(job) {
    const s = state.get(job.id);
    if (stopped || s.running) return;
    s.running = true;
    try { await job.run(); s.failures = 0; s.lastStatus = 'ok'; }
    catch (e) { s.failures++; s.lastStatus = 'fout'; log?.warn('Achtergrondtaak mislukt', { event: 'job_failed', job: job.id, failures: s.failures, error: e }); }
    finally { s.running = false; s.lastRunAt = new Date().toISOString(); }
    if (!stopped) {
      const delay = Math.min(15 * 60_000, job.everyMs * 2 ** Math.min(s.failures, 4));
      timers.set(job.id, setTimer(() => tick(job), delay));
    }
  }

  return {
    start() {
      if (!stopped) return;
      stopped = false;
      for (const j of jobs.filter((x) => x.enabled)) timers.set(j.id, setTimer(() => tick(j), 5_000 + Math.floor(Math.random() * 5_000)));
      log?.info('Planner gestart', { event: 'planner_started', jobs: jobs.filter((x) => x.enabled).map((x) => x.id) });
    },
    stop() { stopped = true; for (const t of timers.values()) clearTimer(t); timers.clear(); },
    status: () => jobs.map((j) => ({ id: j.id, enabled: j.enabled, everySeconds: j.everyMs / 1000, ...state.get(j.id), running: undefined })),
    runNow: (id) => { const j = jobs.find((x) => x.id === id && x.enabled); return j ? j.run() : Promise.reject(new Error('Onbekende of uitgeschakelde taak.')); },
  };
}
