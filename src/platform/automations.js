// Configureerbare achtergrondtaken met eenvoudige in-process planner.
// Productie: dezelfde jobdefinities draaien in een job queue (zie docs/ARCHITECTURE.md).

const TZ = 'Europe/Amsterdam';
export const DAYS = ['zondag', 'maandag', 'dinsdag', 'woensdag', 'donderdag', 'vrijdag', 'zaterdag'];

function tzParts(date) {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: TZ, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', weekday: 'short' })
    .formatToParts(date).map((x) => [x.type, x.value]));
  return { y: +p.year, m: +p.month, d: +p.day, h: +p.hour, min: +p.minute, s: +p.second, wd: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(p.weekday) };
}
/** Lokale Amsterdamse tijd → UTC-instant (houdt rekening met zomer-/wintertijd). */
export function amsToUtc(y, m, d, h, min) {
  const guess = Date.UTC(y, m - 1, d, h, min);
  const p = tzParts(new Date(guess));
  const offset = Date.UTC(p.y, p.m - 1, p.d, p.h, p.min) - guess;
  return new Date(guess - offset);
}

export function nextRun(schedule, from = new Date()) {
  if (schedule.type === 'interval') return new Date(from.getTime() + schedule.minutes * 60000);
  const [hh, mm] = schedule.time.split(':').map(Number);
  const today = tzParts(from);
  for (let k = 0; k < 9; k++) {
    const base = new Date(Date.UTC(today.y, today.m - 1, today.d + k));
    const cand = amsToUtc(base.getUTCFullYear(), base.getUTCMonth() + 1, base.getUTCDate(), hh, mm);
    if (cand <= from) continue;
    if (schedule.type === 'weekly' && tzParts(cand).wd !== schedule.day) continue;
    return cand;
  }
  return null;
}

export function describeSchedule(s) {
  if (s.type === 'interval') return s.minutes < 60 ? `Elke ${s.minutes} minuten` : `Elke ${s.minutes / 60} uur`;
  if (s.type === 'daily') return `Dagelijks om ${s.time}`;
  return `Wekelijks op ${DAYS[s.day]} om ${s.time}`;
}

export function defaultJobs(now = new Date()) {
  const jobs = [
    { id: 'sync_woocommerce', name: 'WooCommerce-synchronisatie', description: 'Reconciliatie van bestellingen, terugbetalingen en voorraad (aanvulling op webhooks).', schedule: { type: 'interval', minutes: 15 }, limits: 'Max. 100 orders per pagina; exponentiële retry (3×).' },
    { id: 'sync_meta', name: 'Meta Ads-update', description: 'Campagne-, advertentieset- en advertentie-inzichten; laatste 7 dagen opnieuw ophalen i.v.m. attributiecorrecties.', schedule: { type: 'interval', minutes: 60 }, limits: 'Respecteert Business Use Case-limieten; backoff bij code 17/613.' },
    { id: 'sync_google_ads', name: 'Google Ads-update', description: 'Campagnes, zoekwoorden en zoektermen via GAQL; laatste 3 dagen herladen i.v.m. conversievertraging.', schedule: { type: 'interval', minutes: 60 }, limits: 'Basic access: operations-quotum per dag; 1 rapportquery per resource.' },
    { id: 'sync_instagram', name: 'Instagram-statistieken', description: 'Account- en mediainzichten (alleen metrics die de Graph API levert).', schedule: { type: 'daily', time: '06:00' }, limits: 'Max. 200 calls/uur per gebruiker.' },
    { id: 'sync_ga4_gsc', name: 'GA4 & Search Console', description: 'Sessies, bronnen, e-commercegebeurtenissen; GSC-gegevens (2–3 dagen vertraging).', schedule: { type: 'daily', time: '06:15' }, limits: 'GA4 Data API-tokens per property; GSC 1.200 query’s/min.' },
    { id: 'ai_daily', name: 'Dagelijkse AI-analyse', description: 'Claude analyseert de afgelopen dag en bereidt aanbevelingen voor (alleen geaggregeerde data, geen persoonsgegevens).', schedule: { type: 'daily', time: '07:00' }, limits: 'Max. 5 Claude-aanroepen per run; tokenbudget per dag instelbaar.' },
    { id: 'weekly_report', name: 'Wekelijkse marketingrapportage', description: 'Genereert het weekrapport en zet het klaar onder Rapportages.', schedule: { type: 'weekly', day: 1, time: '07:30' }, limits: '1 Claude-aanroep.' },
    { id: 'anomaly_monitor', name: 'Monitoring afwijkende resultaten', description: 'Regelgebaseerde detectie (omzet, CPA, ROAS, foutpercentages). Claude wordt alleen aangeroepen bij een afwijking.', schedule: { type: 'interval', minutes: 60 }, limits: 'Max. 3 meldingen per dag per metriek.' },
    { id: 'verify_optimizations', name: 'Controle goedgekeurde optimalisaties', description: 'Meet het resultaat van uitgevoerde acties na de afgesproken meetperiode.', schedule: { type: 'daily', time: '08:00' }, limits: 'Alleen acties met verstreken meetperiode.' },
  ];
  return jobs.map((j) => ({ ...j, enabled: true, lastRun: null, lastStatus: null, nextRun: nextRun(j.schedule, now).toISOString(), runs: [] }));
}

export function validateSchedule(s) {
  if (!s || !['interval', 'daily', 'weekly'].includes(s.type)) return 'Ongeldig schematype.';
  if (s.type === 'interval' && !(Number.isInteger(s.minutes) && s.minutes >= 15 && s.minutes <= 1440)) return 'Interval moet tussen 15 en 1440 minuten liggen (API-limieten).';
  if (s.type !== 'interval' && !/^([01]\d|2[0-3]):[0-5]\d$/.test(s.time || '')) return 'Tijd moet het formaat UU:MM hebben.';
  if (s.type === 'weekly' && !(Number.isInteger(s.day) && s.day >= 0 && s.day <= 6)) return 'Ongeldige dag.';
  return null;
}

/** Voert een job uit. In demo-modus wordt er niets extern aangeroepen. */
export async function runJob(job, { demo = true } = {}) {
  const started = new Date();
  const outcome = demo
    ? { status: 'gesimuleerd', message: 'Demo-modus: geen koppeling actief, geen externe API- of Claude-aanroepen gedaan.' }
    : { status: 'overgeslagen', message: 'Connector niet geconfigureerd.' };
  job.lastRun = started.toISOString(); job.lastStatus = outcome.status;
  job.nextRun = nextRun(job.schedule, started).toISOString();
  job.runs.unshift({ ts: job.lastRun, ...outcome, durationMs: Date.now() - started.getTime() });
  job.runs = job.runs.slice(0, 20);
  return outcome;
}
