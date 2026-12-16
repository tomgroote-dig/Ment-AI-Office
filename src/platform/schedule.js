// Tijdrekening voor geplande achtergrondtaken (Europe/Amsterdam, zomer- en wintertijd).
// Overgenomen uit Menté Dashboard 0.4.0 (automations.js). De gesimuleerde jobs van het dashboard zijn bewust
// niet meegenomen: in het AI Office bestaan alleen taken die echt iets doen.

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

export function validateSchedule(s) {
  if (!s || !['interval', 'daily', 'weekly'].includes(s.type)) return 'Ongeldig schematype.';
  if (s.type === 'interval' && !(Number.isInteger(s.minutes) && s.minutes >= 15 && s.minutes <= 1440)) return 'Interval moet tussen 15 en 1440 minuten liggen (API-limieten).';
  if (s.type !== 'interval' && !/^([01]\d|2[0-3]):[0-5]\d$/.test(s.time || '')) return 'Tijd moet het formaat UU:MM hebben.';
  if (s.type === 'weekly' && !(Number.isInteger(s.day) && s.day >= 0 && s.day <= 6)) return 'Ongeldige dag.';
  return null;
}
