// Inlogpagina: wachtwoord → tweede factor (instellen of controleren) → kantoor.
const $ = (id) => document.getElementById(id);
const forms = ['f-login', 'f-verify', 'f-enroll', 'f-setup', 's-recovery'];
const show = (id) => { for (const f of forms) $(f).hidden = f !== id; const first = $(id).querySelector('input'); if (first) first.focus(); };
const say = (text) => { const m = $('melding'); m.textContent = text || ''; m.hidden = !text; };

async function call(path, body) {
  const r = await fetch(path, { method: body ? 'POST' : 'GET', credentials: 'same-origin', headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `Fout ${r.status}`);
  return j;
}

async function enroll() {
  const s = await call('/api/auth/mfa/start', {});
  $('secret').textContent = s.secret;
  $('uri').href = s.uri;
  show('f-enroll');
}

async function route() {
  const st = await call('/api/auth/state');
  if (!st.loggedIn) return show(st.setup ? 'f-setup' : 'f-login');
  if (st.mfa === 'ok') { location.href = '/'; return; }
  if (st.mfa === 'enroll') return enroll();
  return show('f-verify');
}

const onSubmit = (id, fn) => $(id).addEventListener('submit', async (e) => {
  e.preventDefault(); say('');
  const btn = e.target.querySelector('button'); btn.disabled = true;
  try { await fn(new FormData(e.target)); } catch (err) { say(err.message); } finally { btn.disabled = false; }
});

onSubmit('f-login', async (d) => { await call('/api/auth/login', { email: d.get('email'), password: d.get('password') }); await route(); });
onSubmit('f-verify', async (d) => {
  const rc = String(d.get('recovery') || '').trim();
  await call('/api/auth/mfa/verify', rc ? { recoveryCode: rc } : { code: d.get('code') });
  location.href = '/';
});
onSubmit('f-enroll', async (d) => {
  const r = await call('/api/auth/mfa/enroll', { code: d.get('code') });
  $('codes').replaceChildren(...r.recoveryCodes.map((c) => Object.assign(document.createElement('li'), { textContent: c })));
  show('s-recovery');
});
onSubmit('f-setup', async (d) => {
  await call('/api/setup', { token: d.get('token'), name: d.get('name'), email: d.get('email'), password: d.get('password') });
  say('Installatie voltooid. Log nu in.'); show('f-login');
});

route().catch((e) => say(e.message));
