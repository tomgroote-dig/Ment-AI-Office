// Centrale configuratie van het AI Office uit omgevingsvariabelen. Valideert bij het opstarten en faalt hard bij
// ontbrekende of onveilige instellingen. Geheimen worden nooit gelogd; gebruik describeConfig() voor een veilige samenvatting.
// Overgenomen uit Menté Dashboard 0.4.0 (src/server/config.js) en aangepast: geen demomodus, geen WooCommerce,
// wel de beveiligde koppeling met het Menté Dashboard (Office-API mente-office/v1, alleen lezen).
import crypto from 'node:crypto';

const bool = (v, d = false) => (v === undefined || v === '' ? d : /^(1|true|yes|ja|on)$/i.test(String(v)));
const int = (v, d) => { const n = Number.parseInt(v, 10); return Number.isFinite(n) ? n : d; };

export class ConfigError extends Error {}

export function loadConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'development';
  // Op Railway altijd productie, ook als NODE_ENV vergeten is.
  const onRailway = !!(env.RAILWAY_ENVIRONMENT_ID || env.RAILWAY_PROJECT_ID || env.RAILWAY_SERVICE_ID);
  const isProd = nodeEnv === 'production' || onRailway;
  const dashUrl = (env.DASHBOARD_URL || '').replace(/\/+$/, '');
  const cfg = {
    nodeEnv: isProd ? 'production' : nodeEnv, isProd, onRailway,
    port: int(env.PORT, 3000),
    host: env.HOST || (isProd ? '0.0.0.0' : '127.0.0.1'),
    appUrl: (env.APP_URL || '').replace(/\/+$/, ''),
    trustProxy: bool(env.TRUST_PROXY, isProd),
    databaseUrl: env.DATABASE_URL || '',
    databaseSsl: env.DATABASE_SSL || 'auto', // auto | require | disable
    dbPoolMax: int(env.DB_POOL_MAX, 10),
    migrateOnStart: bool(env.MIGRATE_ON_START, true),
    sessionSecret: env.SESSION_SECRET || '',
    // Kortere sessies dan het dashboard: het kantoor toont goedkeuringen en briefings.
    sessionIdleHours: Math.min(12, Math.max(1, int(env.SESSION_IDLE_HOURS, 8))),
    sessionAbsoluteDays: Math.min(14, Math.max(1, int(env.SESSION_ABSOLUTE_DAYS, 7))),
    credentialsKey: env.CREDENTIALS_ENCRYPTION_KEY || '',
    setupToken: env.SETUP_TOKEN || '',
    bootstrapOrgSlug: env.BOOTSTRAP_ORG_SLUG || 'mente-essentials',
    bootstrapOrgName: env.BOOTSTRAP_ORG_NAME || 'Menté Essentials',
    // Optioneel: Cloudflare Access als extra laag vóór de eigen login.
    cfAccess: env.CF_ACCESS_TEAM_DOMAIN || env.CF_ACCESS_AUD ? { teamDomain: env.CF_ACCESS_TEAM_DOMAIN || '', aud: env.CF_ACCESS_AUD || '' } : null,
    // Koppeling met het Menté Dashboard: een eigen service-identiteit (Ed25519), alleen lezen.
    // De privésleutel staat alleen hier (Railway-variabele); het dashboard kent alleen de publieke sleutel.
    dashboard: dashUrl || env.OFFICE_KEY_ID || env.OFFICE_SIGNING_KEY ? {
      url: dashUrl,
      restStyle: env.DASHBOARD_REST_STYLE === 'pretty' ? 'pretty' : 'query', // query: ?rest_route=/… (werkt altijd op WordPress)
      keyId: env.OFFICE_KEY_ID || '',
      signingKey: env.OFFICE_SIGNING_KEY || '',
      timeoutMs: Math.min(30000, Math.max(2000, int(env.DASHBOARD_TIMEOUT_MS, 15000))),
      pollSeconds: Math.max(30, int(env.EVENTS_POLL_SECONDS, 60)),
    } : null,
    // Tweefactorauthenticatie is altijd verplicht (Tom, 16-12-2026). Niet uit te schakelen.
    mfaRequired: true,
    // Het AI Office voert zelf nooit externe wijzigingen uit: dat doet alleen de beleidsmotor in het dashboard.
    externalWritesEnabled: false,
    slowRequestMs: int(env.SLOW_REQUEST_MS, 1000),
    logLevel: env.LOG_LEVEL || (isProd ? 'info' : 'debug'),
    version: env.npm_package_version || '0.1.0',
    commit: (env.RAILWAY_GIT_COMMIT_SHA || env.GIT_COMMIT || '').slice(0, 12) || null,
  };
  validate(cfg);
  return cfg;
}

function validate(cfg) {
  const errors = [];
  if (cfg.isProd) {
    if (!cfg.databaseUrl) errors.push('DATABASE_URL ontbreekt (verplicht in productie).');
    if (cfg.sessionSecret.length < 32) errors.push('SESSION_SECRET ontbreekt of is korter dan 32 tekens.');
    if (!/^https:\/\//.test(cfg.appUrl)) errors.push('APP_URL moet in productie met https:// beginnen (bijv. https://office.mente-essentials.com).');
    if (!cfg.credentialsKey) errors.push('CREDENTIALS_ENCRYPTION_KEY ontbreekt (verplicht in productie voor tweefactorauthenticatie).');
  }
  if (cfg.credentialsKey && decodeKey(cfg.credentialsKey) === null) errors.push('CREDENTIALS_ENCRYPTION_KEY moet 32 bytes zijn (64 hex-tekens of base64).');
  if (cfg.cfAccess && (!cfg.cfAccess.teamDomain || !cfg.cfAccess.aud)) errors.push('Stel zowel CF_ACCESS_TEAM_DOMAIN als CF_ACCESS_AUD in (of geen van beide).');
  const d = cfg.dashboard;
  if (d) {
    if (!d.url || !d.keyId || !d.signingKey) errors.push('Stel DASHBOARD_URL, OFFICE_KEY_ID en OFFICE_SIGNING_KEY samen in (of geen van drieën).');
    // Alleen https; uitzondering voor een lokale testserver buiten productie.
    if (d.url && !/^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(d.url) && (cfg.isProd || !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(d.url))) errors.push('DASHBOARD_URL moet https://<host> zijn, zonder pad (bijv. https://mente-essentials.com).');
    if (d.keyId && !/^[a-z0-9]{8}$/.test(d.keyId)) errors.push('OFFICE_KEY_ID moet de sleutel-ID van 8 tekens uit het dashboard zijn.');
    if (d.signingKey && decodeKey(d.signingKey) === null) errors.push('OFFICE_SIGNING_KEY moet een privésleutel (seed) van 32 bytes zijn, base64 of hex.');
  }
  if (errors.length) throw new ConfigError(`Configuratiefout:\n- ${errors.join('\n- ')}`);
}

export function decodeKey(v) {
  if (!v) return null;
  const buf = /^[0-9a-f]{64}$/i.test(v) ? Buffer.from(v, 'hex') : Buffer.from(v, 'base64');
  return buf.length === 32 ? buf : null;
}

/** Veilige samenvatting voor logs: geen geheimen, alleen of iets is ingesteld. */
export function describeConfig(cfg) {
  return {
    nodeEnv: cfg.nodeEnv, host: cfg.host, port: cfg.port, appUrl: cfg.appUrl || null, trustProxy: cfg.trustProxy,
    database: cfg.databaseUrl ? 'ingesteld' : 'niet ingesteld', sessionSecret: cfg.sessionSecret ? 'ingesteld' : 'niet ingesteld',
    credentialsKey: cfg.credentialsKey ? 'ingesteld' : 'niet ingesteld', setupToken: cfg.setupToken ? 'ingesteld' : 'niet ingesteld',
    dashboard: cfg.dashboard ? { url: cfg.dashboard.url, keyId: cfg.dashboard.keyId, signingKey: cfg.dashboard.signingKey ? 'ingesteld' : 'ontbreekt', pollSeconds: cfg.dashboard.pollSeconds } : 'niet gekoppeld',
    cloudflareAccess: cfg.cfAccess ? 'aan' : 'uit',
    mfaRequired: cfg.mfaRequired, externalWritesEnabled: cfg.externalWritesEnabled, version: cfg.version, commit: cfg.commit,
  };
}

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
