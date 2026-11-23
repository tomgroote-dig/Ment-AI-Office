// Centrale configuratie uit omgevingsvariabelen. Valideert bij het opstarten en faalt hard bij ontbrekende productie-instellingen.
// Geheimen worden nooit gelogd; gebruik describeConfig() voor een veilige samenvatting.
import crypto from 'node:crypto';

const bool = (v, d = false) => (v === undefined || v === '' ? d : /^(1|true|yes|ja|on)$/i.test(String(v)));
const int = (v, d) => { const n = Number.parseInt(v, 10); return Number.isFinite(n) ? n : d; };

export class ConfigError extends Error {}

export function loadConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'development';
  // Op Railway altijd productie, ook als NODE_ENV vergeten is: de demo (zonder inlog) mag nooit publiek draaien.
  const onRailway = !!(env.RAILWAY_ENVIRONMENT_ID || env.RAILWAY_PROJECT_ID || env.RAILWAY_SERVICE_ID);
  const isProd = nodeEnv === 'production' || onRailway;
  // In productie is de modus altijd 'production': demonstratiegegevens kunnen daar nooit worden geladen.
  const mode = isProd ? 'production' : (env.APP_MODE === 'production' ? 'production' : 'demo');
  const cfg = {
    nodeEnv: isProd ? 'production' : nodeEnv, isProd, mode, onRailway,
    port: int(env.PORT, 3000),
    host: env.HOST || (isProd ? '0.0.0.0' : '127.0.0.1'),
    appUrl: (env.APP_URL || '').replace(/\/+$/, ''),
    trustProxy: bool(env.TRUST_PROXY, isProd),
    databaseUrl: env.DATABASE_URL || '',
    databaseSsl: env.DATABASE_SSL || 'auto', // auto | require | disable
    dbPoolMax: int(env.DB_POOL_MAX, 10),
    migrateOnStart: bool(env.MIGRATE_ON_START, true),
    sessionSecret: env.SESSION_SECRET || '',
    sessionIdleHours: int(env.SESSION_IDLE_HOURS, 12),
    sessionAbsoluteDays: int(env.SESSION_ABSOLUTE_DAYS, 14),
    credentialsKey: env.CREDENTIALS_ENCRYPTION_KEY || '',
    setupToken: env.SETUP_TOKEN || '',
    bootstrapOrgSlug: env.BOOTSTRAP_ORG_SLUG || 'mente-essentials',
    bootstrapOrgName: env.BOOTSTRAP_ORG_NAME || 'Menté Essentials',
    // Optioneel: Cloudflare Access als extra laag vóór de eigen login (zie docs/CLOUDFLARE-ACCESS.md)
    cfAccess: env.CF_ACCESS_TEAM_DOMAIN || env.CF_ACCESS_AUD ? { teamDomain: env.CF_ACCESS_TEAM_DOMAIN || '', aud: env.CF_ACCESS_AUD || '' } : null,
    woo: {
      url: (env.WOOCOMMERCE_URL || '').replace(/\/+$/, ''),
      consumerKey: env.WOOCOMMERCE_CONSUMER_KEY || '',
      consumerSecret: env.WOOCOMMERCE_CONSUMER_SECRET || '',
      authMode: env.WOOCOMMERCE_AUTH_MODE === 'query' ? 'query' : 'header',
      syncFrom: env.WOOCOMMERCE_SYNC_FROM || '', // ISO-datum; standaard 24 maanden terug
      syncIntervalMinutes: Math.max(15, int(env.WOOCOMMERCE_SYNC_INTERVAL_MINUTES, 30)),
      timeoutMs: int(env.WOOCOMMERCE_TIMEOUT_MS, 20000),
    },
    // Tweefactorauthenticatie: in productie altijd verplicht (niet uit te schakelen).
    mfaRequired: isProd ? true : bool(env.MFA_REQUIRED, mode === 'production'),
    externalWritesEnabled: false, // Fase 4: alle externe schrijfacties hard uitgeschakeld (niet via env te wijzigen).
    slowRequestMs: int(env.SLOW_REQUEST_MS, 1000),
    logLevel: env.LOG_LEVEL || (isProd ? 'info' : 'debug'),
    version: env.npm_package_version || '0.4.0',
    commit: (env.RAILWAY_GIT_COMMIT_SHA || env.GIT_COMMIT || '').slice(0, 12) || null,
    stateFile: env.STATE_FILE || '',
    demoToken: env.DASHBOARD_TOKEN || '',
  };
  validate(cfg, env);
  return cfg;
}

function validate(cfg, env) {
  const errors = [];
  if (cfg.mode === 'production') {
    if (!cfg.databaseUrl) errors.push('DATABASE_URL ontbreekt (verplicht in productie).');
    if (cfg.sessionSecret.length < 32) errors.push('SESSION_SECRET ontbreekt of is korter dan 32 tekens.');
    if (cfg.isProd && !/^https:\/\//.test(cfg.appUrl)) errors.push('APP_URL moet in productie met https:// beginnen (bijv. https://dashboard.mente-essentials.com).');
    if (cfg.isProd && !cfg.credentialsKey) errors.push('CREDENTIALS_ENCRYPTION_KEY ontbreekt (verplicht in productie voor tweefactorauthenticatie en koppelingssleutels).');
    if (cfg.credentialsKey && decodeKey(cfg.credentialsKey) === null) errors.push('CREDENTIALS_ENCRYPTION_KEY moet 32 bytes zijn (64 hex-tekens of base64).');
    // Alleen https; uitzondering voor een lokale testserver buiten NODE_ENV=production (geautomatiseerde tests met een nep-WooCommerce).
    if (cfg.woo.url && !/^https:\/\//.test(cfg.woo.url) && (cfg.isProd || !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(cfg.woo.url))) errors.push('WOOCOMMERCE_URL moet met https:// beginnen.');
    if (env.APP_MODE === 'demo' && cfg.isProd) errors.push('APP_MODE=demo is niet toegestaan als NODE_ENV=production.');
  }
  if (cfg.cfAccess && (!cfg.cfAccess.teamDomain || !cfg.cfAccess.aud)) errors.push('Stel zowel CF_ACCESS_TEAM_DOMAIN als CF_ACCESS_AUD in (of geen van beide).');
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
    mode: cfg.mode, nodeEnv: cfg.nodeEnv, host: cfg.host, port: cfg.port, appUrl: cfg.appUrl || null, trustProxy: cfg.trustProxy,
    database: cfg.databaseUrl ? 'ingesteld' : 'niet ingesteld', sessionSecret: cfg.sessionSecret ? 'ingesteld' : 'niet ingesteld',
    credentialsKey: cfg.credentialsKey ? 'ingesteld' : 'niet ingesteld', setupToken: cfg.setupToken ? 'ingesteld' : 'niet ingesteld',
    woocommerce: cfg.woo.url ? { url: cfg.woo.url, sleutels: cfg.woo.consumerKey && cfg.woo.consumerSecret ? 'ingesteld' : 'ontbreken', authMode: cfg.woo.authMode } : 'niet ingesteld',
    cloudflareAccess: cfg.cfAccess ? 'aan' : 'uit',
    mfaRequired: cfg.mfaRequired, externalWritesEnabled: cfg.externalWritesEnabled, version: cfg.version, commit: cfg.commit,
  };
}

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
