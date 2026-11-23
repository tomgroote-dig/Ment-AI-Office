// Minimale PostgreSQL-client (wire protocol v3) — UITSLUITEND voor lokale ontwikkeling en tests
// wanneer het npm-pakket 'pg' (nog) niet is geïnstalleerd. Productie gebruikt altijd 'pg' (zie db/index.js).
// Ondersteunt: trust- en cleartext-authenticatie, simple query (zonder parameters) en extended query (met parameters).
// Typeconversie volgt de standaard van 'pg': int2/int4/float → number, int8/numeric → string, bool, json(b), timestamp(tz) → Date.
import net from 'node:net';

const TYPE = { BOOL: 16, INT8: 20, INT2: 21, INT4: 23, OID: 26, JSON: 114, FLOAT4: 700, FLOAT8: 701, TIMESTAMP: 1114, TIMESTAMPTZ: 1184, JSONB: 3802, BYTEA: 17 };

function parseValue(oid, text) {
  if (text === null) return null;
  switch (oid) {
    case TYPE.BOOL: return text === 't';
    case TYPE.INT2: case TYPE.INT4: case TYPE.OID: case TYPE.FLOAT4: case TYPE.FLOAT8: return Number(text);
    case TYPE.JSON: case TYPE.JSONB: return JSON.parse(text);
    case TYPE.TIMESTAMPTZ: return new Date(text.replace(' ', 'T').replace(/([+-]\d\d)$/, '$1:00'));
    case TYPE.TIMESTAMP: return new Date(text.replace(' ', 'T'));
    case TYPE.BYTEA: return Buffer.from(text.slice(2), 'hex');
    default: return text; // int8, numeric, uuid, text, date … als tekst (zoals 'pg')
  }
}

function serialize(v) {
  if (v === null || v === undefined) return null;
  if (v instanceof Date) return v.toISOString();
  if (Buffer.isBuffer(v)) return `\\x${v.toString('hex')}`;
  if (Array.isArray(v)) return `{${v.map((x) => (x === null ? 'NULL' : `"${String(x).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`)).join(',')}}`;
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

class PgError extends Error {
  constructor(fields) { super(fields.M || 'PostgreSQL-fout'); this.code = fields.C; this.detail = fields.D; this.severity = fields.S; this.constraint = fields.n; }
}

class Connection {
  constructor(cfg) { this.cfg = cfg; this.buf = Buffer.alloc(0); this.waiters = []; this.queue = Promise.resolve(); }

  connect() {
    return new Promise((resolve, reject) => {
      const s = net.createConnection({ host: this.cfg.host, port: this.cfg.port });
      s.setNoDelay(true); // geen Nagle-vertraging (anders ~40 ms per query door delayed ACK)
      this.socket = s;
      s.on('data', (d) => { this.buf = Buffer.concat([this.buf, d]); this.pump(); });
      s.on('error', (e) => { this.fail(e); reject(e); });
      s.on('close', () => this.fail(new Error('Databaseverbinding gesloten')));
      s.once('connect', async () => {
        try {
          const params = Buffer.from(`user\0${this.cfg.user}\0database\0${this.cfg.database}\0client_encoding\0UTF8\0\0`);
          const head = Buffer.alloc(8); head.writeInt32BE(8 + params.length, 0); head.writeInt32BE(196608, 4);
          s.write(Buffer.concat([head, params]));
          for (;;) {
            const m = await this.next();
            if (m.type === 'R') {
              const code = m.body.readInt32BE(0);
              if (code === 0) continue;
              if (code === 3) { this.send('p', Buffer.from(`${this.cfg.password || ''}\0`)); continue; }
              throw new Error('Deze testdriver ondersteunt alleen trust/cleartext-authenticatie. Installeer het pakket "pg" (npm install).');
            }
            if (m.type === 'E') throw new PgError(parseFields(m.body));
            if (m.type === 'Z') break;
          }
          resolve(this);
        } catch (e) { reject(e); s.destroy(); }
      });
    });
  }

  fail(e) { this.dead = e; while (this.waiters.length) this.waiters.shift().reject(e); }
  pump() {
    while (this.buf.length >= 5 && this.waiters.length) {
      const len = this.buf.readInt32BE(1);
      if (this.buf.length < len + 1) return;
      const type = String.fromCharCode(this.buf[0]);
      const body = this.buf.subarray(5, len + 1);
      this.buf = this.buf.subarray(len + 1);
      this.waiters.shift().resolve({ type, body: Buffer.from(body) });
    }
  }
  next() { return new Promise((resolve, reject) => { if (this.dead) return reject(this.dead); this.waiters.push({ resolve, reject }); this.pump(); }); }
  send(type, body) {
    const h = Buffer.alloc(5); h.write(type, 0); h.writeInt32BE(body.length + 4, 1);
    this.socket.write(Buffer.concat([h, body]));
  }

  query(text, values) {
    const run = () => (values && values.length ? this.extended(text, values) : this.simple(text));
    const p = this.queue.then(run, run);
    this.queue = p.catch(() => {});
    return p;
  }

  async collect() {
    let fields = [], rows = [], rowCount = null, error = null;
    for (;;) {
      const m = await this.next();
      switch (m.type) {
        case 'T': fields = parseRowDescription(m.body); rows = []; break;
        case 'D': rows.push(parseDataRow(m.body, fields)); break;
        case 'C': { const tag = m.body.toString('utf8', 0, m.body.length - 1); const n = Number(tag.split(' ').pop()); rowCount = Number.isFinite(n) ? n : null; break; }
        case 'E': error = new PgError(parseFields(m.body)); break;
        case 'Z': if (error) throw error; return { rows, rowCount: rowCount ?? rows.length, fields };
        default: break; // 1,2,n,s,N,S,I: niet relevant
      }
    }
  }

  simple(text) { this.send('Q', Buffer.from(`${text}\0`)); return this.collect(); }

  extended(text, values) {
    const parse = Buffer.concat([Buffer.from(`\0${text}\0`), Buffer.from([0, 0])]);
    const parts = [Buffer.from('\0\0'), int16(0), int16(values.length)];
    for (const v of values.map(serialize)) {
      if (v === null) parts.push(int32(-1));
      else { const b = Buffer.from(v, 'utf8'); parts.push(int32(b.length), b); }
    }
    parts.push(int16(0));
    this.send('P', parse);
    this.send('B', Buffer.concat(parts));
    this.send('D', Buffer.from('P\0'));
    this.send('E', Buffer.concat([Buffer.from('\0'), int32(0)]));
    this.send('S', Buffer.alloc(0));
    return this.collect();
  }

  end() { try { this.send('X', Buffer.alloc(0)); } catch {} this.socket?.end(); }
}

const int16 = (n) => { const b = Buffer.alloc(2); b.writeInt16BE(n); return b; };
const int32 = (n) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };
function parseFields(body) {
  const out = {}; let i = 0;
  while (i < body.length && body[i] !== 0) { const code = String.fromCharCode(body[i]); const end = body.indexOf(0, i + 1); out[code] = body.toString('utf8', i + 1, end); i = end + 1; }
  return out;
}
function parseRowDescription(body) {
  const n = body.readInt16BE(0); const fields = []; let i = 2;
  for (let k = 0; k < n; k++) { const end = body.indexOf(0, i); const name = body.toString('utf8', i, end); i = end + 1; const oid = body.readInt32BE(i + 6); i += 18; fields.push({ name, dataTypeID: oid }); }
  return fields;
}
function parseDataRow(body, fields) {
  const n = body.readInt16BE(0); const row = {}; let i = 2;
  for (let k = 0; k < n; k++) {
    const len = body.readInt32BE(i); i += 4;
    const text = len === -1 ? null : body.toString('utf8', i, i + len); if (len > 0) i += len;
    row[fields[k].name] = parseValue(fields[k].dataTypeID, text);
  }
  return row;
}

function parseUrl(url) {
  const u = new URL(url);
  if (/require|verify/.test(u.searchParams.get('sslmode') || '')) throw new Error('De testdriver ondersteunt geen SSL. Installeer "pg" voor SSL-verbindingen.');
  return { host: u.hostname, port: Number(u.port || 5432), user: decodeURIComponent(u.username || 'postgres'), password: decodeURIComponent(u.password || ''), database: decodeURIComponent(u.pathname.slice(1) || 'postgres') };
}

/** Pool met dezelfde interface als pg.Pool: query(), connect() → client.query()/release(), end(). */
export class Pool {
  constructor({ connectionString, max = 5 }) { this.cfg = parseUrl(connectionString); this.max = max; this.idle = []; this.all = new Set(); this.waiting = []; this.ended = false; }
  async connect() {
    if (this.ended) throw new Error('Pool is gesloten');
    let c = this.idle.pop();
    if (!c && this.all.size < this.max) { c = await new Connection(this.cfg).connect(); this.all.add(c); }
    if (!c) c = await new Promise((resolve) => this.waiting.push(resolve));
    const pool = this;
    return { query: (t, v) => c.query(t, v), release(destroy) { if (destroy || c.dead) { pool.all.delete(c); c.end(); return; } const w = pool.waiting.shift(); if (w) w(c); else pool.idle.push(c); } };
  }
  async query(text, values) { const c = await this.connect(); try { return await c.query(text, values); } finally { c.release(); } }
  async end() { this.ended = true; for (const c of this.all) c.end(); this.all.clear(); this.idle = []; }
  on() { return this; }
}
