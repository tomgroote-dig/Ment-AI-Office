// Het contract met het Menté Dashboard: kopie ongewijzigd, ondertekening identiek aan het dashboard (testvectoren),
// register en weergaveprofielen in de pas, en de client kan alleen lezen.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { CONTRACT, REGISTRY, CONTRACT_DIR, verifyContractCopy } from '../src/office/contract.js';
import { canonical, privateKeyFromSeed, publicKeyBase64, signCanonical } from '../src/office/dashboardClient.js';
import { PROFILES, ROOMS, employees } from '../src/office/employees.js';

const TV = JSON.parse(fs.readFileSync(path.join(CONTRACT_DIR, 'test-vectors.json'), 'utf8'));

test('contract: kopie komt exact overeen met SOURCE.json (checksums)', () => {
  assert.deepEqual(verifyContractCopy(), []);
  const tmp = fs.mkdtempSync(path.join(process.cwd(), '.tmp-contract-'));
  try {
    for (const f of fs.readdirSync(CONTRACT_DIR)) fs.copyFileSync(path.join(CONTRACT_DIR, f), path.join(tmp, f));
    fs.appendFileSync(path.join(tmp, 'registry.json'), ' ');
    assert.deepEqual(verifyContractCopy(tmp), ['registry.json'], 'een gewijzigde kopie wordt herkend');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test('contract: versie 1, alleen lezen; reservebevoegdheden niet in gebruik', () => {
  assert.equal(CONTRACT.namespace, 'mente-office/v1');
  assert.match(CONTRACT.contract, /^1\.\d+\.\d+$/);
  assert.ok(CONTRACT.routes.every((r) => r.method === 'GET'), 'alleen GET-routes');
  assert.deepEqual(Object.keys(CONTRACT.scopes).sort(), ['office:events', 'office:read']);
  assert.ok(CONTRACT.neverAvailable.includes('goedkeuren'));
});

test('ondertekening: canonieke tekst en Ed25519-handtekening gelijk aan de testvectoren van het dashboard', () => {
  const key = privateKeyFromSeed(Buffer.from(TV.seedHex, 'hex'));
  assert.equal(publicKeyBase64(key), TV.publicKey);
  assert.ok(TV.cases.length >= 4);
  for (const c of TV.cases) {
    const text = canonical(c.method, c.route, c.query, c.timestamp, c.nonce, c.body);
    assert.equal(text, c.canonical, `canoniek ${c.route}`);
    assert.equal(signCanonical(text, key), c.signature, `handtekening ${c.route}`);
  }
  // Volgorde van de query maakt niet uit (bytegewijs gesorteerd).
  assert.equal(canonical('get', '/x', { b: '1', a: '2' }, 1, 'n'.repeat(16)), canonical('GET', '/x', { a: '2', b: '1' }, 1, 'n'.repeat(16)));
});

test('register: precies de tien medewerkers, met de AI Quality & Risk Manager; profielen en ruimtes kloppen', () => {
  const ids = REGISTRY.employees.map((e) => e.id).sort();
  assert.equal(ids.length, 10);
  assert.deepEqual(Object.keys(PROFILES).sort(), ids, 'weergaveprofielen en register lopen gelijk');
  assert.ok(ids.includes('quality_risk_manager'));
  const roomIds = new Set(ROOMS.map((r) => r.id));
  assert.equal(ROOMS.length, 13);
  for (const name of ['Receptie', 'CEO-kantoor', 'Directiekantoor', 'SEA', 'Meta Ads', 'SEO', 'Contentstudio', 'Designstudio', 'Webontwikkeling', 'Analytics', 'Financiën', 'Kwaliteit & Risico', 'Vergaderruimte']) {
    assert.ok(ROOMS.some((r) => r.name === name), name);
  }
  for (const e of employees()) {
    assert.ok(roomIds.has(e.room), `${e.id} heeft een bestaande ruimte`);
    assert.deepEqual(e.actionTypes, REGISTRY.employees.find((x) => x.id === e.id).actionTypes, 'rechten komen uit het register');
  }
});
