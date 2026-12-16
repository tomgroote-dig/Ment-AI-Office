// Het gedeelde contract met het Menté Dashboard (Office-API mente-office/v1). De bestanden in contracts/office-api/v1
// zijn een gecontroleerde kopie uit het dashboard (zie SOURCE.json); de tests bewaken de checksums.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const CONTRACT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../contracts/office-api/v1');
const read = (f) => JSON.parse(fs.readFileSync(path.join(CONTRACT_DIR, f), 'utf8'));

export const CONTRACT = read('contract.json');
export const REGISTRY = read('registry.json');
export const SOURCE = read('SOURCE.json');
export const CONTRACT_MAJOR = Number(String(CONTRACT.contract).split('.')[0]);

/** Controleert de kopie tegen de checksums in SOURCE.json. Geeft de afwijkende bestanden terug (leeg = in orde). */
export function verifyContractCopy(dir = CONTRACT_DIR) {
  const bad = [];
  for (const [file, sum] of Object.entries(SOURCE.sha256)) {
    let actual = null;
    try { actual = crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, file))).digest('hex'); } catch { /* ontbreekt */ }
    if (actual !== sum) bad.push(file);
  }
  return bad;
}

export const employeeIds = () => REGISTRY.employees.map((e) => e.id);
export const departmentOf = (id) => REGISTRY.employees.find((e) => e.id === id)?.department ?? null;
