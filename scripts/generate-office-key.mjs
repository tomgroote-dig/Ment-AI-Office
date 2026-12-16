// Maakt een nieuwe service-identiteit (Ed25519-sleutelpaar) voor de koppeling met het Menté Dashboard.
//
//  1. Voer dit uit op je eigen computer:   node scripts/generate-office-key.mjs
//  2. Registreer de PUBLIEKE sleutel in het dashboard als eigenaar, met een verse 2FA-code (beheerroute
//     POST mente-dashboard/v1/office/api, actie add_key; een knop in het dashboard volgt bij de staging-stap S5).
//     Het dashboard geeft een sleutel-ID van 8 tekens terug.
//  3. Zet in Railway (alleen de AI Office-service): OFFICE_KEY_ID = die ID, OFFICE_SIGNING_KEY = de privésleutel hieronder.
//
// De privésleutel verlaat Railway daarna nooit. Plak hem niet in een chat, e-mail, issue of document.
// Intrekken kan altijd in het dashboard; maak dan een nieuw paar.
import crypto from 'node:crypto';
import { privateKeyFromSeed, publicKeyBase64 } from '../src/office/dashboardClient.js';

const seed = crypto.randomBytes(32);
const key = privateKeyFromSeed(seed);
console.log('Publieke sleutel (voor het dashboard):');
console.log(`  ${publicKeyBase64(key)}`);
console.log('\nPrivésleutel (alleen voor Railway, variabele OFFICE_SIGNING_KEY):');
console.log(`  ${seed.toString('base64')}`);
console.log('\nBewaar de privésleutel nergens anders. Bij verlies: sleutel intrekken in het dashboard en opnieuw beginnen.');
