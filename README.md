# Menté AI Office

Zelfstandige, besloten webapp voor de tien AI-medewerkers van Menté Essentials. Bedoeld adres:
`office.mente-essentials.com`. Het AI Office is **geen** onderdeel van het Menté Dashboard (geen tab of iframe),
maar is er wel veilig mee verbonden.

> Status: fase **S2** (platform, inloggen, werkopdrachten, koppeling alleen lezen). Er draait nog niets live.
> Geen deployment, domein of betaalde dienst zonder toestemming van Tom.

## Wat het AI Office wel en niet doet

| Doet | Doet niet |
| --- | --- |
| Werkopdrachten van de CEO plannen en volgen | Iets wijzigen in Google Ads, Meta, WordPress of WooCommerce |
| Gebeurtenissen van de taakmotor in het dashboard tonen | Goedkeuren, mandaten verlenen, noodstoppen opheffen |
| Medewerkers per ruimte tonen op basis van echte gegevens | Activiteit verzinnen of willekeurig animeren |
| Eigen auditlog bijhouden (hash-keten) | Bij de WordPress-database, wachtwoorden, tokens of klantgegevens komen |

Externe wijzigingen lopen **uitsluitend** via de beleidsmotor (`Policy_Engine`) en taakmotor (`Task_Engine`) in het
Menté Dashboard. Er is in deze repository geen code die zo'n wijziging kan uitvoeren. Zie
[docs/ARCHITECTUUR.md](docs/ARCHITECTUUR.md).

## Herkomst

De platformlaag (`src/platform/`) komt met Git-historie uit `tomgroote-dig/Ment-Dashboard` (Node-app 0.4.0):
configuratie, logging met redactie, beveiligingsheaders, wachtwoorden (scrypt), TOTP, sessies, CSRF, inlogblokkade,
Cloudflare Access-controle, databaselaag en migraties. Bewust **niet** overgenomen: goedkeuringen, aanbevelingen,
adviseur en connectoren van die app (dat zou een tweede uitvoeringsroute zijn).

## Lokaal draaien

```bash
npm install
cp .env.example .env    # vul DATABASE_URL, SESSION_SECRET, CREDENTIALS_ENCRYPTION_KEY en SETUP_TOKEN in
npm start               # opent op http://127.0.0.1:3000/login
```

Eerste keer: installeer met de `SETUP_TOKEN`, log in en stel tweestapsverificatie in (verplicht).

## Tests

```bash
npm test
```

Gebruikt `TEST_DATABASE_URL`, of start zelf een tijdelijke PostgreSQL als die lokaal is geïnstalleerd.
CI (GitHub Actions) draait alles tegen PostgreSQL 16 en controleert de contractkopie en op gecommitte geheimen.

## Koppeling met het dashboard

1. `npm run key:generate` op je eigen computer: geeft een publieke en een privésleutel.
2. Registreer de publieke sleutel in het dashboard als eigenaar met een verse 2FA-code. Je krijgt een sleutel-ID.
3. Zet `DASHBOARD_URL`, `OFFICE_KEY_ID` en `OFFICE_SIGNING_KEY` in Railway (alleen deze service).
4. Zet de Office-API in het dashboard aan (ook met 2FA). Uitzetten of de sleutel intrekken kan altijd en werkt direct.

Het contract staat in [contracts/office-api/v1](contracts/office-api/v1) en is een kopie uit het dashboard
(`SOURCE.json` bevat de checksums; tests en CI falen als de kopie afwijkt).
