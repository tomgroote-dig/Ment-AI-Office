# Architectuur AI Office (S2)

Volledig voorstel en besluiten: `docs/AI-OFFICE-ZELFSTANDIG.md` in `tomgroote-dig/Ment-Dashboard` (PR #9).
Dit document beschrijft wat in deze repository staat.

## Twee applicaties, één uitvoeringskern

```
 Browser (Tom)                         Menté Dashboard (WordPress-plugin, mente-essentials.com)
     │  sessie + 2FA                    ┌───────────────────────────────────────────────┐
     ▼                                  │ Policy_Engine · Task_Engine · Mandates        │
 ┌──────────────────────┐   GET, Ed25519│ Action_Catalog · Limits · Audit (hash-keten)  │
 │ AI Office (Node 22)  │──────────────▶│ Office-API mente-office/v1 (alleen lezen)     │
 │ office.mente-…com    │  ondertekend  └───────────────────────────────────────────────┘
 │ PostgreSQL           │
 └──────────────────────┘
```

* **Eén beleidsmotor en één taakregistratie**: alleen in het dashboard. Het AI Office heeft geen eigen uitvoerders,
  geen connectoren en geen API-sleutels van Google, Meta of WooCommerce.
* **Rechten verhogen** (sleutel registreren, API aanzetten, goedkeuren, mandaat verlenen) kan alleen in het dashboard,
  met een verse 2FA-code. **Verlagen** kan later ook vanuit het kantoor (`office:reduce`, gereserveerd, nog niet actief).
* Een werkopdracht of chatbericht geeft nooit extra bevoegdheden: de kolom `external_effect` staat in de database vast
  op `false` en de client voor het dashboard heeft alleen een `get`-methode.

## Gezaghebbende bron per soort gegevens

| Gegevens | Bron | In het AI Office |
| --- | --- | --- |
| Taken, uitvoeringen, mandaten, noodstoppen, limieten | Dashboard | Alleen-lezen kopie (`dashboard_events`) of live gelezen |
| Medewerkers, afdelingen, toegestane actietypen | Dashboard (`Employees`, `registry.json`) | Kopie van het contract; weergavegegevens in `employees.js` |
| Marketing-, financiële en Woo-gegevens | Dashboard | Alleen samengevat via `data/*`, nooit ruwe klantgegevens |
| Werkopdrachten, kantoorgebeurtenissen | AI Office | `work_items`, `office_events` |
| Gebruikers en sessies van het kantoor | AI Office (tijdelijk, zie S2b) | `users`, `sessions`, `mfa_factors` |
| Auditlog van het kantoor | AI Office | `audit_log` (append-only, hash-keten) |

## Modules

| Pad | Doel | Herkomst |
| --- | --- | --- |
| `src/platform/config.js` | Configuratie en validatie, faalt hard bij onveilige productie-instellingen | Dashboard 0.4.0, aangepast |
| `src/platform/log.js` | JSON-logs met redactie van geheimen, sleutels en handtekeningen | Dashboard 0.4.0, uitgebreid |
| `src/platform/http.js` | Beveiligingsheaders (noindex, CSP, HSTS), statische bestanden, rate limiting | Dashboard 0.4.0 |
| `src/platform/auth/*` | Wachtwoorden (scrypt), TOTP, sessies, CSRF, inlogblokkade, Cloudflare Access | Dashboard 0.4.0, zonder API-tokens |
| `src/platform/db/*` | PostgreSQL, migraties met checksum en advisory lock | Dashboard 0.4.0 |
| `src/platform/schedule.js` | Tijdrekening Europe/Amsterdam voor planning | Dashboard 0.4.0, zonder gesimuleerde jobs |
| `src/office/contract.js` | Contract en register uit het dashboard, checksumcontrole | Nieuw |
| `src/office/dashboardClient.js` | Ondertekende GET-client (Ed25519), geen omleidingen, tijdslimiet, maximale grootte | Nieuw |
| `src/office/eventSync.js` | Gebeurtenissen van de taakmotor ophalen met cursor, idempotent | Nieuw |
| `src/office/workItems.js` | Werkopdrachten met vaste statusovergangen en versiecontrole | Nieuw |
| `src/office/audit.js` | Auditlog met hash-keten | Nieuw (zelfde opzet als dashboard) |
| `src/office/state.js` | Kantoortoestand voor de weergave, alleen uit echte gegevens | Nieuw |
| `src/office/planner.js` | Achtergrondtaken op de server (werkt zonder geopende browser) | Nieuw |
| `src/app.js`, `server.js` | HTTP-app en startpunt | Opzet uit dashboard 0.4.0 |

## Inloggen

S2: eigen login met wachtwoord en verplichte TOTP (niet uit te schakelen), sessies van max. 8 uur inactief en 7 dagen
totaal, cookie `__Host-` + `HttpOnly` + `Secure` + `SameSite=Lax`, CSRF-token en herkomstcontrole op elke wijziging.
S2b (apart te beoordelen): "Inloggen via Menté Dashboard" met OAuth 2.1 + PKCE via de bestaande `Mcp_Oauth` in de
plugin, zodat er één identiteit en één 2FA is. Cloudflare Access is als extra laag ondersteund maar niet aanbevolen
zolang de DNS bij WordPress.com staat.

## Deployment (nog niet ingericht)

* Geen automatische deploy vanaf ontwikkelbranches. CI bevat bewust geen deploystap.
* S5: staging-omgeving in Railway (apart project of aparte omgeving), alleen na toestemming voor de kosten.
* S6: productie alleen vanaf `main`, met "Wait for CI" en handmatige vrijgave; pas na controle van architectuur en overdracht.
