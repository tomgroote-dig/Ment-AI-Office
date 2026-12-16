# Office-API contract v1

Het contract tussen het **Menté Dashboard** (WordPress-plugin, gezaghebbend) en de zelfstandige **Ment-AI-Office**
applicatie. Dit is de veiligheidsgrens tussen beide: wat hier niet staat, kan het AI Office niet.

| Bestand | Inhoud |
|---|---|
| `contract.json` | Versie, ondertekening, bevoegdheden, routes. |
| `registry.json` | Medewerkers, afdelingen, actiecatalogus, verboden sleutels en objecten, limieten. **Gegenereerd** uit de PHP-klassen `Employees`, `Action_Catalog` en `Limits`; de test `office-api.php` faalt als dit bestand afwijkt. |
| `test-vectors.json` | Vaste testsleutel (publiek, alleen voor tests) met verzoeken, ondertekende tekst en handtekening. Beide kanten moeten precies deze handtekeningen produceren en accepteren. |

`registry.json` opnieuw maken (in het lab van `ci-office.sh`):

```
php /tmp/mente-ci/wpcli.php 'echo wp_json_encode( MenteDashboard\Office\Office_Api::registry(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ), "\n";' > contracts/office-api/v1/registry.json
```

Het AI Office neemt een vaste versie van deze map over en controleert in zijn CI de sha256 van elk bestand. Een
wijziging aan het contract vraagt dus bewust een PR in beide repositories.

## Ondertekening

Elk verzoek heeft vier headers:

| Header | Waarde |
|---|---|
| `X-Office-Key` | Sleutel-ID (8 tekens `a-z0-9`), toegekend door het dashboard. |
| `X-Office-Timestamp` | Unix-tijd in seconden. Maximaal 60 s verschil met de klok van het dashboard. |
| `X-Office-Nonce` | Uniek per verzoek, 16–64 tekens `A-Za-z0-9_-`. Hergebruik wordt geweigerd. |
| `X-Office-Signature` | Base64 van de Ed25519-handtekening (64 bytes) over de tekst hieronder. |

Ondertekende tekst (regels gescheiden door `\n`, zonder afsluitende regelovergang):

```
MENTE-OFFICE-V1
GET
/mente-office/v1/events
after=42&limit=10
1797440001
testnonce-0000000002
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

1. vaste voorloper;
2. methode in hoofdletters;
3. de REST-route, los van hoe de URL eruitziet (`/wp-json/mente-office/v1/events` of `?rest_route=/mente-office/v1/events`);
4. queryparameters, sleutels bytegewijs gesorteerd, `k=v` gescheiden door `&`, zonder URL-codering. Waarden mogen
   alleen `[A-Za-z0-9_.:-]` bevatten (max. 64), zodat er geen coderingsverschil kan ontstaan. Onbekende parameters = 400;
5. tijdstip;
6. nonce;
7. sha256 (hex, kleine letters) van de ruwe body, ook als die leeg is.

## Bevoegdheden

- `office:read`: alle leesroutes behalve `events`.
- `office:events`: `events`.
- Gereserveerd voor een latere fase en nu geweigerd: `office:propose`, `office:reduce`.
- Bestaat nooit: goedkeuren, mandaat verlenen, noodstop opheffen, limiet of budget wijzigen, externe uitvoering.

## Beheer (in het dashboard, alleen de eigenaar)

`GET/POST /wp-json/mente/v1/office/api` achter Guard (eigenaar, WordPress-sessie, 2FA in de sessie):

- `enable` en `add_key` vragen daarnaast een verse 2FA-code (`code`);
- `disable` en `revoke_key` niet: rechten verlagen kan altijd direct;
- het dashboard bewaart alleen de publieke sleutel; maximaal 3 actieve sleutels, maximaal 90 dagen geldig.

## Gebeurtenissen

`GET events?after=<seq>&limit=<1-200>` geeft de gebeurtenissen van de taakmotor in volgorde, met `next` als cursor en
`more` als er meer is. Bron: de bestaande auditlog (acties `office_*`, zonder de eigen API-regels). Het AI Office haalt
op (pull); het dashboard maakt nooit zelf verbinding met het AI Office.
