# Bijlage: identity provider en PDP, de keuzes in detail (opdracht 4)

Deze bijlage hoort bij hoofdstuk 4 van het verslag. Ze werkt twee keuzes verder uit: OPA of OpenFGA als PDP, en
Keycloak of Auth0 als identity provider.

## 1. ABAC en ReBAC

* **ABAC** (attribute based) beslist op basis van **eigenschappen** van de gebruiker, het object en de context,
  bijvoorbeeld "rol = redacteur", "uur tussen 8 en 18" of "IP in het bedrijfsnetwerk". Een regel is een formule
  over attributen. Dat is heel flexibel, maar iemand moet die attributen bij elke vraag aanleveren.
* **ReBAC** (relationship based, Google Zanzibar) beslist op basis van **relaties** tussen objecten: "alice is
  afzender van bericht 42", "bob is lid van redactie X, en redactie X mag map Y lezen". Rechten volgen uit een pad in
  een graaf. De PDP bewaart die relaties zelf.

Onze regels zijn relaties: wie een bericht leest of wist, hangt enkel af van wie afzender en ontvanger is. Er zitten
geen attributen of context in. Dat wijst al naar ReBAC.

## 2. Dezelfde regels in beide talen

Beide versies staan in de repo en worden in de pipeline getest. `openfga/model.fga` gebruiken we echt, met
`fga model test`. `opa/messages.rego` dient enkel voor deze vergelijking, met `opa test`.

**OpenFGA (model + tuples):**

```
type message
  relations
    define sender: [user]
    define recipient: [user]
    define can_read: recipient
    define can_delete: sender
```

De API schrijft bij elk bericht twee tuples: `user:<sub-alice> sender message:42` en
`user:<sub-bob> recipient message:42`. Een vraag is dan `Check(user:<sub-bob>, can_read, message:42)` of
`ListObjects(user:<sub-bob>, can_read, message)`.

**OPA (Rego):**

```
allow if {
    input.action == "read"
    input.message.recipient == input.user
}

inbox contains id if {
    some id, m in data.messages
    m.recipient == input.user
}
```

Het verschil zit niet in de regel zelf. Het zit in **wie de feiten levert**:

* Bij OPA moet de API eerst het bericht uit de databank halen en de afzender en ontvanger in `input` meesturen. De
  API beslist dan wel niet meer zelf, maar ze levert nog steeds de data waarop beslist wordt. Een API die liegt of
  een fout maakt in die query, krijgt zo toch het verkeerde antwoord.
* Voor de inbox moet OPA **alle** berichten kennen (`data.messages`, dus een kopie van de databank in de PDP). Het
  alternatief is *partial evaluation*: OPA zet de regel om in een voorwaarde ("recipient = bob") die de API zelf als
  `WHERE` uitvoert. Dan zit de autorisatie weer half in de API, en dat wou de klant net weg.
* OpenFGA bewaart de relaties zelf. `ListObjects` geeft in één vraag de id's die je mag zien, en de API haalt enkel
  die rijen op.

## 3. Vergelijking op de criteria uit de theorie, toegepast op Unbreakable

| Criterium | OPA (Rego) | OpenFGA | Voor ons |
|---|---|---|---|
| Hoe beslist het? | Evalueert een policy over `input` + `data` | Doorloopt relaties in een graaf | Onze regels zijn relaties: OpenFGA |
| Toestand | Stateless, de PEP levert de feiten | Eigen tuple-store (PostgreSQL) | Zie §4: dual write |
| "Welke berichten mag ik zien?" | Alle data laden, of partial evaluation | Eén `ListObjects` | Inbox, zoeken, export: OpenFGA |
| Regels op context (uur, IP) | Eenvoudig | Mogelijk met een *condition* op een tuple, context meesturen | Hebben we niet nodig |
| Regels per endpoint of rol | Eenvoudig | Niet zijn taak (PEP of API-gateway) | Doet de API zelf (authenticatie verplicht) |
| Testen | `opa test` | `fga model test` | Beide in de pipeline |
| Standaard PEP-PDP-koppeling | AuthZEN (OpenID) | AuthZEN (OpenID) | Wij gebruiken de OpenFGA SDK. Met AuthZEN kan de PDP later wisselen zonder de PEP te herschrijven. |
| Uitbreiden naar groepen | Data meesturen of laden | `define can_read: recipient or member from team` | Een "redactie"-functie is in OpenFGA één regel |

Beide bestanden kun je ongewijzigd in de speeltuinen plakken (`play.fga.dev` en `play.openpolicyagent.org`). Het
verschil valt dan meteen op:

* In OpenFGA voeg je een tuple toe, en de vraag of bob het bericht mag lezen, geeft meteen *allowed*.
* In OPA werkt dezelfde vraag pas als je het bericht zelf in de input meegeeft.

## 4. Consistentie: het dual-write-probleem

OpenFGA bewaart een kopie van de waarheid: de tuples. De databank bewaart het bericht. Die twee kunnen uit elkaar
lopen. Zo gaan we daarmee om:

| Situatie | Wat gebeurt er | Gevolg |
|---|---|---|
| Nieuw bericht, tuples schrijven faalt | De API draait het bericht terug en geeft 503 | Niemand ziet een half bericht |
| Rij in de DB zonder tuple (crash, of een beheerder voegt een rij toe) | De PDP kent het bericht niet | Onzichtbaar: fail-closed, bewezen met een test |
| Tuple zonder rij (wissen half gelukt) | `ListObjects` geeft een id terug dat niet meer bestaat | De API vindt de rij niet: 404, geen datalek |
| PDP onbereikbaar | Elke vraag faalt met een fout | Een foutcode (5xx), nooit "toegang toegestaan"; bewezen met een e2e-test die OpenFGA stopt |

Elke fout leidt dus tot **minder** toegang, nooit tot meer. Een kwaadwillige beheerder kan wel zelf tuples
schrijven als hij de OpenFGA-sleutel heeft (T28, aanvaard restrisico). Daarom zit de echte bescherming van de inhoud
in de end-to-end-encryptie (opdracht 3), niet in de PDP.

### Grenzen van `ListObjects`, consistentie en caching

* **Limieten.** OpenFGA v1.23.1 stopt `ListObjects` na 1000 resultaten (`OPENFGA_LIST_OBJECTS_MAX_RESULTS`) of
  na 3 seconden (`OPENFGA_LIST_OBJECTS_DEADLINE`), en antwoordt dan met wat het al gevonden heeft. Wie meer dan
  1000 berichten heeft, ziet dus een onvolledige inbox of export. Dat is een probleem van beschikbaarheid, niet
  van vertrouwelijkheid: de PDP geeft nooit een id terug waarop je geen recht hebt. Volgende stap: de streaming-API
  (`StreamedListObjects`) of paginering per periode, en de limiet bewaken.
* **Consistentie.** De Check-cache en de iterator-caches staan standaard uit (`CHECK_QUERY_CACHE_ENABLED=false`).
  Een beslissing gebruikt dus de tuples zoals ze nu in de databank staan: na een delete verliest de ontvanger meteen
  de toegang (bewezen in het transcript: 404 na het wissen). Zetten we later caching aan voor snelheid, dan moet
  de API bij wissen `HIGHER_CONSISTENCY` vragen, anders blijft een ingetrokken recht tot de TTL (10 s) geldig.

## 5. Keycloak of Auth0?

| | Keycloak (zelf gehost) | Auth0 (Okta, SaaS) |
|---|---|---|
| Waar staat de gebruikersdata? | Op onze eigen Europese VM | Bij Okta, een Amerikaans bedrijf. Een EU-regio bestaat, maar de CLOUD Act blijft gelden. |
| Beheer | Wij patchen, back-uppen en monitoren. De admin console is een aanvalsoppervlak (T29). | Beheerd, met een SLA en certificeringen (SOC 2, ISO 27001) |
| Kosten | Gratis (open source). De kost is onze beheertijd. | Gratis tier met limieten, daarboven per actieve gebruiker |
| Functies voor ons | PKCE, brute-force bescherming, TOTP, events: alles wat we nodig hebben | Hetzelfde, plus extra's zoals detectie van gelekte wachtwoorden en bots |
| Lock-in | Open standaard (OIDC), export van de realm als JSON | OIDC aan de buitenkant, maar Actions en regels zijn eigen aan Auth0 |

**Keuze: Keycloak.** De gebruikers zijn journalisten en klokkenluiders. Hun identiteit is het gevoeligste gegeven
van de hele app, omdat de inhoud end-to-end versleuteld is. Die identiteit leggen we niet bij een Amerikaanse
SaaS. Dat sluit aan bij de soevereiniteitskeuze uit opdracht 1. Auth0 zou winnen voor een team zonder tijd voor
beheer, of als functies zoals botdetectie belangrijker zijn dan de plaats van de data. De prijs van onze keuze is
beheer: Dependabot houdt de image actueel, en de admin console is niet via de WAF bereikbaar.
