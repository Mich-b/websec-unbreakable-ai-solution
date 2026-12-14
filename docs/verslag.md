# Unbreakable: verslag opdracht 1 tot 4

*Cyber Security Advanced, AP Hogeschool.*
**Repository:** <https://github.com/Mich-b/websec-unbreakable-ai-solution>.
**Succesvolle pipeline-run:** [run 49403251960](https://github.com/Mich-b/websec-unbreakable-ai-solution/actions/runs/49403251960). Alle jobs zijn groen: 20/20 e2e-tests, de browsertest en de WAF-demo. Het bewijs uit die run staat in `docs/bewijs/`.

Unbreakable is een berichtenapp waarin enkel de ontvanger een bericht kan lezen, ook de serverbeheerder niet. Ik
heb alles van nul opgebouwd:

* een SPA in vanilla JavaScript;
* een API in ASP.NET Core 10;
* PostgreSQL 18;
* Keycloak als identity provider;
* OpenFGA als PDP;
* BunkerWeb met OWASP CRS v4 als WAF.

Alles start lokaal met één commando (`./start.sh` of `.\start.ps1`). Dat script genereert eerst willekeurige
geheimen in een `.env` die git negeert, en een lokale CA voor `app.localhost` en `auth.localhost`. Let's Encrypt
en een publieke DNS-naam heb ik bewust vervangen door die lokale CA (zie §6).

---

## 1. Opdracht 1: vereisten en architectuur

### 1.1 Architectuur en threat model

![Architectuur en threat model](img/a1-architectuur-threatmodel.png)

Het model staat in Archi en volgt de modelvereisten van de cursus:

* Componenten zijn Nodes, Application components en Communication networks.
* Elke flow is een triggering-relatie met de 7 standaardproperties: Flow, Authentication, Communication channel,
  Destination port, Protocol, Encryption at data layer en Data.
* Dreigingen zijn Business events. Maatregelen zijn Requirements.
* Een gerichte associatie loopt van element naar dreiging en van maatregel naar dreiging. Een realisatie loopt
  van element naar maatregel.

Het model wordt gegenereerd uit één bron (`Architecture/threatmodel/model_data.py`). Daaruit komt ook een
herspeelbaar jArchi-script. Er is één view per opdracht, plus een volledige view (`docs/img/`).

Het threat model telt **29 dreigingen** volgens STRIDE. Elke dreiging heeft minstens één maatregel en de opdracht
waarin we ze aanpakken (volledige tabel: [bijlage-threatmodel.md](bijlage-threatmodel.md)). De tien
belangrijkste uit opdracht 1:

| Dreiging | Maatregel | Opdr. |
|---|---|---|
| T01 [S] Inloggen met een gestolen of geraden wachtwoord | Keycloak: brute-force lockout, wachtwoord van 12+ tekens, optionele TOTP | 4 |
| T02 [I] Beheerder leest berichten in de DB | Client-side OTP mod 37: de server ziet enkel ciphertext | 3 |
| T03 [T] Beheerder wijzigt ciphertext of afzender | HMAC-SHA256 over ciphertext, lijn, afzender en ontvanger | 3 |
| T04 [E] Ander bericht-id vragen (IDOR) | PDP-beslissing bij elk verzoek | 4 |
| T05 [S] API gelooft de header `X-User` | Identiteit enkel uit een gevalideerd JWT (`sub`) | 4 |
| T06 [D] Overspoelen van login en API | Rate limiting op WAF en API | 2 |
| T07 [T] SQL-injectie en XSS | Geparametriseerde queries, allow-lists, `textContent`, strikte CSP | 2 |
| T08 [I] Afluisteren over internet | TLS 1.2/1.3 aan de WAF, HSTS | 2 |
| T10 [I] Geheimen in de repository | Gitleaks, geheimen enkel in `.env` of GitHub Secrets | 2 |
| T13 [I] CLOUD Act-vordering bij de provider | Europese provider en end-to-end-encryptie | 1 |

### 1.2 Vereisten

De view *Vereisten* toont elke vereiste als Requirement. Hij specialiseert een hoog-niveau vereiste en wordt
gerealiseerd door een component. Daardoor zitten zowel de functionele vereisten als ASVS en DSOMM in de tekening.

![Vereisten](img/a1-vereisten.png)

**Functioneel (15):**

1. Registreren via de IdP.
2. Inloggen met OIDC (code flow met PKCE), optioneel TOTP.
3. Uitloggen.
4. Ontvanger opzoeken op exacte naam.
5. Versleutelen in de browser.
6. HMAC met een aparte sleutel.
7. Inbox met enkel de berichten aan mij.
8. Lezen: eerst de MAC controleren, dan ontsleutelen.
9. Waarschuwen bij hergebruik van een codeboeklijn.
10. Verzonden berichten (enkel de envelop).
11. Verwijderen, enkel door de afzender.
12. Zoeken op metadata (afzender, periode).
13. Export van de eigen inbox.
14. Codeboek buiten de app maken met een CSPRNG.
15. Uitrol met één commando.

**ASVS 5.0, niveau 2.** De app verwerkt vertrouwelijke berichten (bijvoorbeeld van journalisten), dus gevoelige
data. Daarvoor is L2 bedoeld. L1 is enkel het minimum. L3 is voor kritieke systemen en weegt niet op tegen de kost
voor een kleine berichtenapp. Mijn tien vereisten:

| ASVS | Vereiste | Dreiging | Invulling |
|---|---|---|---|
| V8.3.1 | Autorisatie op een vertrouwde servicelaag | T04, T05 | OpenFGA beslist, de API dwingt af |
| V8.2.2 | Toegang per object (BOLA/IDOR) | T04 | sender/recipient-tuples per bericht |
| V9.1.1 | Handtekening van tokens valideren | T05, T25 | RS256 via JWKS, geen `alg=none` |
| V9.2.3 | `aud` controleren | T25 | `aud=unbreakable-api`, `azp`, `typ=Bearer` |
| V10.4.6 | PKCE | T26 | S256 verplicht in Keycloak |
| V6.3.1 | Brute force tegengaan | T01, T06 | Keycloak-lockout en WAF-limiet van 2 r/s op de login |
| V11.3.3 | Encryptie met een goedgekeurde MAC | T03 | HMAC-SHA256 met een aparte sleutel |
| V11.5.1 | Sleutels uit een CSPRNG | T20 | `secrets` en `crypto.getRandomValues` |
| V12.1.1 | Enkel TLS 1.2/1.3 | T08 | BunkerWeb `SSL_PROTOCOLS` |
| V3.4.3 | Strikte CSP | T07, T24 | `default-src 'none'; script-src 'self'` |

Een bewuste afwijking: de OTP mod 37 is geen "approved cipher" in de zin van ASVS. De opdracht vraagt hem, en
met echt willekeurige, eenmalige sleutels is hij informatietheoretisch veilig.

**DSOMM.** [bijlage-dsomm.md](bijlage-dsomm.md) bevat alle 251 activiteiten van DSOMM 5.0.2, met een doelniveau en
motivatie per subdimensie. De voornaamste doelen:

| Subdimensie | Niveau |
|---|---|
| Static depth for applications | 3 |
| Application hardening | 3 |
| Infrastructure hardening (WAF baseline) | 3 |
| Application tests (security-integratietests) | 3 |
| Identity and access management | 3, met policy-as-code (niveau 5) als extra |
| Build en Deployment | 2 |
| Monitoring en Dynamic depth | 1, want er is nog geen DAST of centrale monitoring |

37 activiteiten zijn al ingevuld.

### 1.3 Soevereiniteit

| Criterium | OVHcloud (FR) | Scaleway (FR) | Hetzner (DE) | STACKIT (DE) | AWS European Sovereign Cloud |
|---|---|---|---|---|---|
| Toepasselijk recht | EU/FR | EU/FR | EU/DE | EU/DE | EU-entiteit, maar Amerikaanse moeder: blootstelling aan de CLOUD Act blijft juridisch betwist |
| Eigenaar en bescherming tegen overname | Beursgenoteerd, familie heeft de controle | Dochter van de Iliad-groep | Privé, familiebedrijf | Schwarz Gruppe (privé) | Amazon |
| Certificering (soeverein) | SecNumCloud voor een deel van het aanbod | ISO 27001, HDS | ISO 27001 | BSI C5 | Eigen EU-governance, EU-personeel |
| Functionaliteit | Breed (IaaS, Kubernetes, DBaaS) | Breed, developer-vriendelijk | Vooral VM's en bare metal | Breed (Kubernetes, DBaaS) | Zeer breed (AWS-diensten) |
| Prijs | €€ | €€ | € | €€€ | €€€ |
| Lock-in | Laag (OpenStack, S3-compatibel) | Laag | Zeer laag (gewone VM) | Middel | Hoog (eigen AWS-API's) |

**Keuze: Hetzner (Duitsland).** Onze stack is een gewone Docker-host, dus een VM volstaat. Hetzner is goedkoop,
een Europees privébedrijf, en heeft het minste lock-in. De echte bescherming zit in de end-to-end-encryptie: de
provider ziet hoogstens ciphertext en metadata. Vraagt de klant formele soevereiniteit, dan wordt het OVHcloud met
SecNumCloud.

### 1.4 Third-party risk

| Derde partij | Rol | Risico | Beperking |
|---|---|---|---|
| Cloud provider (Hetzner) | Hosting | Toegang tot disk en metadata | E2E-versleuteling, EU-recht |
| GitHub (Microsoft, VS) | Repository, Actions, CodeQL | Broncode, CI-tokens, CLOUD Act | Publieke code, geen geheimen in de repo, read-only token |
| Registries (Docker Hub, quay.io, ghcr, mcr) | Images | Gekaapte image | Digest-pinning, Trivy |
| Keycloak, OpenFGA, BunkerWeb/CRS, nginx, PostgreSQL | Open source, zelf gehost | Kwetsbaarheden | Dependabot (7 dagen cooldown), image scan |
| NuGet-pakketten | Bibliotheken | Supply chain | Lock file, NuGet audit, OSV |
| Scanners (Gitleaks, OSV, Semgrep, Trivy) | CI | Vals gevoel van veiligheid | Gepinde versies, meerdere scanners |
| BunkerNet en blacklists (Bunkerity) | Threat intel van de WAF | Deelt client-IP's (persoonsgegevens) | `USE_BUNKERNET=no` |
| Anthropic (Claude) | AI agent | Code naar een Amerikaanse partij | Enkel publieke code, geen geheimen of persoonsgegevens |

---

## 2. Opdracht 2: pipeline, AI agent en WAF

### 2.1 Pipeline

`.github/workflows/pipeline.yml` draait bij elke push en elke PR. Actions zijn gepind op commit-SHA, images op
digest. `GITHUB_TOKEN` is read-only.

| Job | Tool | DSOMM-activiteit | Blokkeert? |
|---|---|---|---|
| Secret scanning | Gitleaks (volledige historiek) | Test for stored secrets in code (1) | ja |
| SCA | OSV-Scanner + NuGet audit | Software Composition Analysis server side (2) | ja (≥ HIGH) |
| SAST | Semgrep | Static analysis for all self written components (4) | ja (ERROR) |
| SAST | CodeQL security-extended | idem, met het Security-tabblad | nee (melding) |
| IaC | Trivy config | Test of virtualized environments (2) | ja (HIGH/CRITICAL) |
| Unit | Crypto- en OpenFGA-modeltests | Security unit tests (2) | ja |
| Integratie | Volledige stack: 20 e2e-tests, een browsertest (Playwright) en een Trivy image scan | Security integration tests (3) | ja |
| Deploy | Self-hosted runner, enkel op `main` | Automated deployment process (1) | n.v.t. |

**Wat is kritiek?** Een gelekt geheim, een CVE ≥ HIGH in een dependency, een Semgrep ERROR, een HIGH-misconfiguratie,
en een CRITICAL CVE met een beschikbare fix in een image. De bevindingen zelf staan in
`security/AANVAARDE-BEVINDINGEN.md`. Opgelost:

* Dependabot-cooldown;
* expliciete `USER` in de Dockerfile;
* CVE-2026-111497 in brotli;
* een kwetsbare transitieve `Microsoft.Bcl.Cryptography`.

Aanvaard als false positive, met reden: twee CodeQL-meldingen (log forging achter een JSON-logger, en testcode die
het publieke CA-certificaat gebruikt).

Een les uit run 3: de tests faalden, maar de job was groen, want `tee` verborg de exitcode. Daarom staat er nu
overal `bash` met `pipefail`. Een pipeline die faalt zonder dat je het ziet, is gevaarlijker dan geen pipeline.

**Uitrol.** De deploy-job draait op een self-hosted runner op de server. Daarmee bereik je een machine met enkel
IPv6 zonder inkomende poort: de runner pollt zelf uitgaand. Hij draait enkel na een push op `main`, binnen de
environment `production`, en de job staat aan via `DEPLOY_ENABLED`. **Wie mag hem gebruiken?** In een publieke
repo kan iedereen een PR openen vanuit een fork. Een runner die PR-code uitvoert, geeft een vreemde dus code-executie
op je server (T15). Daarom draait de runner nooit bij `pull_request` (en we gebruiken geen `pull_request_target`).
Geheimen voor de deploy horen in GitHub Secrets of in de `.env` op de server, nooit in git.

### 2.2 AI agent

Claude Code heeft de code read-only nagekeken met de play *code-review-security* van de OWASP Secure Agent
Playbook, zonder geheimen of persoonsgegevens. De vergelijking met SAST staat in
[ai-review.md](ai-review.md). In het kort:

* De agent vond 11 ontwerp- en logicafouten die SAST niet kan zien. De belangrijkste: een codeboeklijn kon in een
  antwoord opnieuw gebruikt worden (two-time pad). Dat is nu afgedekt met een insert-only register van gebruikte
  lijnen per gesprek: een 409, ook na het wissen van een bericht. Dit beschermt eerlijke gebruikers tegen een
  vergissing; tegen een kwaadwillige beheerder blijft de codeboekdiscipline nodig.
* De agent miste de data-flowmeldingen van CodeQL, en beweerde onterecht dat SAST niets zou vinden.
* Eén bevinding was een gok: Keycloak-events. Die hebben we expliciet gemaakt en met een test bewezen.

Conclusie: de agent vult SAST aan, maar vervangt het niet. Elke bevinding vraagt menselijke verificatie.

### 2.3 WAF

BunkerWeb staat als enige container met gepubliceerde poorten (`127.0.0.1:443` en `:80`). Poort 8080 van de app,
Keycloak, OpenFGA en PostgreSQL zitten enkel op interne Docker-netwerken. Een e2e-test controleert dat ze dicht
zijn. TLS loopt via de lokale CA, met HSTS en een redirect van HTTP naar HTTPS. Het blokkerende CRS v4 draait op
PL1. De WAF begrenst ook de rate en blokkeert `/admin` en de master realm van Keycloak.

De WAF-demo (`tests/waf-demo.mjs`) logt eerst in als alice en stuurt dan elke aanval **met** een geldig token. Een
403 komt zo zeker van de WAF en niet van de app. Een onschuldige zoekopdracht voor en na de reeks moet 200 geven,
zodat een 403 geen IP-ban kan zijn. De CRS-regels die afgingen, staan in `docs/bewijs/waf-crs-regels.txt`.

| Aanval | Vorm | Status | Tegengehouden door | CRS-regel |
|---|---|---|---|---|
| SQLi | klassiek, UNION, met commentaar, dubbel URL-encoded, fullwidth quotes, in JSON-body | 403 | WAF | 942100 (libinjection), 942190, 942270 |
| XSS | script-tag, event handler in de query | 403 | WAF | 941100, 941110, 941120, 941160 |
| XSS | in het ciphertext-veld (JSON) | 400 | app: validatie | geen |
| Path traversal | URL-encoded `../` | 400 | app: validatie | geen |
| Log4Shell | `${jndi:ldap://…}` | 403 | WAF | 944150 |
| IDOR | id van andermans bericht | 404 | app: PDP | geen |
| Vervalste MAC | geldige syntax | **201** | niemand (pas de ontvanger) | geen |

**Wat zegt dat over een WAF?** Een WAF herkent *vormen*, geen *bedoelingen*:

* Alle zes SQLi-varianten werden gestopt, ook de verborgen vormen. Dat komt omdat CRS eerst decodeert en
  normaliseert, en libinjection de SQL-*tokens* bekijkt in plaats van een vaste tekst. Wij vonden dus geen bypass.
  Dat bewijst niet dat er geen is: we testten op PL1 en maar zes vormen.
* De XSS in het ciphertext-veld en de path traversal kwamen **door** de WAF. De app hield ze tegen: de ciphertext
  mag enkel `A-Z0-9_` bevatten en de id moet een GUID zijn.
* Aanvallen op de bedrijfslogica ziet de WAF nooit. Het verzoek naar andermans bericht stopt bij de PDP. De vervalste
  MAC wordt zelfs opgeslagen (201): de server kent de sleutel niet en kan de MAC dus niet controleren. Pas de browser
  van de ontvanger toont "MAC ongeldig".

Omgekeerd blokkeert de WAF ook legitiem verkeer. De e2e-tests vonden dat CRS-regel 934190 (SSRF) de OIDC-parameters
`redirect_uri=https://app.localhost/` en `iss=https://auth.localhost/…` tegenhield. Daardoor kon niemand nog inloggen (T17). De oplossing is een
uitzondering op die ene regel, enkel voor die parameters en enkel op de OIDC-endpoints. De WAF uitzetten is dus niet de
oplossing. Een WAF is *defense in depth*, geen vervanging van veilige code.

### 2.4 Threat model

Nieuwe dreigingen sinds opdracht 2 (zie de view *Opdracht 2*):

* T14: een gekaapte GitHub Action;
* T15: een fork-PR op de runner;
* T16: een WAF-bypass;
* T17: false positives;
* T18: de AI agent lekt code of volgt een prompt injection;
* T19: verkeer achter de WAF is onversleuteld.

Op elke flow staan protocol en authenticatie.

![Opdracht 2](img/a2-pipeline-waf.png)

---

## 3. Opdracht 3: cryptografie

**Codeboek.** `tools/codebook.py` maakt met de `secrets`-module 50 genummerde lijnen van 40 tekens (A-Z, 0-9, `_`)
en een aparte HMAC-sleutel van 256 bit. `Math.random` en Python `random` zijn niet geschikt: het zijn PRNG's met
een voorspelbare toestand. Wie een paar uitvoerwaarden kent, voorspelt de rest. Een OTP is maar veilig als de sleutel
echt willekeurig, geheim en eenmalig is. Afspraak: de initiatiefnemer gebruikt de oneven lijnen, de andere partij de
even lijnen.

**Versleutelen.** De browser zet de tekst om naar hoofdletters, verwijdert accenten (NFD) en vervangt een spatie
door `_`. Andere tekens weigert hij expliciet: liever een duidelijke fout dan stil weglaten. Hij vult aan tot de
sleutellengte, zodat de lengte niet lekt, en rekent `c = (m + k) mod 37`. Naar de API gaan enkel de ontvanger, het
lijnnummer, de ciphertext en de MAC.

**Integriteit.** `HMAC-SHA256(macKey, "UNBREAKABLE-MAC-v1|lijn|afzender|ontvanger|ciphertext")`. De sleutel staat los
van de OTP-sleutels. Doordat afzender, ontvanger en lijn mee in de MAC zitten, kan een beheerder een ciphertext niet
ongemerkt naar een andere afzender of lijn verplaatsen. De ontvanger controleert met `crypto.subtle.verify`, **voor**
het ontsleutelen. Die functie vergelijkt in constante tijd. Zelf vergelijken met `===` lekt via timing hoeveel bytes
juist zijn. De sleutels worden geïmporteerd als niet-exporteerbare `CryptoKey` en nooit bewaard.

**Validatie** (e2e-tests en een browsertest met screenshots, `reports/browser/` in de run-artefacten).

1. Het verzoek dat de browser verstuurt, bevat enkel `{recipient, lineNumber, ciphertext, mac}`
   (`docs/bewijs/a3-request-body.json`).
2. De rij in PostgreSQL (`docs/bewijs/a3-database-rij.txt`) en een volledige `pg_dump` bevatten geen plaintext en
   geen sleutel.
3. Met de juiste sleutel leest de ontvanger het bericht. Met een andere sleutel krijgt hij onzin: zonder codeboek
   valt er niets te lezen.
4. Wijzig je één teken van de ciphertext in de databank, dan faalt de MAC en toont de app "MAC ongeldig … Niet ontsleuteld". Zet
   je de afzender op iemand anders, dan faalt de MAC ook.
5. Dezelfde lijn een tweede keer gebruiken geeft 409. Dat geldt ook in een antwoord en na het wissen van het bericht.

![Bob leest het bericht: MAC geldig](img/a3-browser-bob-leest.png)

![Na één gewijzigd teken in de databank: MAC ongeldig, niet ontsleuteld](img/a3-browser-mac-ongeldig.png)

**Wat ziet de beheerder nog?** Metadata: wie met wie praat, wanneer, het lijnnummer en de vaste lengte. Daarnaast
de OpenFGA-tuples. Dat is een aanvaard restrisico (T22). De grootste restdreiging is T23: wie de server overneemt,
kan kwaadaardige JavaScript serveren die sleutels onderschept. De strikte CSP en de gescande, gepinde build
beperken dat, maar lossen het niet op. Dat is de grens van crypto in een web-app.

![Opdracht 3](img/a3-crypto.png)

---

## 4. Opdracht 4: authenticatie en autorisatie

**Keycloak of Auth0?** Ik koos Keycloak, zelf gehost op dezelfde Europese host. Gebruikersdata blijft zo bij ons en
valt niet onder een Amerikaanse SaaS. Er is geen lock-in, het is gratis, en het ondersteunt alles wat we nodig
hebben: PKCE, brute-force bescherming, TOTP en events. Het nadeel: patchen is nu onze taak (Dependabot) en de admin
console is een aanvalsoppervlak. Die is dus niet via de WAF bereikbaar (T29).

**Inloggen.** De SPA is een public client en gebruikt de authorization code flow met PKCE S256:

* `state` en `nonce` komen uit `crypto.getRandomValues`;
* de `iss`-parameter van de callback wordt gecontroleerd;
* tokens staan enkel in het geheugen, niet in `localStorage`;
* refresh tokens worden geroteerd.

Implicit en password grant staan uit. Een test bewijst dat een verkeerde `code_verifier` faalt.

**Wat controleert de API aan het token?**

* de RS256-handtekening, met de sleutels van de issuer (JWKS), en enkel RS256;
* `iss` (exact);
* `aud = unbreakable-api`;
* `exp` en `nbf` (30 s klokspeling);
* `typ = Bearer`, zodat een ID token geweigerd wordt;
* `azp = unbreakable-spa`.

Tests bewijzen dat geen token, een vervalst token, `alg=none`, een ID token en een `X-User`-header allemaal 401
geven.

**Welke claim als naam?** `sub`. Die is uniek per issuer, onveranderlijk en nooit hergebruikt. `preferred_username`
en `email` kunnen wijzigen of hergebruikt worden. Wie de naam van een verwijderde gebruiker overneemt, zou anders
diens berichten erven. De gebruikersnaam dient enkel om een ontvanger op te zoeken.

**OPA of OpenFGA?**

* OPA is een algemene policy-engine (Rego). Hij beslist op basis van attributen die je bij elke vraag meegeeft:
  ABAC. Je kan er alles mee, maar de data ("wie is ontvanger van bericht X") moet de API zelf aanleveren. Lijsten als
  "welke berichten mag ik zien?" kan OPA niet efficiënt opbouwen zonder de hele dataset te laden.
* OpenFGA (Zanzibar) is ReBAC. De PDP bewaart zelf de relaties (`user:alice` is `sender` van `message:42`) en
  beantwoordt `Check` en `ListObjects`.

Onze regels zijn puur relationeel: lezen = ontvanger, verwijderen = afzender. Daarnaast vraagt de klant dat ook de
inbox, het zoeken en de export uit de PDP komen. Daarom past **OpenFGA** het best. OPA wint wanneer regels steunen op
context zoals tijd, IP of rol-attributen. Beide kunnen samen: OPA voor de context, OpenFGA voor de relaties.

**Waar haalt de PDP zijn informatie?** Uit de eigen tuple-store (de databank `openfga`). De API schrijft bij elk
nieuw bericht twee tuples (`sender` en `recipient`) en verwijdert ze bij een delete. Het model (`openfga/model.fga`)
staat in git en wordt getest met `fga model test`.

**Koppelen en opkuisen.** De API is enkel nog PEP:

| Endpoint | PDP-vraag |
|---|---|
| lezen | `Check(can_read)` |
| verwijderen | `Check(can_delete)` |
| inbox, zoeken, export | `ListObjects(can_read)` |
| verzonden | `ListObjects(can_view_sent)` |

De databank levert enkel nog data voor de id's die de PDP teruggeeft. Er staat geen `WHERE recipient = me` meer in
de code. Lukt het schrijven van tuples niet, dan wordt het bericht teruggedraaid (503). Zonder tuple is er geen
toegang: de PDP faalt gesloten (fail-closed). Een test bewijst dat een rij die rechtstreeks in de DB is ingevoegd,
onzichtbaar blijft.

**Testen.** De e2e-tests (`tests/e2e.test.mjs`) tonen met echte HTTP-verzoeken:

* bob leest, carol en alice niet (404);
* inbox, zoeken, export en verzonden bevatten enkel wat de PDP toelaat;
* enkel alice kan verwijderen.

Dezelfde verzoeken zijn met curl te herhalen (zie de README).

![Opdracht 4](img/a4-idp-pdp.png)

Nieuwe dreigingen sinds opdracht 4 (zie de view *Opdracht 4*):

* T25: gestolen token;
* T26: onderschepte code;
* T27: PDP niet bereikbaar;
* T28: gelekte OpenFGA-sleutel. De preshared keys van OpenFGA hebben geen scopes, dus dit is een restrisico.

---

## 5. Restrisico's en volgende stappen

* **Intern verkeer.** Achter de WAF is het verkeer plain HTTP op interne netwerken (T19). Volgende stap: mTLS of
  een service mesh.
* **JavaScript van de server.** De server levert de JavaScript (T23). Mogelijke maatregelen: Subresource Integrity
  met een gesigneerde release, of een browser-extensie of native client.
* **Metadata en onweerlegbaarheid.** Metadata blijft zichtbaar (T22). Een gedeelde HMAC-sleutel geeft geen
  onweerlegbaarheid (T12): daarvoor zijn digitale handtekeningen nodig.
* **Uitrol.** Er is nog geen DAST, centrale logging of SBOM. Lokaal draait de stack met een eigen CA. Op een server
  wordt dat Let's Encrypt (staging eerst, certificaat in een volume).

## 6. Afwijkingen van de opdracht (afspraak met de klant)

* Ik ben van nul begonnen in plaats van de starter-repo.
* Lokaal met `*.localhost` en een eigen CA in plaats van een publieke DNS-naam en Let's Encrypt.
* De deploy-job is uitgewerkt en gedocumenteerd, maar er is geen runner geregistreerd.

## 7. AI-verantwoording

Ik heb Claude Code (Anthropic, Claude Opus 5.5) gebruikt als ontwikkelpartner, voor:

* de code;
* de Archi-scripts;
* de testopzet;
* een eerste versie van dit verslag;
* de security review met de OWASP Secure Agent Playbook.

Afspraken die ik daarbij hanteerde:

* De agent kreeg geen echte geheimen of persoonsgegevens. Alle demo-wachtwoorden en sleutels worden lokaal willekeurig
  gegenereerd en staan niet in git.
* ASVS-ID's en DSOMM-activiteiten zijn gecontroleerd tegen de bronbestanden van OWASP.
* Elke bewering is getest in de pipeline: e2e-tests op de volledige stack.

De agent maakte ook fouten, die de pipeline en de review aan het licht brachten:

* een vals groene pipeline door een ontbrekende `pipefail`;
* een WAF-regel die het inloggen blokkeerde;
* een onbewezen bewering in de review, die we eerst met een test moesten nagaan.

Dat bevestigt het principe: AI versnelt, maar de verantwoordelijkheid en de verificatie blijven bij de mens.
