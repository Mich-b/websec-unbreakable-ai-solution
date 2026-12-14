# Unbreakable: verslag opdracht 1 tot 4

*Cyber Security Advanced, AP Hogeschool.*
**Repository:** <https://github.com/Mich-b/websec-unbreakable-ai-solution>.
**Succesvolle pipeline-run:** https://github.com/Mich-b/websec-unbreakable-ai-solution/actions/runs/49414891279

Unbreakable is een berichtenapp waarin enkel de ontvanger een bericht kan lezen, ook de serverbeheerder niet. We
bouwden alles van nul op: een SPA in vanilla JavaScript, een API in ASP.NET Core 10, PostgreSQL 18, Keycloak als
identity provider, OpenFGA als PDP en BunkerWeb met OWASP CRS v4 als WAF. Alles start lokaal met één commando
(`./start.sh` of `.\start.ps1`). Dat script genereert willekeurige geheimen in een `.env` die git negeert, en een
lokale CA voor `*.localhost` in plaats van Let's Encrypt (§6).

---

## 1. Opdracht 1: vereisten en architectuur

### 1.1 Architectuur en threat model

![Architectuur en threat model](img/a1-architectuur-threatmodel.png)

Het model in Archi volgt de modelvereisten van de cursus. Elke flow is een triggering-relatie met de 7
standaardproperties. Dreigingen zijn Business events en maatregelen Requirements, verbonden met gerichte
associaties en realisaties. Alles wordt gegenereerd uit één bron (`Architecture/threatmodel/model_data.py`), die
ook een herspeelbaar jArchi-script maakt. Er is één view per opdracht.

Het threat model telt **31 dreigingen**: STRIDE plus *lateral movement*, de zevende categorie uit de cursus (T31:
een overgenomen container bereikt de databank of OpenFGA). Elke dreiging heeft minstens één maatregel en de
opdracht waarin we ze aanpakken (volledige tabel met de 7 properties per flow:
[bijlage-threatmodel.md](bijlage-threatmodel.md)). Wat beschermen we, en tegen wie?

| Asset | Waarom gevoelig |
|---|---|
| Inhoud van berichten | Bronbescherming van journalisten |
| Codeboek en HMAC-sleutel | Wie ze heeft, leest en vervalst alles |
| Identiteiten en metadata (wie met wie, wanneer) | Verraadt bronnen, ook zonder inhoud |
| Wachtwoorden, tokens, sessies | Toegang tot een account |
| Geheimen van de diensten (`.env`), de pipeline | Toegang tot alles achter de WAF |

| Threat actor | Doel en middelen |
|---|---|
| Externe aanvaller | Accounts overnemen, injectie, DoS: via internet en de WAF |
| Kwaadwillige of nieuwsgierige beheerder | Berichten lezen of wijzigen: volledige toegang tot server en DB |
| Overheid (ook buitenlands, CLOUD Act) | Data opvragen bij de provider |
| Supply chain (gekaapte image, Action, pakket) | Code laten meelopen in de build of de stack |
| Andere gebruiker | Andermans berichten lezen (IDOR) |

De tien belangrijkste dreigingen uit opdracht 1:

| Dreiging | Maatregel | Opdr. |
|---|---|---|
| T01 [S] Inloggen met een gestolen of geraden wachtwoord | Keycloak: brute-force lockout, wachtwoord van 12+ tekens, TOTP (optioneel op vraag van de klant, §6) | 4 |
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

| Functionele vereisten (15) | |
|---|---|
| 1. Registreren via de IdP | 9. Hergebruik van een codeboeklijn weigeren |
| 2. Inloggen met OIDC (code flow + PKCE), TOTP | 10. Verzonden berichten (enkel de envelop) |
| 3. Uitloggen | 11. Verwijderen, enkel door de afzender |
| 4. Ontvanger opzoeken op exacte naam | 12. Zoeken op metadata (afzender, periode) |
| 5. Versleutelen in de browser | 13. Export van de eigen inbox |
| 6. HMAC met een aparte sleutel | 14. Codeboek buiten de app maken (CSPRNG) |
| 7. Inbox met enkel de berichten aan mij | 15. Uitrol met één commando |
| 8. Lezen: eerst de MAC, dan ontsleutelen | |

**ASVS 5.0, niveau 2.** De app verwerkt vertrouwelijke berichten van journalisten: gevoelige data, waarvoor L2
bedoeld is. L1 is enkel het minimum, L3 weegt niet op tegen de kost voor een kleine app. Onze tien vereisten:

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

Van de 109 activiteiten in de ambitie zijn er 34 ingevuld, 7 deels (bijvoorbeeld MFA en branch protection, een
instelling van de eigenaar) en 68 nog open: de weg naar de doelniveaus.

### 1.3 Soevereiniteit

| Criterium | OVHcloud (FR) | Scaleway (FR) | Hetzner (DE) | STACKIT (DE) | AWS European Sovereign Cloud |
|---|---|---|---|---|---|
| Toepasselijk recht | EU/FR | EU/FR | EU/DE | EU/DE | EU-entiteit, maar Amerikaanse moeder: blootstelling aan de CLOUD Act blijft juridisch betwist |
| Eigenaar en bescherming tegen overname | Beursgenoteerd, familie heeft de controle | Dochter van de Iliad-groep | Privé, familiebedrijf | Schwarz Gruppe (privé) | Amazon |
| Certificering (soeverein) | SecNumCloud voor een deel van het aanbod | ISO 27001, HDS | ISO 27001 | BSI C5 | Eigen EU-governance, EU-personeel |
| Functionaliteit | Breed (IaaS, Kubernetes, DBaaS) | Breed, developer-vriendelijk | Vooral VM's en bare metal | Breed (Kubernetes, DBaaS) | Zeer breed (AWS-diensten) |
| Prijs (4 vCPU, 8 GB) | €€ | €€ | € (CX33: €8,99/maand excl. btw, hetzner.com, 14/12/2026) | €€€ | €€€ |
| Lock-in | Laag (OpenStack, S3-compatibel) | Laag | Zeer laag (gewone VM) | Middel | Hoog (eigen AWS-API's) |

Enkel de prijs van Hetzner kon uit een officiële prijspagina bevestigd worden; de andere zijn relatief.

**Keuze: Hetzner (Duitsland).** Onze stack is een gewone Docker-host. Hetzner is goedkoop, Europees en privé, met
het minste lock-in. De echte bescherming is de end-to-end-encryptie: de provider ziet hoogstens ciphertext en
metadata. Vraagt de klant formele soevereiniteit, dan wordt het OVHcloud met SecNumCloud.

### 1.4 Third-party risk

| Derde partij | Rol | Risico | Beperking |
|---|---|---|---|
| Cloud provider (Hetzner) | Hosting | Toegang tot disk en metadata | E2E-versleuteling, EU-recht |
| GitHub (Microsoft, VS) | Repository, Actions, CodeQL | Broncode, CI-tokens, CLOUD Act | Publieke code, geen geheimen in de repo, read-only token |
| Registries (Docker Hub, quay.io, ghcr, mcr) | Images | Gekaapte image | Digest-pinning, Trivy |
| Keycloak, OpenFGA, BunkerWeb/CRS, nginx, PostgreSQL | Open source, zelf gehost | Kwetsbaarheden | Dependabot (7 dagen cooldown), image scan |
| NuGet-pakketten | Bibliotheken | Supply chain | Lock file, NuGet audit, OSV |
| npm: Playwright en Chromium | Browsertest in CI | Supply chain in de pipeline | `package-lock.json`, `npm ci --ignore-scripts`, Dependabot |
| Alpine-pakketten (`apk`) | OpenSSL in de certgen-image | Ongepinde pakketversie | Basisimage op digest, Trivy-scan van de image |
| Scanners (Gitleaks, OSV, Semgrep, Trivy) | CI | Vals gevoel van veiligheid | Gepinde versies, meerdere scanners |
| BunkerNet en blacklists (Bunkerity) | Threat intel van de WAF | Deelt client-IP's (persoonsgegevens) | `USE_BUNKERNET=no` |
| Anthropic (Claude) | AI agent | Code naar een Amerikaanse partij | Enkel publieke code, geen geheimen of persoonsgegevens |

---

## 2. Opdracht 2: pipeline, AI agent en WAF

### 2.1 Pipeline

`.github/workflows/pipeline.yml` draait bij elke push (elke branch), elke PR en wekelijks, zodat een nieuwe CVE
ook zonder push opduikt. Actions zijn gepind op commit-SHA, basisimages en images van derden op digest, en
pakketten via lock files. Niet gepind: `apk`-pakketten en de Semgrep-regels, die live uit het register komen
(register in `security/AANVAARDE-BEVINDINGEN.md`). `GITHUB_TOKEN` is standaard read-only; enkel de CodeQL-job mag
resultaten naar het Security-tabblad schrijven.

| Job | Tool | DSOMM-activiteit | Blokkeert? |
|---|---|---|---|
| Secret scanning | Gitleaks (volledige historiek) | Test for stored secrets in code (1) | ja |
| SCA | OSV-Scanner + NuGet audit | Software Composition Analysis server side (2) | ja (≥ HIGH) |
| SAST | Semgrep | Static analysis for all self written components (4) | ja (ERROR) |
| SAST | CodeQL security-extended | idem, met het Security-tabblad | nee (melding) |
| IaC | Trivy config op de Dockerfiles; OPA-policy op `docker-compose.yml` (geen root-rechten, geen extra poorten) | Test the definition of virtualized environments (2) | ja |
| Unit | Crypto-, OpenFGA-model-, Rego- en tokenvalidatietests | Security unit tests (2) | ja |
| Integratie | Volledige stack: 22 e2e-tests, een browsertest (Playwright), WAF-demo | Security integration tests (3) | ja |
| Images | Trivy op alle images; SBOM (CycloneDX) van de eigen images | Test of virtualized environments (2), SBOM of components (2) | eigen images ja, derde partijen melding |
| Logs | Geen tokens of wachtwoorden in logs en rapporten | ASVS V16 | ja |
| Deploy | Self-hosted runner, enkel op `main` | Defined/Automated deployment process (1) | overgeslagen zonder runner |

**Wat is kritiek?** Een gelekt geheim, een CVE ≥ HIGH in een dependency, een Semgrep ERROR, een
HIGH-misconfiguratie en een CRITICAL CVE met een fix in een eigen image. Elke bevinding staat met een beslissing in
`security/AANVAARDE-BEVINDINGEN.md`. Opgelost zijn onder meer CVE-2026-111497 in brotli en een kwetsbare
transitieve `Microsoft.Bcl.Cryptography`. Twee CodeQL-meldingen zijn met reden aanvaard als false positive. De
review vond nog een echt probleem: het audit-log van ModSecurity bewaarde de volledige verzoeken, dus ook
`Authorization: Bearer …` (T30). Nu logt het enkel regel-id's, en de pipeline faalt als er een token in een log
staat.

Een les uit run 3: de tests faalden, maar de job was groen, want `tee` verborg de exitcode. Nu staat overal `bash`
met `pipefail`.

**Uitrol.** De deploy-job draait op een self-hosted runner die uitgaand pollt (geen inkomende poort nodig), enkel
na een push op `main` en als `DEPLOY_ENABLED` aan staat. **Wie mag die runner gebruiken?** Een PR vanuit een fork
draait het workflowbestand *uit de PR zelf* (T15); een `if:` in onze workflow houdt dat niet tegen. Enkel
repo-instellingen helpen: goedkeuring van externe bijdragers, een environment met reviewer en branch protection
(`tools/harden-github.sh`). Het eerlijke advies: geen self-hosted runner op een publieke repo.

### 2.2 AI agent

Claude Code keek de code read-only na met de play *code-review-security* van de OWASP Secure Agent Playbook,
zonder geheimen of persoonsgegevens ([ai-review.md](ai-review.md)):

* De agent gaf 11 bevindingen (4 medium, 5 low, 2 info), vooral ontwerp- en logicafouten die SAST niet ziet. De
  belangrijkste: een codeboeklijn kon in een antwoord opnieuw gebruikt worden (two-time pad). Nu weigert een
  insert-only register elke tweede keer (409), ook na het wissen. Dat beschermt eerlijke gebruikers tegen een
  vergissing, niet tegen een kwaadwillige beheerder.
* De agent miste de data-flowmeldingen van CodeQL, en beweerde onterecht dat SAST niets zou vinden.
* Eén bevinding (Keycloak-events) was een gok. We maakten de instelling expliciet en bewezen ze met een test.

Conclusie: de agent vult SAST aan, maar vervangt het niet. Elke bevinding vraagt menselijke verificatie.

### 2.3 WAF

BunkerWeb is de enige container met gepubliceerde poorten (443 en 80, op 127.0.0.1). De app, Keycloak, OpenFGA
en PostgreSQL zitten op interne Docker-netwerken; een test controleert dat. De WAF doet TLS met HSTS, CRS v4 op
PL1 in blokkerende modus en rate limiting, en blokkeert `/admin` en de master realm van Keycloak.

De WAF-demo (`tests/waf-demo.mjs`) stuurt elke aanval **met** een geldig token van alice, en leest uit het antwoord
wie stopte: de app antwoordt altijd met JSON (`problem+json`), de WAF met een HTML-pagina. Een onschuldige zoekopdracht voor en na de reeks moet 200 geven: zo is een 403 geen IP-ban. De
CRS-regels staan in `docs/bewijs/waf-crs-regels.txt`.

| Aanval | Vorm | Status | Tegengehouden door | CRS-regel |
|---|---|---|---|---|
| SQLi | klassiek, UNION, met commentaar, dubbel URL-encoded, fullwidth quotes, in JSON-body | 403 | WAF | 942100 (libinjection), 942190, 942270 |
| XSS | script-tag en event handler, in de query én in de JSON-body | 403 | WAF | 941100, 941110, 941120, 941160 |
| HTML | onschuldige tag `<b>` in de JSON-body | 400 | app: validatie | geen |
| Path traversal | `..%2f` boven de webroot | 400 | WAF: nginx (ongeldige URL) | geen |
| Path traversal | `..%2f` in het API-pad | 403 | WAF | 930100, 930110 |
| Log4Shell | `${jndi:ldap://…}` | 403 | WAF | 944150 |
| IDOR | id van andermans bericht | 404 | app: PDP | geen |
| Vervalste MAC | geldige syntax | **201** | niemand (pas de ontvanger) | geen |

**Wat zegt dat over een WAF?** Een WAF herkent *vormen*, geen *bedoelingen*:

* Alle zes SQLi-varianten werden gestopt. CRS decodeert en normaliseert eerst, en libinjection kijkt naar
  SQL-*tokens*, niet naar vaste tekst. Wij vonden geen bypass, maar we testten maar zes vormen op PL1.
* Wat geen aanvalspatroon heeft, komt **door** de WAF: een onschuldige `<b>`-tag in het ciphertext-veld. De app
  weigert die met een allow-list (`A-Z0-9_`). Een eerdere run schreef zo'n 400 onterecht toe aan de app; nu leest
  de demo dat uit het antwoord.
* Bedrijfslogica ziet de WAF nooit. Andermans bericht stopt bij de PDP. De vervalste MAC wordt zelfs opgeslagen
  (201): de server kent de sleutel niet. Pas de browser van de ontvanger toont "MAC ongeldig".

Omgekeerd blokkeerde CRS-regel 934190 (SSRF) de OIDC-parameters `redirect_uri` en `iss`, waardoor niemand nog kon
inloggen (T17). De oplossing is een uitzondering op die ene regel, voor die parameters, op die endpoints, en niet
de WAF uitzetten. Een WAF is *defense in depth*, geen vervanging van veilige code.

### 2.4 Threat model

Nieuwe dreigingen sinds opdracht 2 (zie de view *Opdracht 2*):

* T14: een gekaapte GitHub Action;
* T15: een fork-PR op de runner;
* T16: een WAF-bypass;
* T17: false positives;
* T18: de AI agent lekt code of volgt een prompt injection;
* T19: verkeer achter de WAF is onversleuteld;
* T30: tokens in WAF- en CI-logs.

Op elke flow staan protocol en authenticatie.

![Opdracht 2](img/a2-pipeline-waf.png)

---

## 3. Opdracht 3: cryptografie

**Codeboek.** `tools/codebook.py` maakt met de `secrets`-module 50 lijnen van 40 tekens (A-Z, 0-9, `_`) en een
aparte HMAC-sleutel van 256 bit. `Math.random` en Python `random` zijn PRNG's met een voorspelbare toestand: wie een
paar uitvoerwaarden kent, voorspelt de rest. Een OTP is maar veilig als de sleutel echt willekeurig, geheim en
eenmalig is. Afspraak: de initiatiefnemer gebruikt de oneven lijnen, de andere partij de even.

**Versleutelen.** De browser zet de tekst om naar hoofdletters zonder accenten en vervangt een spatie door `_`.
Andere tekens weigert hij: liever een fout dan stil weglaten. Hij vult aan tot de sleutellengte, zodat de lengte
niet lekt, en rekent `c = (m + k) mod 37`.

**Integriteit.** `HMAC-SHA256(macKey, "UNBREAKABLE-MAC-v1|lijn|afzender|ontvanger|ciphertext")`. De sleutel staat los
van de OTP-sleutels. Doordat afzender, ontvanger en lijn mee in de MAC zitten, kan een beheerder een ciphertext niet
ongemerkt naar een andere afzender of lijn verplaatsen. De ontvanger controleert met `crypto.subtle.verify`, **voor**
het ontsleutelen. Die functie vergelijkt in constante tijd. Zelf vergelijken met `===` lekt via timing hoeveel bytes
juist zijn. De sleutels worden geïmporteerd als niet-exporteerbare `CryptoKey` en nooit bewaard.

**Validatie** (e2e-tests en een browsertest met screenshots; bewijs in `docs/bewijs/`):

1. Het verzoek van de browser, onderschept zoals in het Network-tabblad van DevTools:

```
{
  "recipient": "carol",
  "lineNumber": 1,
  "ciphertext": "PCGYQR_FX0I888RXGM7X_SN4U2C2CL3HOXEQ6P2G",
  "mac": "a408d4da52acae1b70673ce5ef204204ae0878cc7c1596feebf15717feac3d44"
}
```

2. De rij die de beheerder ziet (`select * from messages`), en een volledige `pg_dump`, bevatten geen plaintext en
   geen sleutel:

```
-- select * from messages (as the database superuser)
id|sender_sub|recipient_sub|line_number|ciphertext|mac|created_at
5026b819-553b-4e3b-aea5-fa7eb1782afe|ab9ba684-65ef-4f6f-9a25-e5397496ed8b|da2aa85c-fac5-4096-b0e0-cbb653fd4d9f|1|PCGYQR_FX0I888RXGM7X_SN4U2C2CL3HOXEQ6P2G|a408d4da52acae1b70673ce5ef204204ae0878cc7c1596feebf15717feac3d44|2026-12-14 23:05:50.665932+00

-- what the administrator can still resolve (metadata)
alice -> carol
```

3. Met de juiste sleutel leest de ontvanger het bericht; met een andere sleutel krijgt hij onzin.
4. Eén gewijzigd teken in de databank, of een andere afzender: de MAC faalt en de app ontsleutelt niet. Wijzigt
   de beheerder de ontvanger, dan toont de browser "niet aan jou gericht".
5. Dezelfde lijn opnieuw gebruiken geeft 409, ook in een antwoord en na het wissen.

In de browsertest stuurt alice carol een bericht op een vrije oneven lijn.

![Carol leest het bericht: MAC geldig](img/a3-browser-carol-leest.png)

![Na één gewijzigd teken in de databank: MAC ongeldig, niet ontsleuteld](img/a3-browser-mac-ongeldig.png)

![De beheerder richt de rij aan bob: carols browser weigert te ontsleutelen](img/a3-browser-niet-gericht.png)

**Wat ziet de beheerder nog?** Metadata: wie met wie praat, wanneer, het lijnnummer en de vaste lengte (T22,
aanvaard). Het id en het tijdstip zitten niet in de MAC: een beheerder kan een bericht dupliceren of het tijdstip
wijzigen. Enkel de browser van de ontvanger merkt een herhaalde lijn op (T03, restrisico). De grootste restdreiging is T23: wie de server overneemt, kan JavaScript serveren die sleutels
onderschept. CSP en een gescande build beperken dat, maar lossen het niet op: dat is de grens van crypto in een
web-app.

![Opdracht 3](img/a3-crypto.png)

---

## 4. Opdracht 4: authenticatie en autorisatie

[bijlage-autorisatie.md](bijlage-autorisatie.md) werkt beide keuzes uit: dezelfde regels in Rego en in OpenFGA
(beide getest), de criteria uit de theorie, het dual-write-probleem en Keycloak tegenover Auth0.

**Keycloak of Auth0?** Keycloak, zelf gehost. De identiteit van journalisten is het gevoeligste gegeven van de app,
want de inhoud is versleuteld, en die leggen we niet bij een Amerikaanse SaaS (CLOUD Act). Auth0 wint op beheer
(SLA, botdetectie). Onze prijs: patchen is onze taak, en de admin console is een aanvalsoppervlak, dus niet via de
WAF bereikbaar (T29).

**Inloggen.** De SPA is een public client met de authorization code flow en PKCE S256, `state` en `nonce` uit
`crypto.getRandomValues`, controle van `iss` op de callback, tokens enkel in het geheugen en geroteerde refresh
tokens. Implicit en password grant staan uit, ook op de ingebouwde client `admin-cli`, en een test bewijst dat een
verkeerde `code_verifier` faalt. TOTP is optioneel op vraag van de klant (§6), al vraagt ASVS L2 MFA (V6.3.3).

**Wat controleert de API aan het token?** De handtekening (enkel RS256, sleutels via JWKS), `iss` exact,
`aud = unbreakable-api`, `exp` en `nbf` (30 s speling), `typ = Bearer` (dus geen ID token) en
`azp = unbreakable-spa`. Tests bewijzen 401 voor: geen token, een vervalst token, `alg=none`, een ID token, een
`X-User`-header, en een echt token van alice voor een andere client van dezelfde realm (`account-console`). Dat
laatste toont de `aud`- en `azp`-controle. Unit tests (`tests/api`) isoleren elke regel: een token dat op één
claim na klopt (`aud`, `azp`, `typ`, `iss`, `exp`, `sub`, sleutel, `alg=none`, HS256), wordt geweigerd.

**Welke claim als naam?** `sub`. Die is uniek per issuer, onveranderlijk en nooit hergebruikt. `preferred_username`
en `email` kunnen wijzigen of hergebruikt worden. Wie de naam van een verwijderde gebruiker overneemt, zou anders
diens berichten erven. De gebruikersnaam dient enkel om een ontvanger op te zoeken.

**OPA of OpenFGA?** OPA (Rego) is ABAC en stateless: de API moet de feiten ("bob is ontvanger van bericht 42")
meesturen, en voor "welke berichten mag ik zien?" moet OPA alle berichten kennen. OpenFGA is ReBAC (Zanzibar): het
bewaart de relaties zelf en beantwoordt `Check` en `ListObjects`. Onze regels zijn puur relationeel (lezen =
ontvanger, verwijderen = afzender), en ook de inbox moet uit de PDP komen: dus **OpenFGA**. OPA wint bij regels op
context (uur, IP). Het nadeel is dual write, maar elke fout daarin geeft minder toegang, nooit meer.

**Waar haalt de PDP zijn informatie?** Uit de eigen tuple-store. De API schrijft bij elk bericht twee tuples
(`sender`, `recipient`) en verwijdert ze bij een delete. Het model (`openfga/model.fga`) staat in git en wordt
getest.

**Koppelen en opkuisen.** De API is enkel nog PEP:

| Endpoint | PDP-vraag |
|---|---|
| lezen | `Check(can_read)` |
| verwijderen | `Check(can_delete)` |
| inbox, zoeken, export | `ListObjects(can_read)` |
| verzonden | `ListObjects(can_view_sent)` |

De databank levert enkel data voor de id's die de PDP teruggeeft; er staat geen `WHERE recipient = me` meer in de
code. Mislukt het schrijven van tuples, dan wordt het bericht teruggedraaid (503). Zonder tuple geen toegang: een
test bewijst dat een rij die rechtstreeks in de DB is ingevoegd, onzichtbaar blijft. Een andere test stopt OpenFGA:
lezen, inbox, export en wissen geven dan een 5xx en geen data (*fail closed*).

**Testen.** De e2e-tests tonen dit met echte HTTP-verzoeken; `tests/a4-transcript.mjs` schrijft elke beslissing
uit, zonder tokens (`docs/bewijs/a4-transcript.txt`). Uittreksel:

```
alice        POST /api/messages          -> 201
carol        GET /api/messages/{id}      -> 200
bob          GET /api/messages/{id}      -> 404
alice        GET /api/messages/{id}      -> 404
bob          GET /api/messages           -> 200 []  (inbox zonder dit bericht)
(geen token) GET /api/messages/{id}      -> 401
carol        DELETE /api/messages/{id}   -> 404
bob          DELETE /api/messages/{id}   -> 404
alice        DELETE /api/messages/{id}   -> 204
carol        GET /api/messages/{id}      -> 404 (na het wissen)
alice        POST /api/messages          -> 409 (zelfde lijn, na het wissen)
```

![Opdracht 4](img/a4-idp-pdp.png)

Nieuwe dreigingen sinds opdracht 4 (zie de view *Opdracht 4*):

* T25: gestolen token;
* T26: onderschepte code;
* T27: PDP niet bereikbaar;
* T28: gelekte OpenFGA-sleutel (de keys hebben geen scopes: restrisico);
* T29: misbruik van de admin console van Keycloak.

---

## 5. Restrisico's en volgende stappen

* **Intern verkeer** is plain HTTP achter de WAF (T19). Volgende stap: mTLS.
* **JavaScript van de server** (T23): Subresource Integrity met een gesigneerde release, of een native client.
* **Metadata** blijft zichtbaar (T22). Een gedeelde HMAC-sleutel geeft geen onweerlegbaarheid (T12): daarvoor zijn
  digitale handtekeningen nodig.
* **MFA** is optioneel op vraag van de klant, terwijl ASVS L2 het vraagt. Verplicht maken is één
  realm-instelling (*Configure OTP* als verplichte actie).
* **Uitrol.** Geen DAST of centrale logging. De lokale CA kan enkel DNS-namen onder `localhost` tekenen, geen
  IP-adressen (name constraints), en haar sleutel wordt gewist; op een server wordt dat Let's Encrypt.
* **Repo-instellingen** (branch protection, environment, fork-PR's) staan niet in git: de eigenaar voert
  `tools/harden-github.sh` uit.

## 6. Afwijkingen van de opdracht (afspraak met de klant)

* We zijn van nul begonnen in plaats van de starter-repo.
* Eén verslag van ongeveer 2500 woorden voor de vier opdrachten samen, in plaats van een verslag per opdracht.
  Details staan in de bijlagen.
* Lokaal met `*.localhost` en een eigen CA in plaats van een publieke DNS-naam en Let's Encrypt.
* De deploy-job is uitgewerkt en gedocumenteerd, maar er is geen runner geregistreerd.
* TOTP is ingesteld, maar optioneel: een keuze van de klant (afwijking van ASVS L2, §5).

## 7. AI-verantwoording

We gebruikten Claude Code (Anthropic, Claude Opus 5.5) als ontwikkelpartner voor de code, de Archi-scripts, de
tests, een eerste versie van dit verslag en de security review. Afspraken:

* De agent kreeg geen echte geheimen of persoonsgegevens; alle demo-geheimen worden lokaal willekeurig gegenereerd.
* ASVS-ID's en DSOMM-activiteiten zijn gecontroleerd tegen de bronbestanden van OWASP.
* De kernbeweringen zijn getest in de pipeline. Wat enkel geconfigureerd is (de loginlimiet van 2 r/s, TLS
  1.2/1.3, rotatie van refresh tokens), staat er zo bij.
* Vier AI-reviewers (security engineer, docent, DevSecOps, klant) beoordeelden het resultaat; hun bevindingen zijn
  verwerkt. Zij zijn geen onafhankelijke mensen.
* Claude Opus 5.5 is een betalend model, terwijl de cursus gratis AI vraagt: een afwijking.

**Menselijke controle (in te vullen door de student):** _[wat heb je zelf nagelezen, uitgevoerd of aangepast?]_

De agent maakte ook fouten die de pipeline en de review aan het licht brachten: een vals groene pipeline, een
WAF-regel die het inloggen blokkeerde, en onbewezen beweringen. AI versnelt, maar de verificatie blijft bij de
mens.
