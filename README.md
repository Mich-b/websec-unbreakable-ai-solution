# Unbreakable: een berichtenapp die zelfs de beheerder niet kan lezen

Modeloplossing voor *Cyber Security Advanced* (opdrachten 1 tot 4), van nul gebouwd.

| Onderdeel | Technologie | Opdracht |
|---|---|---|
| SPA | Vanilla JS (geen framework), strikte CSP | 3, 4 |
| Versleuteling | One-time pad mod 37 + HMAC-SHA256 (Web Crypto), in de browser | 3 |
| API (PEP) | ASP.NET Core 10 minimal API, JWT-validatie | 2, 4 |
| Identity provider | Keycloak 26 (OIDC, authorization code flow + PKCE) | 4 |
| PDP | OpenFGA (ReBAC) | 4 |
| Databank | PostgreSQL 18 (enkel ciphertext) | 1, 3 |
| WAF | BunkerWeb 1.6 + OWASP CRS v4 | 2 |
| Pipeline | GitHub Actions: Gitleaks, OSV-Scanner, Semgrep, CodeQL, Trivy, e2e-tests | 2 |

Het verslag staat in [docs/verslag.md](docs/verslag.md). Het threat model staat in [Architecture/](Architecture/) (Archi).

## Starten (één commando)

Vereist:

* Docker (Docker Desktop of Docker Engine met Compose v2);
* poorten 80 en 443 op 127.0.0.1 moeten vrij zijn;
* om een codeboek te maken: Python 3 (enkel de standaardbibliotheek);
* om de tests te draaien: Node.js 24.

```powershell
git clone https://github.com/Mich-b/websec-unbreakable-ai-solution.git
cd websec-unbreakable-ai-solution
powershell -ExecutionPolicy Bypass -File .\start.ps1   # Windows: werkt ook als scripts standaard geblokkeerd zijn
```

```sh
./start.sh   # Linux / macOS
```

Bij de eerste start maakt het script een `.env` aan met willekeurige geheimen (CSPRNG). Dat bestand staat in `.gitignore`. Daarna maakt het een lokale CA en een TLS-certificaat aan in `certs/`, en start het alle containers. Na de start:

* App: <https://app.localhost>. Importeer `certs/ca.crt` eenmalig als vertrouwde CA om de certificaatwaarschuwing te vermijden. Op Windows, voor je eigen account: `certutil -user -addstore Root certs\ca.crt`. Die CA kan enkel certificaten voor `*.localhost` uitgeven (name constraints), en de sleutel ervan wordt na het tekenen gewist. Na ongeveer 13 maanden maakt de start een nieuwe CA: importeer die dan opnieuw.
* Testgebruikers: `alice`, `bob` en `carol`. Hun wachtwoorden staan in `.env` (`DEMO_PASSWORD_*`). Via *Registreren* maak je zelf een account aan.
* Stoppen: `.\start.ps1 -Down` of `./start.sh down`. Alles wissen, inclusief data: `docker compose down -v`. Dat wist ook het register van gebruikte codeboeklijnen. Dat register geeft nooit een lijn vrij, dus na veel testruns kan een codeboek "vol" zijn.

Enkel BunkerWeb publiceert poorten (443 en 80, op 127.0.0.1). De API, Keycloak, OpenFGA en PostgreSQL hebben geen gepubliceerde poorten en zitten op interne Docker-netwerken.

## Codeboek maken (opdracht 3)

```sh
python tools/codebook.py --pair alice-bob > codebook-alice-bob.txt
```

Het codeboek bevat 50 lijnen van 40 tekens (A-Z, 0-9, `_`) en een aparte HMAC-sleutel. Wissel het codeboek buiten de app uit. Gebruik elke lijn maar één keer: wie het gesprek start, gebruikt de oneven lijnen.

**Een eerste bericht:**

1. Log in als `alice` en kies *Nieuw bericht*.
2. Vul in: ontvanger `bob`, lijn `1`, de 40 tekens van lijn 1 als OTP-sleutel, en de HMAC-sleutel uit het codeboek.
3. Typ het bericht. Enkel letters, cijfers, spaties en accenten mogen, en het bericht mag niet langer zijn dan de sleutel.
4. Log in als `bob` en kies *Lezen*. Vul dezelfde lijn en HMAC-sleutel in: eerst wordt de MAC gecontroleerd, daarna ontsleuteld.
5. Bob antwoordt op een even lijn, bijvoorbeeld `2`. Dezelfde lijn een tweede keer gebruiken geeft een fout (409).

## Testen

```sh
node --test "spa/tests/*.test.mjs"     # crypto unit tests
node --test "tests/*.test.mjs"        # end-to-end: login, PDP-beslissingen, crypto, blootstelling (stack moet draaien)
node tests/waf-demo.mjs     # WAF-demonstratie: aanval en varianten
npm i --no-save playwright@1.65.2 && npx playwright install chromium
node tests/browser-smoke.mjs   # echte browser: inloggen, versturen, lezen, gewijzigde rij -> "MAC ongeldig"
```

Met de hand, met curl. Kopieer eerst een access token uit de browser (DevTools, Network, header `Authorization` van een `/api/`-verzoek):

```sh
TOKEN=...   # access token van bob
curl --cacert certs/ca.crt https://app.localhost/api/messages -H "Authorization: Bearer $TOKEN"           # 200, enkel bobs berichten
curl --cacert certs/ca.crt https://app.localhost/api/messages/<id-van-andermans-bericht> -H "Authorization: Bearer $TOKEN" -o /dev/null -w "%{http_code}\n"   # 404 (PDP)
curl --cacert certs/ca.crt https://app.localhost/api/messages -o /dev/null -w "%{http_code}\n"            # 401 zonder token
docker compose exec postgres psql -U postgres unbreakable -c "select line_number, ciphertext, mac from messages"   # enkel ciphertext
```

## Uitrollen via de pipeline

De job `deploy` draait op een self-hosted runner met de labels `self-hosted, linux, unbreakable`. Ze start enkel bij een push op `main`, nadat alle scans en tests groen zijn, en enkel als de repository-variabele `DEPLOY_ENABLED=true` gezet is. Zonder runner wordt de job overgeslagen.

**Let op bij een publieke repository.** Een pull request vanuit een fork draait het workflowbestand *uit die PR*. Die PR kan dus een eigen job met `runs-on: [self-hosted, ...]` toevoegen, en de `if:` op `deploy` houdt dat niet tegen. Bescherming komt enkel uit de instellingen van de repository. Zet die eerst, als eigenaar:

```sh
./tools/harden-github.sh
```

Het script zet het volgende:

* goedkeuring vereist voor alle externe bijdragers;
* environment `production` met een reviewer, enkel vanaf `main`;
* branch protection met de verplichte checks;
* Dependabot-alerts;
* het afwijzen van de twee aanvaarde CodeQL-meldingen, met de reden.

Gebruik daarna bij voorkeur een ephemeral runner in een aparte VM. Met een persoonlijk account zonder runner groups is het veiligste: geen self-hosted runner op een publieke repo.
