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

Vereist: Docker (Docker Desktop of Docker Engine met Compose v2).

```powershell
.\start.ps1
```

```sh
./start.sh
```

Bij de eerste start maakt het script een `.env` aan met willekeurige geheimen (CSPRNG). Dat bestand staat in `.gitignore`. Daarna maakt het een lokale CA en een TLS-certificaat aan in `certs/`, en start het alle containers. Na de start:

* App: <https://app.localhost>. Importeer `certs/ca.crt` eenmalig als vertrouwde CA om de certificaatwaarschuwing te vermijden.
* Testgebruikers: `alice`, `bob` en `carol`. Hun wachtwoorden staan in `.env` (`DEMO_PASSWORD_*`). Via *Registreren* maak je zelf een account aan.
* Stoppen: `.\start.ps1 -Down` of `./start.sh down`. Alles wissen, inclusief data: `docker compose down -v`.

Enkel BunkerWeb publiceert poorten (443 en 80, op 127.0.0.1). De API, Keycloak, OpenFGA en PostgreSQL hebben geen gepubliceerde poorten en zitten op interne Docker-netwerken.

## Codeboek maken (opdracht 3)

```sh
python tools/codebook.py --pair alice-bob > codebook-alice-bob.txt
```

Het codeboek bevat 50 lijnen van 40 tekens (A-Z, 0-9, `_`) en een aparte HMAC-sleutel. Wissel het codeboek buiten de app uit. Gebruik elke lijn maar één keer: wie het gesprek start, gebruikt de oneven lijnen.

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

Gebruik in een publieke repository geen self-hosted runner voor pull requests van forks. Daarom gebruikt deze workflow enkel `pull_request` (geen `pull_request_target`), en draait `deploy` enkel bij een push op `main` met een *environment*-bescherming.
