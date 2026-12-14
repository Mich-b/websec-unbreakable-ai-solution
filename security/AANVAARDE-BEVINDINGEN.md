# Bevindingen van de pipeline: opgelost of aanvaard

Beleid: een **kritieke** bevinding is (a) elk gelekt geheim (Gitleaks), (b) een gekende kwetsbaarheid met CVSS ≥ 7
in een dependency (OSV / NuGet audit, ook HIGH want die laten we niet binnen), (c) een Semgrep-bevinding met
severity ERROR, (d) een Trivy-misconfiguratie HIGH/CRITICAL en (e) een CRITICAL CVE met een beschikbare fix in een
container image. Die laten de pipeline falen. Al de rest (CodeQL-meldingen in het Security-tabblad, Trivy HIGH in
images, Semgrep WARNING/INFO) wordt per run gerapporteerd en hier beoordeeld.

Een aanvaarding staat altijd in de repo (dit bestand + het ignore-bestand van de scanner) met een reden en,
indien van toepassing, een vervaldatum (`ignoreUntil` / `expired_at`) waarna de pipeline opnieuw faalt.

| # | Scanner / regel | Waar | Beoordeling | Beslissing |
|---|---|---|---|---|
| 1 | Semgrep `yaml.github-actions.security.dependabot-missing-cooldown` (4×) | `.github/dependabot.yml` | Echt probleem (supply chain: een net gepubliceerde, gekaapte versie wordt meteen voorgesteld). | **Opgelost**: `cooldown: default-days: 7` (DSOMM *Patch Management*: geen gloednieuwe versies binnenhalen). |
| 2 | Trivy config `DS-0002` (image draait als root) | `spa/Dockerfile` | False positive in de praktijk (base image draait al als uid 101), maar de regel heeft gelijk dat het expliciet moet. | **Opgelost**: `USER 101` expliciet. |
| 3 | Trivy image `CVE-2026-111497` (CRITICAL, brotli-libs) | `unbreakable/spa` (alpine) | Echt probleem, fix beschikbaar in het OS-pakket. | **Opgelost**: `apk upgrade --no-cache` in de build. |
| 4 | NuGet audit `GHSA-jhxf-6qff-p2jg` (Microsoft.Bcl.Cryptography 10.0.2, transitief) | `api/` | Echt probleem in een transitieve dependency. | **Opgelost**: expliciete pin op 10.0.16. |
| 5 | CodeQL `cs/log-forging` | `api/Program.cs` (exception handler logt `Request.Path`) | False positive: we loggen met de JSON-console-formatter, die CR/LF escapet; het pad is een gestructureerd veld, geen vrije tekst. Een aanvaller kan dus geen extra logregel injecteren. | **Aanvaard** (niet-blokkerend, Security-tabblad). |
| 6 | CodeQL `js/file-access-to-http` | `tests/lib.mjs` | False positive: testcode stuurt het publieke CA-certificaat mee als vertrouwensanker (`ca:`), dat is geen data-exfiltratie en dit draait niet in productie. | **Aanvaard** (testcode). |
| 7 | OWASP CRS `934190` (SSRF "scheme-less localhost") op `redirect_uri` | WAF (BunkerWeb) | False positive van de WAF, gevonden door de e2e-tests: `https://app.localhost/` in de OIDC-redirect. | **Smalle uitzondering**: enkel die regel, enkel `redirect_uri`/`post_logout_redirect_uri`, enkel de OIDC-endpoints van `auth.localhost`, plus `iss` op de callback `app.localhost/` (`docker-compose.yml`). |
| 8 | AI- en menselijke review (geen scanner) | WAF: ModSecurity audit log | Echt probleem: het audit log bewaarde standaard de headers en body van elk verzoek (delen B, C, F, H), dus ook `Authorization: Bearer …`, en de pipeline publiceerde dat log als artefact (T30). | **Opgelost**: `MODSECURITY_SEC_AUDIT_LOG_PARTS: "H"` (enkel regel-id's) en een pipelinestap die faalt en maskeert als er een token of wachtwoord in een log of rapport staat. |
| 9 | Review: hardening van de WAF-container | `bunkerweb` in `docker-compose.yml` | BunkerWeb AIO start supervisord, redis, nginx en python als uid 101 (`docs/bewijs/bunkerweb-user.txt`), maar behoudt de standaard Docker-capabilities. | **Opgelost**: `no-new-privileges`, `cap_drop: ALL` (de volledige stack en alle e2e-tests draaien zo), en limieten op geheugen en processen. |
| 10 | Trivy image, derde partijen (rapport, run 11) | `postgres:18.7-alpine` (`gosu`), `bunkerweb-all-in-one` (o.a. crowdsec-plugins), `keycloak` | Eén CRITICAL (`CVE-2025-68121`, Go `crypto/tls`) in `gosu`: dat programma wisselt enkel van gebruiker bij de start en doet geen TLS. De HIGH-meldingen (postgres 25, bunkerweb 43, keycloak 1) zitten in Go-binaries en bibliotheken van de leverancier. | **Aanvaard en opgevolgd**: niet in onze controle; Dependabot stelt nieuwe digests voor (na 7 dagen cooldown). Openfga en alpine: geen HIGH/CRITICAL. Herbekijken uiterlijk **2027-03-31**, of zodra de leverancier een fix uitbrengt. |

| 11 | Trivy config `DS-0002` en Semgrep `missing-user-entrypoint` | `waf/certgen/Dockerfile` | De eenmalige certificaatgenerator start als root om de serversleutel aan uid 101 (BunkerWeb) te geven. Hij draait read-only, zonder netwerk, zonder capabilities buiten CHOWN, DAC_OVERRIDE en FOWNER, en stopt meteen. | **Aanvaard tot 2027-06-30**: `security/trivyignore.yaml` (enkel dit pad) en een `nosemgrep` met reden. Volgende stap: de sleutel met de juiste eigenaar aanmaken in een init-stap van BunkerWeb. |
| 12 | Review: geheimen als omgevingsvariabelen | `docker-compose.yml` | Wie `docker inspect` mag uitvoeren, ziet de geheimen. Dat vraagt lidmaatschap van de docker-groep, en dat is al root-equivalent op de host. | **Aanvaard**: Docker secrets (bestanden) zijn de volgende stap; Keycloak en OpenFGA lezen niet alles uit bestanden. De CI-log maskeert de waarden. |
| 13 | Review: Semgrep-regels niet gepind | `pipeline.yml` (`--config p/...`) | De Semgrep-image is op digest gepind, maar de regelsets komen live uit het register. Een gewijzigde regel kan de pipeline doen falen of iets missen. | **Aanvaard**: wekelijkse run toont wijzigingen snel; volgende stap: regels vendoren in de repo. |
| 14 | Review: de uitrol bouwt opnieuw | deploy-job | De deploy-job bouwt de eigen images opnieuw op de runner in plaats van de gescande images te hergebruiken. | **Aanvaard** (er is geen registry): de build is reproduceerbaar uit gepinde basisimages en lock files. Volgende stap: images naar een registry pushen en op digest uitrollen. |

Actieve ignores: enkel rij 11 in `security/trivyignore.yaml`. `security/osv-scanner.toml` heeft er geen.
