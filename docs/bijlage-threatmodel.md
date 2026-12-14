# Bijlage: threat model (gegenereerd uit het Archi-model)

Bron: `Architecture/threatmodel/model_data.py`, ook gebruikt om het Archi-model te bouwen. De figuren staan in `docs/img/`.

## Flows (met de 7 standaard-properties)

| Flow | Van → naar | Protocol | Poort | Authenticatie | Kanaal | Versleuteling op datalaag | Data |
|---|---|---|---|---|---|---|---|
| 1 | Gebruikerstoestel (browser) → SPA Unbreakable (in browser) | UI (lokaal) | n.v.t. | n.v.t. | local | None | Plaintext bericht, OTP-sleutellijn en HMAC-sleutel ingetypt door de gebruiker |
| 2 | SPA Unbreakable (in browser) → BunkerWeb WAF (OWASP CRS v4) | HTTPS (TLS 1.2/1.3) | 443 | Bearer access token (JWT) | Internet | OTP mod 37 + HMAC | API-verzoeken: ciphertext, lijnnummer, MAC, ontvanger; statische SPA |
| 3 | Gebruikerstoestel (browser) → BunkerWeb WAF (OWASP CRS v4) | HTTPS (TLS 1.2/1.3) - OIDC | 443 | Wachtwoord (+TOTP); PKCE S256 | Internet | None | Loginformulier, authorization code, tokens (code flow + PKCE) |
| 4 | BunkerWeb WAF (OWASP CRS v4) → SPA webserver (nginx, unprivileged) | HTTP | 8080 | None (publieke bestanden) | Docker frontend (intern) | None | Statische SPA-bestanden |
| 5 | BunkerWeb WAF (OWASP CRS v4) → Unbreakable API (PEP) | HTTP | 8080 | Bearer token (doorgegeven) | Docker frontend (intern) | OTP mod 37 + HMAC | API-verzoeken (ciphertext, metadata) |
| 6 | BunkerWeb WAF (OWASP CRS v4) → Keycloak (Identity provider) | HTTP (X-Forwarded-*) | 8080 | Wachtwoord, sessie-cookie | Docker frontend (intern) | None | OIDC login, token endpoint |
| 7 | Unbreakable API (PEP) → Keycloak (Identity provider) | HTTP | 8080 | None (publieke JWKS) | Docker frontend (intern) | None | OIDC discovery + JWKS (publieke sleutels) |
| 8 | Unbreakable API (PEP) → OpenFGA (PDP) | HTTP (OpenFGA API) | 8080 | Preshared key (API) | Docker backend (intern) | None | Check / ListObjects (user, relatie, bericht-id); Write tuples sender/recipient |
| 9 | Unbreakable API (PEP) → PostgreSQL: databank unbreakable | PostgreSQL | 5432 | SCRAM (rol unbreakable_app) | Docker backend (intern) | OTP mod 37 + HMAC | users, messages (ciphertext, MAC, metadata) |
| 10 | Keycloak (Identity provider) → PostgreSQL: databank keycloak | PostgreSQL (JDBC) | 5432 | SCRAM (rol keycloak) | Docker backend (intern) | None | Gebruikers, wachtwoord-hashes, sessies |
| 11 | OpenFGA (PDP) → PostgreSQL: databank openfga | PostgreSQL | 5432 | SCRAM (rol openfga) | Docker backend (intern) | None | Model en tuples |
| 12 | fga-init (bootstrap, eenmalig) → OpenFGA (PDP) | HTTP (OpenFGA API) | 8080 | Preshared key (init) | Docker backend (intern) | None | Store + autorisatiemodel |
| 13 | Codeboek (papier, out-of-band) → Gebruikerstoestel (browser) | Fysieke overhandiging | n.v.t. | Persoonlijke identificatie | Out-of-band | None | OTP-sleutellijnen + HMAC-sleutel |
| 14 | Developer werkstation → GitHub repository (publiek) | SSH (git) | 22 | SSH-sleutel + GitHub 2FA | Internet | None | Broncode, workflow |
| 15 | GitHub repository (publiek) → GitHub Actions pipeline (hosted runners) | Push-event (GitHub) | n.v.t. | GITHUB_TOKEN (read) | GitHub intern | None | Broncode |
| 16 | GitHub Actions pipeline (hosted runners) → Scanners (Gitleaks, OSV, Semgrep, CodeQL, Trivy) | docker run | n.v.t. | None | local | None | Broncode, lock files, images |
| 17 | GitHub Actions pipeline (hosted runners) → Container registries (Docker Hub, quay, ghcr, mcr) | HTTPS | 443 | Anoniem (pull) | Internet | None | Actions/images gepind op SHA/digest |
| 18 | GitHub self-hosted runner → GitHub Actions pipeline (hosted runners) | HTTPS (uitgaand) | 443 | Runner-token | Internet | None | Deploy-job (enkel push op main) |
| 19 | GitHub self-hosted runner → Docker host (Europese cloud-VM) | Docker API (unix socket) | n.v.t. | docker-groep (= root) | local | None | docker compose up (images, config) |
| 20 | Developer werkstation → SSH server (beheer) | SSH | 22 | SSH-sleutel, geen root | Internet | None | Beheer van de host |
| 21 | Developer werkstation → AI agent (Claude Code + OWASP playbook) | HTTPS | 443 | OAuth / API key | Internet | None | Broncode voor review (geen geheimen, geen persoonsgegevens) |

## Dreigingen (STRIDE) en maatregelen

| Dreiging | STRIDE | Element | Maatregel(en) | Aangepakt in opdracht | Status |
|---|---|---|---|---|---|
| T01 [S] Aanvaller logt in met gestolen of geraden wachtwoord | Spoofing | Keycloak (Identity provider) | M01 Brute-force bescherming, wachtwoordbeleid (12+), optionele TOTP (Keycloak) | 4 | Geïmplementeerd |
| T02 [I] Beheerder of aanvaller met DB-toegang leest berichten | Information disclosure | PostgreSQL: databank unbreakable | M02 Client-side OTP-versleuteling mod 37: server ziet enkel ciphertext | 3 | Geïmplementeerd |
| T03 [T] Beheerder wijzigt ciphertext of afzender in de databank | Tampering | PostgreSQL: databank unbreakable | M03 HMAC-SHA256 over ciphertext + lijn + afzender + ontvanger (verify) | 3 | Geïmplementeerd (id en tijdstip zitten niet in de MAC: duplicaat of ander tijdstip = restrisico) |
| T04 [E] Gebruiker leest andermans bericht door een ander id te vragen (IDOR) | Elevation of privilege | Unbreakable API (PEP) | M04 Centrale autorisatie: PDP-beslissing (Check/ListObjects) bij elk verzoek | 4 | Geïmplementeerd |
| T05 [S] API gelooft de naam in header X-User | Spoofing | Unbreakable API (PEP) | M05 Access token valideren: RS256-handtekening, iss, aud, exp, azp, typ | 4 | Geïmplementeerd |
| T06 [D] Overspoelen van login en API (DoS, brute force) | Denial of service | BunkerWeb WAF (OWASP CRS v4) | M06 Rate limiting op WAF en API<br>M16 WAF als defense in depth: CRS v4 PL1 naast autorisatie en validatie in de app | 2 | Geïmplementeerd<br>Geïmplementeerd |
| T07 [T] Injectie (SQLi, XSS) via invoer | Tampering | Unbreakable API (PEP) | M07 Secure coding: parameters, allow-lists, textContent, strikte CSP<br>M16 WAF als defense in depth: CRS v4 PL1 naast autorisatie en validatie in de app | 2 | Geïmplementeerd<br>Geïmplementeerd |
| T08 [I] Afluisteren of wijzigen van verkeer over internet | Information disclosure | Internet | M08 TLS 1.2/1.3 aan de WAF, HSTS, HTTP naar HTTPS | 2 | Geïmplementeerd (lokale CA i.p.v. Let's Encrypt) |
| T09 [E] Kwetsbare of gekaapte bibliotheek/image (supply chain) | Elevation of privilege | Container registries (Docker Hub, quay, ghcr, mcr) | M09 SCA, lock files, digests gepind, Dependabot, image scan | 2 | Geïmplementeerd |
| T10 [I] Geheimen (wachtwoorden, keys) in de repository | Information disclosure | GitHub repository (publiek) | M10 Secret scanning (Gitleaks) + geheimen enkel in .env/GitHub Secrets | 2 | Geïmplementeerd |
| T11 [E] Misbruik van SSH-toegang (gestolen sleutel, wachtwoord-login) | Elevation of privilege | SSH server (beheer) | M11 SSH enkel met sleutel, geen root, via jump host | 2 | Ontwerp (niet lokaal) |
| T12 [R] Gebruiker ontkent een bericht verstuurd of verwijderd te hebben | Repudiation | Unbreakable API (PEP) | M12 Audit logging met identiteit uit het token | 4 | Geïmplementeerd (restrisico: HMAC = gedeelde sleutel, geen onweerlegbaarheid) |
| T13 [I] Buitenlandse overheid vordert data bij de cloud provider (CLOUD Act) | Information disclosure | Docker host (Europese cloud-VM) | M02 Client-side OTP-versleuteling mod 37: server ziet enkel ciphertext<br>M13 Europese cloud provider + end-to-end versleuteling | 1 | Geïmplementeerd<br>Ontwerp |
| T14 [E] Gekaapte GitHub Action steelt geheimen of wijzigt de build | Elevation of privilege | GitHub Actions pipeline (hosted runners) | M14 Actions gepind op commit-SHA, GITHUB_TOKEN read-only | 2 | Geïmplementeerd |
| T15 [E] Pull request van een fork voert code uit op de self-hosted runner | Elevation of privilege | GitHub self-hosted runner | M15 Fork-PR's goedkeuren, environment production + branch protection (tools/harden-github.sh), geen pull_request_target | 2 | Deels (repo-instellingen zet de eigenaar) |
| T16 [T] Aanval in een andere vorm omzeilt de WAF | Tampering | BunkerWeb WAF (OWASP CRS v4) | M07 Secure coding: parameters, allow-lists, textContent, strikte CSP<br>M16 WAF als defense in depth: CRS v4 PL1 naast autorisatie en validatie in de app | 2 | Geïmplementeerd<br>Geïmplementeerd |
| T17 [D] False positives van de WAF blokkeren legitiem verkeer | Denial of service | BunkerWeb WAF (OWASP CRS v4) | M17 CRS-uitzondering per regel (niet de WAF uitzetten) + logs opvolgen | 2 | Proces |
| T18 [I] AI agent lekt broncode naar derde partij of volgt prompt injection | Information disclosure | AI agent (Claude Code + OWASP playbook) | M18 AI agent: enkel lezen, geen geheimen/persoonsgegevens, menselijke review | 2 | Proces |
| T19 [I] Verkeer achter de WAF is onversleuteld (TLS eindigt aan de WAF), ook het ophalen van de JWKS | Information disclosure | Docker-netwerk frontend (intern) | M19 Interne Docker-netwerken (internal), enkel WAF publiceert poorten; mTLS later | 2 | Geïmplementeerd (mTLS = restrisico) |
| T20 [I] Hergebruik van een codeboeklijn (two-time pad) lekt plaintext | Information disclosure | Codeboek (papier, out-of-band) | M20 Lijn maar 1x per gesprek: insert-only register in de DB (409, ook na wissen) + waarschuwing in de browser + even/oneven | 3 | Geïmplementeerd |
| T21 [I] Codeboek onderschept of gestolen | Information disclosure | Codeboek (papier, out-of-band) | M21 Codeboek fysiek uitwisselen, lijn vernietigen na gebruik | 3 | Proces |
| T22 [I] Beheerder ziet metadata: wie, met wie, wanneer, lijnnummer | Information disclosure | PostgreSQL: databank unbreakable, PostgreSQL: databank openfga | M22 Padding tot sleutellengte; metadata = aanvaard restrisico | 3 | Deels |
| T23 [T] Gecompromitteerde server levert kwaadaardige JavaScript die sleutels lekt | Tampering | SPA webserver (nginx, unprivileged) | M23 Strikte CSP, gescande en gepinde build; restrisico: server levert de JS | 3 | Deels |
| T24 [I] XSS steelt tokens of sleutels uit de browser | Information disclosure | SPA Unbreakable (in browser) | M07 Secure coding: parameters, allow-lists, textContent, strikte CSP<br>M24 Tokens enkel in geheugen, sleutels nooit bewaard, non-extractable CryptoKey | 3 | Geïmplementeerd<br>Geïmplementeerd |
| T25 [S] Gestolen of hergebruikt access token | Spoofing | Unbreakable API (PEP) | M05 Access token valideren: RS256-handtekening, iss, aud, exp, azp, typ<br>M25 Korte tokenlevensduur (5 min), refresh token rotatie | 4 | Geïmplementeerd<br>Geïmplementeerd |
| T26 [S] Onderschepte authorization code | Spoofing | Keycloak (Identity provider) | M26 PKCE S256, exacte redirect URI, geen implicit/password grant | 4 | Geïmplementeerd |
| T27 [E] PDP onbereikbaar of tuples niet geschreven (inconsistente beslissing) | Elevation of privilege | OpenFGA (PDP) | M27 Fail-closed: geen tuple = geen toegang; compensatie bij schrijffout | 4 | Geïmplementeerd |
| T28 [E] Gelekte OpenFGA-key: valse tuples of model wijzigen | Elevation of privilege | OpenFGA (PDP) | M28 Aparte preshared keys, enkel intern bereikbaar; model enkel via fga-init | 4 | Deels (OSS-keys niet beperkbaar per actie) |
| T29 [E] Keycloak admin console misbruikt | Elevation of privilege | Keycloak (Identity provider) | M29 Admin console en master realm niet via de WAF bereikbaar | 4 | Geïmplementeerd |
| T30 [I] Tokens en wachtwoorden belanden in WAF- en CI-logs (audit log, publieke artefacten) | Information disclosure | BunkerWeb WAF (OWASP CRS v4), GitHub Actions pipeline (hosted runners) | M30 Audit log enkel regel-id's (deel H); pipeline faalt en maskeert bij tokens in logs | 2 | Geïmplementeerd |
| T31 [L] Laterale beweging: een overgenomen container (bv. de API) bereikt OpenFGA of de databanken van andere diensten | Lateral movement | Unbreakable API (PEP), Docker-netwerk backend (intern) | M19 Interne Docker-netwerken (internal), enkel WAF publiceert poorten; mTLS later<br>M31 Eigen DB-rol per dienst met minimale rechten; aparte OpenFGA-keys; containers zonder capabilities, read-only | 2 | Geïmplementeerd (mTLS = restrisico)<br>Geïmplementeerd |
