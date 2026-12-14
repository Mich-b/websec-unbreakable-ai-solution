"""Single source of truth for the Unbreakable threat model (Archi, course viewpoint "Threat (& control)").

Viewpoint conventions (theory "Opdracht 1 - modelvereisten"):
  * Active structure: Node (server/device), Application component (application), Communication network (zone).
  * Threats: Business event. Controls and requirements: Requirement.
  * Triggering relationship = network interaction, with properties Flow, Authentication, Communication channel,
    Destination port, Protocol, Encryption at data layer, Data.
  * Directed association control -> threat and element -> threat. Realization element -> control.
  * Specialization detailed requirement -> high-level requirement.
build_threatmodel.py turns this into (a) MCP batch files and (b) a jArchi script.
"""

W, H = 175, 55  # default figure size

# --------------------------------------------------------------------------------------------- elements
# key: (type, name, x, y, documentation, properties)
ELEMENTS = {
    # Client side
    "user":     ("Node", "Gebruikerstoestel (browser)", 155, 80, "Toestel van de gebruiker (journalist). Enige plaats waar plaintext en sleutels bestaan.",
                 {"Owner": "Gebruiker", "Technology": "Moderne browser (Web Crypto)", "Platform": "Client"}),
    "spa":      ("ApplicationComponent", "SPA Unbreakable (in browser)", 30, 200, "Vanilla JS. Versleutelt (OTP mod 37) en berekent/controleert HMAC client-side. OIDC public client met PKCE.",
                 {"Owner": "Team Unbreakable", "Technology": "HTML/JS, Web Crypto", "Platform": "Browser",
                  "Data store": "tokens (geheugen); PKCE verifier, state, nonce (sessionStorage, tijdens login); gebruikte lijnnummers (localStorage)",
                  "Versleuteld": "n.v.t.: plaintext en sleutels enkel in geheugen"}),
    "codebook": ("Node", "Codeboek (papier, out-of-band)", 155, 330, "50 lijnen x 40 tekens (A-Z, 0-9, _) + aparte HMAC-sleutel, gemaakt met een CSPRNG (tools/codebook.py). Nooit via de app.",
                 {"Owner": "Gebruikers (per gesprekspaar)", "Technology": "Papier / offline", "Platform": "Fysiek",
                  "Data store": "OTP-sleutellijnen en HMAC-sleutel", "Versleuteld": "Nee (fysiek bewaren, lijn vernietigen na gebruik)"}),
    "dev":      ("Node", "Developer werkstation", 50, 540, "Werkstation van de ontwikkelaar (git, SSH-sleutel).",
                 {"Owner": "Team Unbreakable", "Technology": "Laptop", "Platform": "Developer"}),
    "ai":       ("ApplicationComponent", "AI agent (Claude Code + OWASP playbook)", 50, 660, "Code review met de OWASP Secure Agent Playbook (code-review-security). Derde partij (Anthropic, VS).",
                 {"Owner": "Anthropic (derde partij)", "Technology": "LLM agent", "Platform": "SaaS (VS)"}),
    "internet": ("CommunicationNetwork", "Internet", 320, 300, "Onvertrouwd netwerk.", {}),
    "oob":      ("CommunicationNetwork", "Out-of-band kanaal (persoonlijke overhandiging)", 300, 400, "Codeboek wordt fysiek uitgewisseld, nooit via de app of het internet.", {}),
    # Docker host
    "host":     ("Node", "Docker host (Europese cloud-VM)", 1300, 520, "Linux VM bij een Europese cloud provider (zie soevereiniteit). Draait alle containers met Docker Compose.",
                 {"Owner": "Team Unbreakable", "Technology": "Linux + Docker Engine/Compose", "Platform": "EU cloud (bv. Hetzner/OVHcloud/Scaleway)"}),
    "edgenet":  ("CommunicationNetwork", "Docker-netwerk edge (enkel 443/80 gepubliceerd)", 560, 100, "Enige netwerk met gepubliceerde poorten.", {}),
    "fenet":    ("CommunicationNetwork", "Docker-netwerk frontend (intern)", 800, 455, "internal: true - geen internettoegang; WAF <-> SPA/API/Keycloak.", {}),
    "benet":    ("CommunicationNetwork", "Docker-netwerk backend (intern)", 1050, 455, "internal: true - API/Keycloak/OpenFGA <-> PostgreSQL.", {}),
    "waf":      ("ApplicationComponent", "BunkerWeb WAF (OWASP CRS v4)", 560, 200, "Reverse proxy + WAF: TLS-terminatie, ModSecurity/CRS PL1, rate limiting, security headers. Enige ingang.",
                 {"Owner": "Team Unbreakable", "Technology": "BunkerWeb 1.6 (NGINX + ModSecurity)", "Platform": "Container"}),
    "spaweb":   ("ApplicationComponent", "SPA webserver (nginx, unprivileged)", 800, 100, "Serveert de statische SPA met strikte CSP.",
                 {"Owner": "Team Unbreakable", "Technology": "nginx-unprivileged", "Platform": "Container (read-only)"}),
    "api":      ("ApplicationComponent", "Unbreakable API (PEP)", 800, 240, "ASP.NET Core 10. Valideert het access token, vraagt elke beslissing aan de PDP, bewaart enkel ciphertext.",
                 {"Owner": "Team Unbreakable", "Technology": ".NET 10 minimal API", "Platform": "Container (read-only, non-root)"}),
    "kc":       ("ApplicationComponent", "Keycloak (Identity provider)", 800, 380, "OIDC provider: registratie, login, brute-force bescherming, optionele TOTP, tokens.",
                 {"Owner": "Team Unbreakable", "Technology": "Keycloak 26", "Platform": "Container"}),
    "fga":      ("ApplicationComponent", "OpenFGA (PDP)", 1050, 320, "Policy Decision Point (ReBAC). Model: sender/recipient -> can_read/can_delete/can_view_sent.",
                 {"Owner": "Team Unbreakable", "Technology": "OpenFGA 1.23", "Platform": "Container"}),
    "fgainit":  ("ApplicationComponent", "fga-init (bootstrap, eenmalig)", 1050, 100, "Maakt store + autorisatiemodel aan; enige component die het model schrijft.",
                 {"Owner": "Team Unbreakable", "Technology": ".NET (zelfde image als API)", "Platform": "Container (one-shot)"}),
    "dbapp":    ("ApplicationComponent", "PostgreSQL: databank unbreakable", 1300, 240, "Data store van de app.",
                 {"Owner": "Team Unbreakable", "Technology": "PostgreSQL 18", "Platform": "Container + volume",
                  "Data store": "users(sub, username); messages(ciphertext, mac, line_number, sender_sub, recipient_sub, created_at)",
                  "Versleuteld": "Berichtinhoud: ja (OTP, client-side; server heeft geen sleutel). Metadata: nee. Volume: host-encryptie aanbevolen."}),
    "dbkc":     ("ApplicationComponent", "PostgreSQL: databank keycloak", 1300, 380, "Data store van Keycloak.",
                 {"Owner": "Team Unbreakable", "Technology": "PostgreSQL 18", "Platform": "Container + volume",
                  "Data store": "Gebruikers, wachtwoord-hashes (PBKDF2/Argon2), OTP-secrets, sessies, events",
                  "Versleuteld": "Wachtwoorden gehasht; rest niet versleuteld"}),
    "dbfga":    ("ApplicationComponent", "PostgreSQL: databank openfga", 1300, 100, "Data store van OpenFGA.",
                 {"Owner": "Team Unbreakable", "Technology": "PostgreSQL 18", "Platform": "Container + volume",
                  "Data store": "Autorisatiemodel + tuples (user:sub sender/recipient message:id) = metadata wie-met-wie",
                  "Versleuteld": "Nee"}),
    "sshd":     ("ApplicationComponent", "SSH server (beheer)", 560, 380, "Beheertoegang voor developers.",
                 {"Owner": "Team Unbreakable", "Technology": "OpenSSH", "Platform": "Docker host"}),
    "runner":   ("ApplicationComponent", "GitHub self-hosted runner", 560, 520, "Voert enkel de deploy-job uit (push op main, environment production).",
                 {"Owner": "Team Unbreakable", "Technology": "GitHub Actions runner", "Platform": "Docker host"}),
    # SaaS / third parties
    "repo":     ("ApplicationComponent", "GitHub repository (publiek)", 560, 690, "Broncode, workflow, Dependabot.",
                 {"Owner": "GitHub (derde partij, VS)", "Technology": "Git", "Platform": "SaaS"}),
    "actions":  ("ApplicationComponent", "GitHub Actions pipeline (hosted runners)", 800, 690, "Secret scanning, SCA, SAST, tests, integratie, deploy-trigger.",
                 {"Owner": "GitHub (derde partij, VS)", "Technology": "GitHub Actions", "Platform": "SaaS"}),
    "scanners": ("ApplicationComponent", "Scanners (Gitleaks, OSV, Semgrep, CodeQL, Trivy)", 1050, 765, "Draaien als gepinde container images in de pipeline.",
                 {"Owner": "Open source", "Technology": "SAST/SCA/secrets/image scan", "Platform": "Pipeline"}),
    "registries": ("ApplicationComponent", "Container registries (Docker Hub, quay, ghcr, mcr)", 1300, 690, "Bron van base images en tool images (gepind op digest).",
                 {"Owner": "Derde partijen", "Technology": "OCI registries", "Platform": "SaaS"}),
}

# Wider columns, so that flow labels fit between the boxes (x of the server-side columns).
_X = {560: 650, 800: 1000, 1050: 1350, 1300: 1700, 300: 360, 320: 360}
ELEMENTS = {k: (v[0], v[1], _X.get(v[2], v[2]), *v[3:]) for k, v in ELEMENTS.items()}

GROUPS = [  # (key, name, x, y, w, h, fill)
    ("g_client", "Client - onvertrouwd (browser van de gebruiker)", 20, 60, 270, 440, "#eef3ff"),
    ("g_dev", "Ontwikkeling", 20, 510, 270, 230, "#f4f4f4"),
    ("g_host", "Trust boundary: Docker host (Europese cloud-VM)", 620, 60, 1290, 560, "#fff8e6"),
    ("g_saas", "Derde partijen (SaaS)", 620, 660, 1290, 175, "#f4f4f4"),
]

# --------------------------------------------------------------------------------------------- flows
# key: (source, target, Flow, Protocol, Destination port, Authentication, Communication channel, Encryption at data layer, Data)
FLOWS = {
    "f01": ("user", "spa", "1", "UI (lokaal)", "n.v.t.", "n.v.t.", "local", "None",
            "Plaintext bericht, OTP-sleutellijn en HMAC-sleutel ingetypt door de gebruiker"),
    "f02": ("spa", "waf", "2", "HTTPS (TLS 1.2/1.3)", "443", "Bearer access token (JWT)", "Internet",
            "OTP mod 37 + HMAC", "API-verzoeken: ciphertext, lijnnummer, MAC, ontvanger; statische SPA"),
    # the browser itself navigates to the Keycloak login page (redirect); the SPA code then redeems the code (PKCE)
    "f03": ("user", "waf", "3", "HTTPS (TLS 1.2/1.3) - OIDC", "443", "Wachtwoord (+TOTP); PKCE S256", "Internet",
            "None", "Loginformulier, authorization code, tokens (code flow + PKCE)"),
    "f04": ("waf", "spaweb", "4", "HTTP", "8080", "None (publieke bestanden)", "Docker frontend (intern)", "None", "Statische SPA-bestanden"),
    "f05": ("waf", "api", "5", "HTTP", "8080", "Bearer token (doorgegeven)", "Docker frontend (intern)",
            "OTP mod 37 + HMAC", "API-verzoeken (ciphertext, metadata)"),
    "f06": ("waf", "kc", "6", "HTTP (X-Forwarded-*)", "8080", "Wachtwoord, sessie-cookie", "Docker frontend (intern)", "None", "OIDC login, token endpoint"),
    "f07": ("api", "kc", "7", "HTTP", "8080", "None (publieke JWKS)", "Docker frontend (intern)", "None", "OIDC discovery + JWKS (publieke sleutels)"),
    "f08": ("api", "fga", "8", "HTTP (OpenFGA API)", "8080", "Preshared key (API)", "Docker backend (intern)", "None",
            "Check / ListObjects (user, relatie, bericht-id); Write tuples sender/recipient"),
    "f09": ("api", "dbapp", "9", "PostgreSQL", "5432", "SCRAM (rol unbreakable_app)", "Docker backend (intern)",
            "OTP mod 37 + HMAC", "users, messages (ciphertext, MAC, metadata)"),
    "f10": ("kc", "dbkc", "10", "PostgreSQL (JDBC)", "5432", "SCRAM (rol keycloak)", "Docker backend (intern)", "None",
            "Gebruikers, wachtwoord-hashes, sessies"),
    "f11": ("fga", "dbfga", "11", "PostgreSQL", "5432", "SCRAM (rol openfga)", "Docker backend (intern)", "None", "Model en tuples"),
    "f12": ("fgainit", "fga", "12", "HTTP (OpenFGA API)", "8080", "Preshared key (init)", "Docker backend (intern)", "None", "Store + autorisatiemodel"),
    "f13": ("codebook", "user", "13", "Fysieke overhandiging", "n.v.t.", "Persoonlijke identificatie", "Out-of-band", "None",
            "OTP-sleutellijnen + HMAC-sleutel"),
    "f14": ("dev", "repo", "14", "SSH (git)", "22", "SSH-sleutel + GitHub 2FA", "Internet", "None", "Broncode, workflow"),
    "f15": ("repo", "actions", "15", "Push-event (GitHub)", "n.v.t.", "GITHUB_TOKEN (read)", "GitHub intern", "None", "Broncode"),
    "f16": ("actions", "scanners", "16", "docker run", "n.v.t.", "None", "local", "None", "Broncode, lock files, images"),
    "f17": ("actions", "registries", "17", "HTTPS", "443", "Anoniem (pull)", "Internet", "None", "Actions/images gepind op SHA/digest"),
    "f18": ("runner", "actions", "18", "HTTPS (uitgaand)", "443", "Runner-token", "Internet", "None", "Deploy-job (enkel push op main)"),
    "f19": ("runner", "host", "19", "Docker API (unix socket)", "n.v.t.", "docker-groep (= root)", "local", "None",
            "docker compose up (images, config)"),
    "f20": ("dev", "sshd", "20", "SSH", "22", "SSH-sleutel, geen root", "Internet", "None", "Beheer van de host"),
    "f21": ("dev", "ai", "21", "HTTPS", "443", "OAuth / API key", "Internet", "None", "Broncode voor review (geen geheimen, geen persoonsgegevens)"),
}

# --------------------------------------------------------------------------------------------- threats
# key: (name, STRIDE, assignment that addresses it, [elements], introduced in assignment)
THREATS = {
    "t01": ("T01 [S] Aanvaller logt in met gestolen of geraden wachtwoord", "Spoofing", "4", ["kc"], 1),
    "t02": ("T02 [I] Beheerder of aanvaller met DB-toegang leest berichten", "Information disclosure", "3", ["dbapp"], 1),
    "t03": ("T03 [T] Beheerder wijzigt ciphertext of afzender in de databank", "Tampering", "3", ["dbapp"], 1),
    "t04": ("T04 [E] Gebruiker leest andermans bericht door een ander id te vragen (IDOR)", "Elevation of privilege", "4", ["api"], 1),
    "t05": ("T05 [S] API gelooft de naam in header X-User", "Spoofing", "4", ["api"], 1),
    "t06": ("T06 [D] Overspoelen van login en API (DoS, brute force)", "Denial of service", "2", ["waf"], 1),
    "t07": ("T07 [T] Injectie (SQLi, XSS) via invoer", "Tampering", "2", ["api"], 1),
    "t08": ("T08 [I] Afluisteren of wijzigen van verkeer over internet", "Information disclosure", "2", ["internet"], 1),
    "t09": ("T09 [E] Kwetsbare of gekaapte bibliotheek/image (supply chain)", "Elevation of privilege", "2", ["registries"], 1),
    "t10": ("T10 [I] Geheimen (wachtwoorden, keys) in de repository", "Information disclosure", "2", ["repo"], 1),
    "t11": ("T11 [E] Misbruik van SSH-toegang (gestolen sleutel, wachtwoord-login)", "Elevation of privilege", "2", ["sshd"], 1),
    "t12": ("T12 [R] Gebruiker ontkent een bericht verstuurd of verwijderd te hebben", "Repudiation", "4", ["api"], 1),
    "t13": ("T13 [I] Buitenlandse overheid vordert data bij de cloud provider (CLOUD Act)", "Information disclosure", "1", ["host"], 1),
    "t14": ("T14 [E] Gekaapte GitHub Action steelt geheimen of wijzigt de build", "Elevation of privilege", "2", ["actions"], 2),
    "t15": ("T15 [E] Pull request van een fork voert code uit op de self-hosted runner", "Elevation of privilege", "2", ["runner"], 2),
    "t16": ("T16 [T] Aanval in een andere vorm omzeilt de WAF", "Tampering", "2", ["waf"], 2),
    "t17": ("T17 [D] False positives van de WAF blokkeren legitiem verkeer", "Denial of service", "2", ["waf"], 2),
    "t18": ("T18 [I] AI agent lekt broncode naar derde partij of volgt prompt injection", "Information disclosure", "2", ["ai"], 2),
    "t29": ("T19 [I] Verkeer achter de WAF is onversleuteld (TLS eindigt aan de WAF), ook het ophalen van de JWKS", "Information disclosure", "2", ["fenet"], 2),
    "t19": ("T20 [I] Hergebruik van een codeboeklijn (two-time pad) lekt plaintext", "Information disclosure", "3", ["codebook"], 3),
    "t20": ("T21 [I] Codeboek onderschept of gestolen", "Information disclosure", "3", ["codebook"], 3),
    "t21": ("T22 [I] Beheerder ziet metadata: wie, met wie, wanneer, lijnnummer", "Information disclosure", "3", ["dbapp", "dbfga"], 3),
    "t22": ("T23 [T] Gecompromitteerde server levert kwaadaardige JavaScript die sleutels lekt", "Tampering", "3", ["spaweb"], 3),
    "t23": ("T24 [I] XSS steelt tokens of sleutels uit de browser", "Information disclosure", "3", ["spa"], 3),
    "t24": ("T25 [S] Gestolen of hergebruikt access token", "Spoofing", "4", ["api"], 4),
    "t25": ("T26 [S] Onderschepte authorization code", "Spoofing", "4", ["kc"], 4),
    "t26": ("T27 [E] PDP onbereikbaar of tuples niet geschreven (inconsistente beslissing)", "Elevation of privilege", "4", ["fga"], 4),
    "t27": ("T28 [E] Gelekte OpenFGA-key: valse tuples of model wijzigen", "Elevation of privilege", "4", ["fga"], 4),
    "t28": ("T29 [E] Keycloak admin console misbruikt", "Elevation of privilege", "4", ["kc"], 4),
    "t31": ("T31 [L] Laterale beweging: een overgenomen container (bv. de API) bereikt OpenFGA of de databanken van andere diensten", "Lateral movement", "2", ["api", "benet"], 1),
    "t30": ("T30 [I] Tokens en wachtwoorden belanden in WAF- en CI-logs (audit log, publieke artefacten)", "Information disclosure", "2", ["waf", "actions"], 2),
}

# --------------------------------------------------------------------------------------------- controls
# key: (name, assignment, [threats mitigated], [realizing elements], status)
CONTROLS = {
    "m01": ("M01 Brute-force bescherming, wachtwoordbeleid (12+), optionele TOTP (Keycloak)", "4", ["t01"], ["kc"], "Geïmplementeerd"),
    "m02": ("M02 Client-side OTP-versleuteling mod 37: server ziet enkel ciphertext", "3", ["t02", "t13"], ["spa"], "Geïmplementeerd"),
    "m03": ("M03 HMAC-SHA256 over ciphertext + lijn + afzender + ontvanger (verify)", "3", ["t03"], ["spa"], "Geïmplementeerd (id en tijdstip zitten niet in de MAC: duplicaat of ander tijdstip = restrisico)"),
    "m04": ("M04 Centrale autorisatie: PDP-beslissing (Check/ListObjects) bij elk verzoek", "4", ["t04"], ["fga", "api"], "Geïmplementeerd"),
    "m05": ("M05 Access token valideren: RS256-handtekening, iss, aud, exp, azp, typ", "4", ["t05", "t24"], ["api"], "Geïmplementeerd"),
    "m06": ("M06 Rate limiting op WAF en API", "2", ["t06"], ["waf", "api"], "Geïmplementeerd"),
    "m07": ("M07 Secure coding: parameters, allow-lists, textContent, strikte CSP", "2", ["t07", "t23", "t16"], ["api", "spa", "spaweb"], "Geïmplementeerd"),
    "m08": ("M08 TLS 1.2/1.3 aan de WAF, HSTS, HTTP naar HTTPS", "2", ["t08"], ["waf"], "Geïmplementeerd (lokale CA i.p.v. Let's Encrypt)"),
    "m09": ("M09 SCA, lock files, digests gepind, Dependabot, image scan", "2", ["t09"], ["actions", "scanners"], "Geïmplementeerd"),
    "m10": ("M10 Secret scanning (Gitleaks) + geheimen enkel in .env/GitHub Secrets", "2", ["t10"], ["scanners"], "Geïmplementeerd"),
    "m11": ("M11 SSH enkel met sleutel, geen root, via jump host", "2", ["t11"], ["sshd"], "Ontwerp (niet lokaal)"),
    "m12": ("M12 Audit logging met identiteit uit het token", "4", ["t12"], ["api", "kc"], "Geïmplementeerd (restrisico: HMAC = gedeelde sleutel, geen onweerlegbaarheid)"),
    "m13": ("M13 Europese cloud provider + end-to-end versleuteling", "1", ["t13"], ["host", "spa"], "Ontwerp"),
    "m14": ("M14 Actions gepind op commit-SHA, GITHUB_TOKEN read-only", "2", ["t14"], ["actions"], "Geïmplementeerd"),
    "m15": ("M15 Fork-PR's goedkeuren, environment production + branch protection (tools/harden-github.sh), geen pull_request_target", "2", ["t15"], ["actions", "runner"], "Deels (repo-instellingen zet de eigenaar)"),
    "m16": ("M16 WAF als defense in depth: CRS v4 PL1 naast autorisatie en validatie in de app", "2", ["t16", "t07", "t06"], ["waf"], "Geïmplementeerd"),
    "m17": ("M17 CRS-uitzondering per regel (niet de WAF uitzetten) + logs opvolgen", "2", ["t17"], ["waf"], "Proces"),
    "m18": ("M18 AI agent: enkel lezen, geen geheimen/persoonsgegevens, menselijke review", "2", ["t18"], ["ai"], "Proces"),
    "m29": ("M19 Interne Docker-netwerken (internal), enkel WAF publiceert poorten; mTLS later", "2", ["t29", "t31"], ["host"], "Geïmplementeerd (mTLS = restrisico)"),
    "m19": ("M20 Lijn maar 1x per gesprek: insert-only register in de DB (409, ook na wissen) + waarschuwing in de browser + even/oneven", "3", ["t19"], ["spa", "codebook", "dbapp"], "Geïmplementeerd"),
    "m20": ("M21 Codeboek fysiek uitwisselen, lijn vernietigen na gebruik", "3", ["t20"], ["codebook"], "Proces"),
    "m21": ("M22 Padding tot sleutellengte; metadata = aanvaard restrisico", "3", ["t21"], ["spa"], "Deels"),
    "m22": ("M23 Strikte CSP, gescande en gepinde build; restrisico: server levert de JS", "3", ["t22"], ["spaweb", "actions"], "Deels"),
    "m23": ("M24 Tokens enkel in geheugen, sleutels nooit bewaard, non-extractable CryptoKey", "3", ["t23"], ["spa"], "Geïmplementeerd"),
    "m24": ("M25 Korte tokenlevensduur (5 min), refresh token rotatie", "4", ["t24"], ["kc"], "Geïmplementeerd"),
    "m25": ("M26 PKCE S256, exacte redirect URI, geen implicit/password grant", "4", ["t25"], ["kc", "spa"], "Geïmplementeerd"),
    "m26": ("M27 Fail-closed: geen tuple = geen toegang; compensatie bij schrijffout", "4", ["t26"], ["api"], "Geïmplementeerd"),
    "m27": ("M28 Aparte preshared keys, enkel intern bereikbaar; model enkel via fga-init", "4", ["t27"], ["fga", "fgainit"], "Deels (OSS-keys niet beperkbaar per actie)"),
    "m28": ("M29 Admin console en master realm niet via de WAF bereikbaar", "4", ["t28"], ["waf"], "Geïmplementeerd"),
    "m31": ("M31 Eigen DB-rol per dienst met minimale rechten; aparte OpenFGA-keys; containers zonder capabilities, read-only", "2", ["t31"], ["dbapp", "dbkc", "dbfga", "host"], "Geïmplementeerd"),
    "m30": ("M30 Audit log enkel regel-id's (deel H); pipeline faalt en maskeert bij tokens in logs", "2", ["t30"], ["waf", "actions"], "Geïmplementeerd"),
}

# --------------------------------------------------------------------------------------------- views
ALL_ARCH = list(ELEMENTS)
VIEWS = {
    "v1": ("Opdracht 1 - Architectuur en threat model (STRIDE)",
           ALL_ARCH, [k for k, t in THREATS.items() if t[4] == 1],
           "Doelarchitectuur van Unbreakable. Het nummer op elke flow verwijst naar de flowtabel met alle 7 "
           "properties in docs/bijlage-threatmodel.md."),
    "v2": ("Opdracht 2 - Pipeline, WAF en nieuwe dreigingen",
           ["user", "spa", "internet", "edgenet", "waf", "spaweb", "api", "kc", "fenet", "dbapp", "sshd", "runner", "host",
            "dev", "ai", "repo", "actions", "scanners", "registries"],
           [k for k, t in THREATS.items() if t[4] == 2] + ["t06", "t07", "t09", "t10"],
           "Elke flow toont protocol en authenticatie. Enkel de WAF is bereikbaar (poort 443); poort 8080 van de app is dicht."),
    "v3": ("Opdracht 3 - Cryptografie: wat ziet de server nog?",
           ["user", "spa", "codebook", "oob", "internet", "waf", "spaweb", "api", "fga", "dbapp", "dbfga", "dbkc", "fenet", "benet"],
           [k for k, t in THREATS.items() if t[4] == 3] + ["t02", "t03"],
           "Plaintext en sleutels bestaan enkel in de browser (flow 1) en in het codeboek (flow 13). "
           "De beheerder ziet: ciphertext (vaste lengte), MAC, lijnnummer, afzender, ontvanger, tijdstip. "
           "Label van een flow: protocol, en of de berichtinhoud zelf versleuteld is ('None' = enkel het transport, "
           "bv. TLS, of niets)."),
    "v4": ("Opdracht 4 - Identity provider en PDP",
           ["user", "spa", "internet", "waf", "spaweb", "api", "kc", "fga", "fgainit", "dbapp", "dbkc", "dbfga", "fenet", "benet"],
           [k for k, t in THREATS.items() if t[4] == 4] + ["t01", "t04", "t05", "t12"],
           "OIDC code flow + PKCE (flow 3/6), API valideert het token (flow 7), elke beslissing komt van OpenFGA (flow 8)."),
    "v5": ("Volledig threat model (alle opdrachten)", ALL_ARCH, list(THREATS), "Alle dreigingen en maatregelen van opdracht 1 tot 4."),
}
