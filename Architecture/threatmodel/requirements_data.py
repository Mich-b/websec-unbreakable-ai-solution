"""Requirements for the Unbreakable model (opdracht 1): functional, ASVS 5.0 (level 2) and DSOMM activities.

Viewpoint: every requirement is a Requirement element. A detailed requirement has a specialization relationship
to its high-level requirement; the architecture element that implements it has a realization relationship to it.
"""

# key: (name, documentation)
HIGH_LEVEL = {
    "hr_f": ("HR-F Functionele vereisten (klant)", "Registreren, inloggen, bericht sturen en lezen; enkel de ontvanger kan lezen."),
    "hr_a": ("HR-A OWASP ASVS 5.0 niveau 2", "Niveau 2: de app verwerkt gevoelige berichten van journalisten. L1 is te licht, L3 (kritieke infrastructuur) is buiten budget."),
    "hr_d": ("HR-D DSOMM-doelniveau per subdimensie", "Ambitie per subdimensie (zie bijlage DSOMM). Activiteiten hieronder zijn ingevuld in de pipeline en de stack."),
}

# key: (high-level, name, realized_by element keys, documentation)
REQUIREMENTS = {
    # --- functional (10-20)
    "fr01": ("hr_f", "FR01 Registreren via de identity provider", ["kc"], "Zelfregistratie in Keycloak; wachtwoordbeleid 12+ tekens."),
    "fr02": ("hr_f", "FR02 Inloggen met OIDC (code flow + PKCE), optioneel TOTP", ["kc", "spa"], "Geen wachtwoord in de app zelf."),
    "fr03": ("hr_f", "FR03 Uitloggen (sessie bij de IdP beeindigen)", ["spa", "kc"], "end_session endpoint; tokens enkel in geheugen."),
    "fr04": ("hr_f", "FR04 Ontvanger opzoeken op exacte gebruikersnaam", ["api"], "Geen gebruikerslijst (geen enumeratie)."),
    "fr05": ("hr_f", "FR05 Bericht versleutelen in de browser (OTP mod 37)", ["spa"], "Enkel ciphertext + lijnnummer naar de server."),
    "fr06": ("hr_f", "FR06 HMAC-SHA256 met aparte sleutel meesturen", ["spa"], "MAC over versie, lijn, afzender, ontvanger, ciphertext."),
    "fr07": ("hr_f", "FR07 Inbox: enkel berichten aan mij", ["api", "fga"], "Lijst komt van de PDP (ListObjects)."),
    "fr08": ("hr_f", "FR08 Bericht lezen: eerst MAC controleren, dan ontsleutelen", ["spa"], "crypto.subtle.verify; bij fout geen tekst tonen."),
    "fr09": ("hr_f", "FR09 Waarschuwen bij hergebruik van een codeboeklijn", ["spa"], "Lokaal enkel lijnnummers bijhouden."),
    "fr10": ("hr_f", "FR10 Verzonden berichten tonen (enkel envelop)", ["api", "fga"], "Relatie sender in de PDP."),
    "fr11": ("hr_f", "FR11 Bericht verwijderen: enkel de afzender", ["api", "fga"], "Check can_delete bij de PDP."),
    "fr12": ("hr_f", "FR12 Zoeken op metadata (afzender, periode)", ["api", "fga"], "Server kan niet in inhoud zoeken (E2E)."),
    "fr13": ("hr_f", "FR13 Export van mijn inbox (JSON)", ["api", "fga"], "Zelfde PDP-filter als de inbox; audit log."),
    "fr14": ("hr_f", "FR14 Codeboek maken buiten de app (CSPRNG)", ["codebook"], "tools/codebook.py (secrets-module); even/oneven afspraak."),
    "fr15": ("hr_f", "FR15 Uitrol met een commando (lokaal en via pipeline)", ["runner", "host"], "start.sh / start.ps1; deploy-job op self-hosted runner."),
    # --- ASVS 5.0 (level 2): ten requirements that match the threats
    "a01": ("hr_a", "ASVS V8.3.1 Autorisatie op een vertrouwde servicelaag", ["api", "fga"], "L1. Dreigingen T04, T05. Elke beslissing door de PDP, afgedwongen door de API (PEP)."),
    "a02": ("hr_a", "ASVS V8.2.2 Toegang tot data per object (IDOR/BOLA)", ["fga"], "L1. Dreiging T04. Tuples sender/recipient per bericht."),
    "a03": ("hr_a", "ASVS V9.1.1 Handtekening van tokens valideren", ["api"], "L1. Dreigingen T05, T25. RS256 tegen JWKS van Keycloak, geen alg=none."),
    "a04": ("hr_a", "ASVS V9.2.3 Audience (aud) van het token controleren", ["api"], "L2. Dreiging T25. Enkel tokens voor unbreakable-api, azp = unbreakable-spa, typ = Bearer."),
    "a05": ("hr_a", "ASVS V10.4.6 PKCE bij de authorization code flow", ["kc", "spa"], "L2. Dreiging T26. S256 verplicht, password/implicit grant uit."),
    "a06": ("hr_a", "ASVS V6.3.1 Bescherming tegen brute force", ["kc", "waf"], "L1. Dreigingen T01, T06. Keycloak lockout + rate limit op de WAF."),
    "a07": ("hr_a", "ASVS V11.3.3 Encryptie + goedgekeurde MAC tegen wijziging", ["spa"], "L2. Dreiging T03. HMAC-SHA256 met aparte sleutel (OTP zelf is geen ASVS-algoritme: bewuste afwijking voor de opdracht)."),
    "a08": ("hr_a", "ASVS V11.5.1 Sleutels uit een CSPRNG", ["spa", "codebook"], "L2. Dreiging T20. secrets / crypto.getRandomValues, nooit Math.random."),
    "a09": ("hr_a", "ASVS V12.1.1 Enkel TLS 1.2 en 1.3", ["waf"], "L1. Dreiging T08. TLS eindigt op de WAF; HSTS."),
    "a10": ("hr_a", "ASVS V3.4.3 Strikte Content-Security-Policy", ["spaweb"], "L2. Dreigingen T07, T24. default-src 'none', script-src 'self'."),
    # --- DSOMM activities (selection; full overview per sub-dimension in the report appendix)
    "d01": ("hr_d", "DSOMM Test for stored secrets in code (T&V, niveau 1)", ["scanners"], "Gitleaks over de volledige historiek."),
    "d02": ("hr_d", "DSOMM Software Composition Analysis server side (niveau 2)", ["scanners"], "OSV-Scanner + NuGet audit, Dependabot."),
    "d03": ("hr_d", "DSOMM Static analysis for all self written components (niveau 4)", ["scanners"], "Semgrep (blokkerend) + CodeQL (Security-tab)."),
    "d04": ("hr_d", "DSOMM Test of virtualized environments (niveau 2)", ["scanners"], "Trivy config- en image-scan."),
    "d05": ("hr_d", "DSOMM Pinning of artifacts (Build, niveau 2)", ["actions", "registries"], "Actions op commit-SHA, images op digest, lock files."),
    "d06": ("hr_d", "DSOMM Automated deployment process (niveau 1)", ["runner"], "Deploy-job na groene pipeline, enkel op main."),
    "d07": ("hr_d", "DSOMM Security integration tests (niveau 3)", ["actions"], "E2e- en browsertests tegen de volledige stack achter de WAF."),
    "d08": ("hr_d", "DSOMM WAF baseline (Infrastructure Hardening, niveau 3)", ["waf"], "BunkerWeb met OWASP CRS v4, blokkerend."),
    "d09": ("hr_d", "DSOMM Containers are running as non-root (niveau 2)", ["host", "api", "spaweb"], "USER in elke Dockerfile, cap_drop ALL, read-only."),
    "d10": ("hr_d", "DSOMM Isolated networks for virtual environments (niveau 2)", ["fenet", "benet"], "Interne Docker-netwerken; enkel de WAF publiceert poorten."),
    "d11": ("hr_d", "DSOMM Central identity provider for human access (niveau 2)", ["kc"], "Keycloak, OIDC."),
    "d12": ("hr_d", "DSOMM Externalized policy-as-code authorization (niveau 5)", ["fga"], "OpenFGA-model in git, getest met fga model test."),
    "d13": ("hr_d", "DSOMM Logging of security events (niveau 2)", ["api"], "AUDIT-logregels met sub uit het token."),
}

# layout of the requirements view: components in the centre column, requirements around them
CENTRE = ["spa", "codebook", "kc", "api", "fga", "waf", "spaweb", "fenet", "benet", "host",
          "runner", "actions", "scanners", "registries"]
