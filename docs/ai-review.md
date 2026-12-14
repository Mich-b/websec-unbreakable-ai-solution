# AI agent review versus SAST (opdracht 2, stap 4)

**Agent:** Claude Code, met de play *code-review-security* van de OWASP Secure Agent Playbook
(`code-security-skills:code-security-reviewer`).
**Opzet:** de agent werkt read-only op de broncode. Hij heeft geen toegang tot `.env`, `certs/`, echte geheimen of
persoonsgegevens, en voert niets uit: geen docker, geen netwerk.
**SAST:** Semgrep 1.189.0 (registry-rulesets, blokkerend op ERROR) en CodeQL security-extended (C# en JS),
op dezelfde commit.

## Resultaat in cijfers

| Bron | Bevindingen op de huidige code |
|---|---|
| Semgrep | 0. De eerste run gaf 4× *dependabot-missing-cooldown*; die zijn opgelost. |
| CodeQL | 2, allebei als false positive aanvaard: `cs/log-forging` en `js/file-access-to-http`. |
| AI agent | 11 (0 critical, 0 high, 4 medium, 5 low, 2 info). |

## Vijf bevindingen naast elkaar

| # | Bevinding | Agent | SAST | Klopt het? | Wat we deden |
|---|---|---|---|---|---|
| 1 | **Hergebruik van een codeboeklijn** wordt enkel in de `localStorage` van de verzender bijgehouden. Bob kan dezelfde lijn gebruiken in zijn antwoord, of Alice in een andere browser. Dan heeft de beheerder twee ciphertexts met dezelfde pad, en `c1 - c2 = m1 - m2` (two-time pad). | Gevonden (Medium) | Niet gevonden | **Ja**, een echte cryptografische fout over JS, API en SQL heen. | **Opgelost voor eerlijke gebruikers**: een insert-only register `used_lines` per (gesprekspaar, lijn), ook na het wissen van een bericht. De API geeft `409` en er is een e2e-test bij. Tegen een kwaadwillige beheerder helpt dit niet, want die controleert de server. Daar beschermt enkel de codeboekdiscipline (even/oneven, lijn vernietigen). |
| 2 | **nginx `add_header`-overerving**: in `location = /index.html` vallen COOP en Permissions-Policy weg. | Gevonden (Low) | Niet gevonden (geen nginx-regels in de gebruikte rulesets) | **Ja**. De impact is klein, omdat BunkerWeb zelf een Permissions-Policy zet. | **Opgelost**: één `security-headers.conf` die in elke location wordt ge-include. |
| 3 | **Gelijke rechten voor de OpenFGA-sleutels**: de API-sleutel kan ook modellen schrijven. Een gecompromitteerde API kan zichzelf dus `recipient` maken. | Gevonden (Low) | Niet gevonden | **Ja**. OpenFGA's preshared keys kennen geen scopes. | **Aanvaard restrisico**, opgenomen als T28/M28 in het threat model. Volgende stap: een proxy of een aparte init-instantie. |
| 4 | **Log forging** in de exception handler (`Request.Path` in de log). | Niet gevonden. De agent schreef zelfs dat SAST "niets materieels" zou vinden. | Gevonden (CodeQL, error) | **False positive** van CodeQL: de JSON-formatter escapet CR/LF. Toch is het **fout** van de agent om te voorspellen dat SAST niets vindt. | Aanvaard met reden (`security/AANVAARDE-BEVINDINGEN.md`). |
| 5 | **Keycloak `enabledEventTypes: []`**: misschien worden er dan geen login-events bewaard. | Gevonden (Low, zelf als "onzeker" gemarkeerd) | Niet van toepassing | **Niet bewezen**: de agent kon het niet bevestigen, en wij hebben het gedrag van een lege lijst niet gecontroleerd. | De lijst is nu **expliciet** gemaakt, en een e2e-test bewijst dat `LOGIN` en `LOGIN_ERROR` in de databank van Keycloak terechtkomen. |

## Wat zegt dit?

* **Wat de agent extra vindt:** fouten in de *logica* en het *ontwerp*, die over meerdere bestanden en configuratie
  lopen. Voorbeelden zijn het OTP-protocol (#1), header-overerving in nginx (#2) en het vertrouwensmodel tussen de
  API en de PDP (#3). SAST zoekt naar patronen in één taal en kent de bedoeling van de app niet.
* **Wat de agent mist:** data-flow-analyse die CodeQL deterministisch en volledig uitvoert (#4). De agent heeft
  de code steekproefsgewijs gelezen, en zijn resultaat is niet reproduceerbaar.
* **Wat er niet klopt:** de agent formuleert met veel zekerheid. Zijn voorspelling dat SAST niets zou vinden, was
  fout. Bevinding #5 was een gok die we eerst moesten testen. Elke bevinding moet dus door een mens geverifieerd worden (DSOMM *Human review of AI generated
  code*).
* **Conclusie:** de agent is een **aanvulling** op SAST, geen vervanging. SAST blijft de blokkerende,
  reproduceerbare poort in de pipeline. De agent is een periodieke "tweede lezer" voor ontwerp- en logicafouten.
