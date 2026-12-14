# Bijlage: DSOMM 5.0.2: alle activiteiten en het gekozen niveau per subdimensie

Bron: OWASP DevSecOps Maturity Model (dsomm.owasp.org). **Doel** = het niveau dat we ambiëren voor de subdimensie; alle activiteiten tot en met dat niveau vallen binnen de ambitie. Status: ✔ ingevuld, ◐ deels, leeg = niet (nog) ingevuld.


## Agentic AI


### Data Protection: doel niveau 2

_Geen geheimen of persoonsgegevens naar de AI agent._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 2 | Basic data leak prevention | ✔ | ✔ |
| 3 | Input validation for AI systems |  |  |
| 4 | Automated data leak detection for AI interactions |  |  |
| 4 | Hallucination detection for AI responses |  |  |
| 4 | Secure output handling in AI applications |  |  |
| 5 | Protection of agent memory against poisoning |  |  |

### Guidance: doel niveau 2

_Security-regels (OWASP playbook) expliciet meegegeven aan de agent._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Static load of security rules | ✔ |  |
| 2 | AI usage policy | ✔ |  |
| 2 | Instructed load of security rules | ✔ | ✔ |
| 2 | Inventory of AI agents | ✔ |  |
| 2 | Language and framework specific security rules | ✔ |  |
| 2 | Spec-driven development | ✔ |  |
| 2 | Threat modeling rule | ✔ |  |
| 3 | Audit logging of AI agent actions |  |  |
| 3 | Decommissioning of AI agents |  |  |
| 3 | Evaluation of the trust of used AI components |  |  |
| 3 | Threat modeling of AI components |  |  |
| 3 | Tripwires for AI agent environments |  |  |
| 4 | Anomaly detection for AI agent behavior |  |  |
| 4 | Dynamic load of security rules |  |  |
| 5 | Automated containment of anomalous AI agents |  |  |

### Isolation: doel niveau 2

_Agent read-only, met beperkte rechten._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Usage of sandboxing for AI agents | ✔ | ✔ |
| 2 | Permission management for AI agents | ✔ |  |
| 2 | Rate limiting and resource budgets for AI systems | ✔ |  |
| 2 | Untrusted workspace handling for AI agents | ✔ |  |
| 3 | Enforcement of guardrails outside the reach of AI agents |  |  |
| 3 | Least privilege on external systems for AI agents |  |  |
| 3 | Network isolation for AI agents |  |  |
| 4 | Human approval for irreversible AI agent actions |  |  |
| 4 | Trust boundaries between AI agents |  |  |

### Verification: doel niveau 3

_Elke AI-bijdrage door een mens nagekeken._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 2 | Human review of AI generated plans | ✔ |  |
| 2 | Human review of AI generated specifications | ✔ |  |
| 2 | Self-verification of AI generated changes | ✔ |  |
| 2 | Static and dynamic analysis of AI generated code | ✔ |  |
| 2 | Validation of AI-suggested dependencies | ✔ |  |
| 3 | Human review of AI generated code | ✔ | ✔ |
| 3 | No verification bypass for AI generated code | ✔ |  |
| 3 | Security test generation with AI | ✔ |  |
| 4 | Continuous detection of compromised AI components |  |  |
| 5 | Drift detection for agent instructions and guardrails |  |  |

## Build and Deployment


### Build: doel niveau 2

_Gedefinieerde, gepinde build met SBOM-ambitie._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Defined build process | ✔ | ✔ |
| 2 | Building and testing of artifacts in virtualized environments | ✔ | ✔ |
| 2 | Pinning of artifacts | ✔ | ✔ |
| 2 | SBOM of components | ✔ | ✔ |
| 3 | Signing of code |  |  |
| 5 | Signing of artifacts |  |  |

### Deployment: doel niveau 2

_Automatische uitrol, configuratie per omgeving._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Automated deployment process | ✔ | ◐ deploy-job uitgewerkt, maar zonder geregistreerde runner nooit gedraaid |
| 1 | Defined deployment process | ✔ | ✔ |
| 1 | Inventory of production components | ✔ |  |
| 2 | Defined decommissioning process | ✔ |  |
| 2 | Environment depending configuration parameters (secrets) | ✔ | ✔ |
| 2 | Evaluation of the trust of used components | ✔ |  |
| 2 | Inventory of production artifacts | ✔ |  |
| 3 | Drift detection for deployed configuration |  |  |
| 3 | Handover of confidential parameters |  |  |
| 3 | Inventory of production dependencies |  |  |
| 3 | Rolling update on deployment |  |  |
| 4 | Canary deployment |  |  |
| 4 | Same artifact for environments |  |  |
| 4 | Usage of feature toggles |  |  |
| 5 | Blue/Green Deployment |  |  |

### Patch Management: doel niveau 1

_Dependabot-PRs (met 7 dagen cooldown); automatisch mergen bewust niet._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | A patch policy is defined | ✔ | ◐ beleid in security/AANVAARDE-BEVINDINGEN.md |
| 1 | Automated PRs for patches | ✔ | ✔ |
| 2 | Automated merge of automated PRs |  |  |
| 2 | Nightly build of images (base images) |  |  |
| 2 | Reduction of the attack surface |  | ✔ |
| 2 | Usage of a maximum lifetime for images |  |  |
| 3 | Automated deployment of automated PRs |  |  |
| 4 | Usage of a short maximum lifetime for images |  |  |

## Culture and Organization


### Design: doel niveau 2

_Threat model per opdracht bijgewerkt._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Conduction of simple threat modeling on technical level | ✔ | ✔ |
| 2 | Information security targets are communicated | ✔ |  |
| 3 | Conduction of simple threat modeling on business level |  |  |
| 3 | Creation of simple abuse stories |  |  |
| 3 | Creation of threat modeling processes and standards |  |  |
| 4 | Conduction of advanced threat modeling |  |  |
| 5 | Creation of advanced abuse stories |  |  |

### Education and Guidance: doel niveau 1

_Klein team; basisopleiding volstaat nu._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Ad-Hoc Security trainings for software developers | ✔ |  |
| 1 | Security consulting on request | ✔ |  |
| 2 | Each team has a security champion |  |  |
| 2 | Regular security training for all |  |  |
| 2 | Regular security training of security champions |  |  |
| 2 | Reward of good communication |  |  |
| 2 | Security code review |  |  |
| 3 | Conduction of build-it, break-it, fix-it contests |  |  |
| 3 | Office Hours |  |  |
| 3 | Security Coaching |  |  |
| 3 | Security-Lessoned-Learned |  |  |
| 3 | Simple mob hacking |  |  |
| 4 | Aligning security in teams |  |  |
| 4 | Conduction of collaborative team security checks |  |  |
| 4 | Conduction of war games |  |  |
| 4 | Regular security training for externals |  |  |
| 5 | Conduction of collaborative security checks with developers and system administrators |  |  |

### Process: doel niveau 1

_Klein team; lichte processen._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Definition of simple BCDR practices for critical components | ✔ |  |
| 2 | Determining the protection requirement |  |  |
| 3 | Approval by reviewing any new version |  |  |
| 3 | Definition of a change management process |  |  |

## Implementation


### Application Hardening: doel niveau 3

_Secure headers, encoding, parametrisatie._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | App. Hardening Level 1 (50%) | ✔ |  |
| 1 | Context-aware output encoding | ✔ | ✔ |
| 1 | Parametrization | ✔ | ✔ |
| 2 | App. Hardening Level 1 | ✔ |  |
| 2 | Containers are running as non-root | ✔ | ◐ alle diensten non-root (BunkerWeb: elk proces uid 101, docs/bewijs/bunkerweb-user.txt); certgen (eenmalig, register 11) en het entrypoint van PostgreSQL starten als root |
| 3 | App. Hardening Level 2 (75%) | ✔ |  |
| 3 | Secure headers | ✔ | ✔ |
| 4 | App. Hardening Level 2 |  |  |
| 5 | App. Hardening Level 3 |  |  |

### Development and Source Control: doel niveau 3

_Statuschecks verplicht, .gitignore, versiebeheer._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Version control | ✔ | ✔ |
| 2 | Require a PR before merging | ✔ |  |
| 3 | Block force pushes | ✔ |  |
| 3 | Block pushes containing secrets | ✔ | ✔ |
| 3 | Dismiss stale PR approvals | ✔ |  |
| 3 | Require status checks to pass | ✔ | ◐ de checks bestaan; branch protection zet de eigenaar met tools/harden-github.sh |
| 4 | .gitignore |  | ✔ |
| 5 | Local development linting & style checks performed |  |  |

### Identity and Access Management: doel niveau 3

_Centrale IdP + correcte OIDC-flows; policy-as-code (niveau 5) als extra._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Enforce server-side authorization on every request | ✔ | ✔ |
| 1 | MFA for admins | ✔ |  |
| 1 | Simple access control for systems | ✔ |  |
| 2 | Account inventory | ✔ |  |
| 2 | Central identity provider for human access | ✔ | ✔ |
| 2 | Least-privilege access baseline | ✔ |  |
| 2 | MFA | ✔ | ◐ TOTP kan, maar is optioneel op vraag van de klant (ASVS 6.3.3 L2 niet gehaald, restrisico) |
| 3 | Automated authorization test coverage | ✔ |  |
| 3 | Automated joiner-mover-leaver provisioning | ✔ |  |
| 3 | Fine-Grained Access Controls for authentication and authorization | ✔ |  |
| 3 | Use correct OAuth2/OIDC authorization flows | ✔ | ✔ |
| 4 | Just-in-time privileged access |  |  |
| 4 | Periodic access recertification |  |  |
| 4 | Segregation of duties for critical actions |  |  |
| 4 | Workload and machine identity |  |  |
| 5 | Continuous and risk-adaptive access |  |  |
| 5 | Externalized policy-as-code authorization |  | ✔ |

### Infrastructure Hardening: doel niveau 3

_WAF baseline, geisoleerde netwerken, non-root containers._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Usage of edge encryption at transit | ✔ | ✔ |
| 2 | Backup | ✔ |  |
| 2 | Baseline Hardening of the environment | ✔ |  |
| 2 | Isolated networks for virtual environments | ✔ | ✔ |
| 2 | Usage of an security account | ✔ |  |
| 2 | Usage of containers | ✔ |  |
| 2 | Usage of encryption at rest | ✔ |  |
| 2 | Usage of test and production environments | ✔ |  |
| 2 | Virtual environments are limited | ✔ |  |
| 3 | Filter outgoing traffic | ✔ |  |
| 3 | Immutable infrastructure | ✔ |  |
| 3 | Infrastructure as Code | ✔ |  |
| 3 | Limitation of system events | ✔ |  |
| 3 | Usage of internal encryption at transit | ✔ | ◐ TLS stopt aan de WAF (restrisico T19) |
| 3 | Usage of security by default for components | ✔ |  |
| 3 | WAF baseline | ✔ | ✔ |
| 4 | Hardening of the Environment |  |  |
| 4 | Production near environments are used by developers |  |  |
| 4 | Usage of a chaos technology |  |  |
| 4 | WAF medium |  |  |
| 5 | WAF Advanced |  |  |

## Information Gathering


### Logging: doel niveau 2

_Security events gelogd met identiteit._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Centralized system logging | ✔ |  |
| 2 | Centralized application logging | ✔ | ◐ JSON-logs, nog niet centraal |
| 2 | Logging of security events | ✔ | ✔ |
| 3 | Analyze logs |  |  |
| 3 | Logging of AI interactions |  |  |
| 3 | Visualized logging |  |  |
| 5 | Correlation of security events |  |  |
| 5 | PII logging concept |  |  |

### Monitoring: doel niveau 1

_Nog geen centrale monitoring (lokale stack)._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Simple application metrics | ✔ |  |
| 1 | Simple budget metrics | ✔ |  |
| 1 | Simple system metrics | ✔ |  |
| 2 | Alerting |  |  |
| 2 | Monitoring of costs |  |  |
| 2 | Visualized metrics |  |  |
| 3 | Advanced availability and stability metrics |  |  |
| 3 | Audit of system events |  |  |
| 3 | Deactivation of unused metrics |  |  |
| 3 | Grouping of metrics |  |  |
| 3 | Targeted alerting |  |  |
| 4 | Advanced app. metrics |  |  |
| 4 | Coverage and control metrics |  |  |
| 4 | Defense metrics |  |  |
| 4 | Screens with metric visualization |  |  |
| 5 | Metrics are combined with tests |  |  |

### Test KPI: doel niveau 1

_Nog geen KPI-opvolging._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 2 | Number of vulnerabilities/severity |  |  |
| 2 | Number of vulnerabilities/severity/layer |  |  |
| 2 | Patching mean time to resolution via PR |  |  |
| 3 | Fix rate per repo/product |  |  |
| 3 | Generation of response statistics |  |  |
| 3 | SLA per criticality |  |  |
| 4 | Patching mean time to resolution via production |  |  |

## Test and Verification


### Application tests: doel niveau 3

_Security unit- en integratietests in de pipeline._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 2 | Security unit tests for important components | ✔ | ✔ |
| 3 | Security integration tests for important components | ✔ | ✔ |
| 4 | Smoke Test |  |  |
| 5 | High coverage of security related module and integration tests |  |  |

### Consolidation: doel niveau 2

_Bevindingen behandeld, false positives gedocumenteerd._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Simple false positive treatment | ✔ | ✔ |
| 1 | Treatment of defects with high or critical severity | ✔ | ✔ |
| 2 | Artifact-based false positive treatment | ✔ |  |
| 2 | Simple visualization of defects | ✔ |  |
| 3 | Fix based on accessibility |  |  |
| 3 | Global false positive treatment |  |  |
| 3 | Integration in development process |  |  |
| 3 | Integration of vulnerability issues into the development process |  |  |
| 3 | Treatment of defects per protection requirement |  |  |
| 3 | Treatment of defects with medium severity |  |  |
| 3 | Usage of a vulnerability management system |  |  |
| 4 | Advanced visualization of defects |  |  |
| 4 | Reproducible defect tickets |  |  |
| 5 | Treatment of all defects |  |  |

### Dynamic depth for applications: doel niveau 1

_Geen DAST; e2e-securitytests dekken het kritieke pad._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 2 | Coverage of client side dynamic components |  |  |
| 2 | Simple Scan |  |  |
| 2 | Usage of different roles |  |  |
| 3 | Coverage of hidden endpoints |  |  |
| 3 | Coverage of more input vectors |  |  |
| 3 | Coverage of sequential operations |  |  |
| 4 | Usage of multiple scanners |  |  |
| 5 | Coverage analysis |  |  |
| 5 | Coverage of service to service communication |  |  |

### Dynamic depth for infrastructure: doel niveau 1

_Volgende stap._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 2 | Test for exposed services |  |  |
| 2 | Test network segmentation |  |  |
| 2 | Test of the configuration of cloud environments |  |  |
| 3 | Test for unauthorized installation |  |  |
| 3 | Weak password test |  |  |
| 4 | Load tests |  |  |
| 5 | Test for unused Resources |  |  |

### Static depth for applications: doel niveau 3

_SCA + SAST op alle eigen code._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 2 | Exploit likelihood estimation | ✔ |  |
| 2 | Software Composition Analysis (server side) | ✔ | ✔ |
| 2 | Test for Time to Patch | ✔ |  |
| 2 | Test libyear | ✔ |  |
| 3 | API design validation | ✔ |  |
| 3 | Local development security checks performed | ✔ |  |
| 3 | Software Composition Analysis (client side) | ✔ |  |
| 3 | Static analysis for important client side components | ✔ |  |
| 3 | Static analysis for important server side components | ✔ | ✔ |
| 3 | Test for Patch Deployment Time | ✔ |  |
| 3 | Test for compromised components | ✔ |  |
| 4 | Static analysis for all self written components |  | ✔ |
| 4 | Usage of multiple analyzers |  | ✔ |
| 5 | Dead code elimination |  |  |
| 5 | Exclusion of source code duplicates |  |  |
| 5 | Static analysis for all components/libraries |  |  |
| 5 | Stylistic analysis |  |  |

### Static depth for infrastructure: doel niveau 2

_Secret scanning + container/config scans._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Test for stored secrets in build artifacts | ✔ | ✔ |
| 1 | Test for stored secrets in code | ✔ | ✔ |
| 2 | Test cluster deployment resources | ✔ |  |
| 2 | Test for image lifetime | ✔ |  |
| 2 | Test of virtualized environments | ✔ | ✔ |
| 2 | Test the cloud configuration | ✔ |  |
| 2 | Test the definition of virtualized environments | ✔ | ✔ Trivy config op de Dockerfiles + OPA-policy op docker-compose (security/policy) |
| 3 | Test for malware |  |  |
| 3 | Test for new image version |  |  |
| 4 | Correlate known vulnerabilities in infrastructure with new image versions |  |  |
| 4 | Software Composition Analysis |  |  |
| 4 | Test of infrastructure components for known vulnerabilities |  |  |

### Test Intensity: doel niveau 1

_Standaardintensiteit van de scanners._

| Niv. | Activiteit | Ambitie | Status |
|---|---|---|---|
| 1 | Default settings for intensity | ✔ |  |
| 2 | Regular automated tests |  |  |
| 3 | Deactivating of unneeded tests |  |  |
| 3 | High test intensity |  |  |
| 4 | Creation and application of a testing concept |  |  |

Totaal: 251 activiteiten. Ambitie: 109, waarvan 34 ingevuld, 7 deels en 68 nog open. Daarnaast zijn er 5 activiteiten boven de ambitie ingevuld.
